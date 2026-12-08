//! Client-side SCRAM-SHA-256 verifiers. A role's password is sent to PostgreSQL as the
//! verifier PostgreSQL would have computed, so the cleartext never appears in a statement the
//! server can log (`log_min_duration_statement`, `log_statement`, auto_explain, ...).
//! Built with `aws_lc_rs` (PBKDF2, HMAC, random salt), `sha2` and `base64`, all already
//! dependencies, and `stringprep` for SASLprep.
//!
//! PostgreSQL derives the key from the SASLprep-normalised password when normalisation
//! succeeds and from the original bytes when the password is not valid UTF-8 or contains
//! prohibited characters (`pg_saslprep` falling back in `scram_build_secret`); libpq does
//! the same on login. Feeding raw bytes unconditionally would make a password such as one with
//! a non-breaking space produce a verifier its owner can never log in with.

use std::num::NonZeroU32;

use aws_lc_rs::{hmac, pbkdf2, rand};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use sha2::{Digest, Sha256};

const ITERATIONS: u32 = 4_096;
const SALT_BYTES: usize = 16;

pub(super) fn verifier(password: &str) -> Result<String, &'static str> {
    let mut salt = [0_u8; SALT_BYTES];
    rand::fill(&mut salt).map_err(|_| "no random salt available")?;
    Ok(verifier_with_salt(password, &salt))
}

/// The bytes PostgreSQL feeds to PBKDF2: a port of `pg_saslprep` (REL_18_4), which differs from
/// plain RFC 4013 preparation in order: it maps, then normalises, but checks prohibited output,
/// unassigned code points and bidi rules on the MAPPED INPUT, not on the normalised result. Pure
/// ASCII passes through untouched, control characters included. When any check fails, or
/// nothing is left after mapping, PostgreSQL uses the password's own bytes, and so must this.
fn prepared(password: &str) -> std::borrow::Cow<'_, str> {
    use stringprep::tables;
    use unicode_normalization::UnicodeNormalization;
    if password.is_ascii() {
        return std::borrow::Cow::Borrowed(password);
    }
    let mapped: Vec<char> = password
        .chars()
        .filter(|c| !tables::commonly_mapped_to_nothing(*c))
        .map(|c| {
            if tables::non_ascii_space_character(c) {
                ' '
            } else {
                c
            }
        })
        .collect();
    if mapped.is_empty() {
        return std::borrow::Cow::Borrowed(password);
    }
    // Mapping order matters only for the table lookups, which are on disjoint code points.
    let prohibited = mapped.iter().any(|&c| {
        tables::non_ascii_space_character(c)
            || tables::ascii_control_character(c)
            || tables::non_ascii_control_character(c)
            || tables::private_use(c)
            || tables::non_character_code_point(c)
            || tables::surrogate_code(c)
            || tables::inappropriate_for_plain_text(c)
            || tables::inappropriate_for_canonical_representation(c)
            || tables::change_display_properties_or_deprecated(c)
            || tables::tagging_character(c)
            || tables::unassigned_code_point(c)
    });
    if prohibited {
        return std::borrow::Cow::Borrowed(password);
    }
    if mapped.iter().any(|&c| tables::bidi_r_or_al(c)) {
        let ends_ok = mapped.first().is_some_and(|&c| tables::bidi_r_or_al(c))
            && mapped.last().is_some_and(|&c| tables::bidi_r_or_al(c));
        if mapped.iter().any(|&c| tables::bidi_l(c)) || !ends_ok {
            return std::borrow::Cow::Borrowed(password);
        }
    }
    std::borrow::Cow::Owned(mapped.into_iter().nfkc().collect())
}

/// Whether two spellings are the same SCRAM password: PostgreSQL derives the same keys from both,
/// so either authenticates against a verifier built from the other.
pub(crate) fn credential_equivalent(first: &str, second: &str) -> bool {
    first == second || prepared(first) == prepared(second)
}

fn verifier_with_salt(password: &str, salt: &[u8]) -> String {
    let mut salted = [0_u8; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(ITERATIONS).unwrap_or(NonZeroU32::MIN),
        salt,
        prepared(password).as_bytes(),
        &mut salted,
    );
    let key = hmac::Key::new(hmac::HMAC_SHA256, &salted);
    let client_key = hmac::sign(&key, b"Client Key");
    let stored_key = Sha256::digest(client_key.as_ref());
    let server_key = hmac::sign(&key, b"Server Key");
    format!(
        "SCRAM-SHA-256${ITERATIONS}:{}${}:{}",
        STANDARD.encode(salt),
        STANDARD.encode(stored_key),
        STANDARD.encode(server_key.as_ref())
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_the_rfc_7677_vector() {
        // RFC 7677 salt and iteration count; the expected keys come from an independent
        // implementation (Python hashlib). Password "pencil", salt W22ZaJ0SNY7soEsUEjb6gQ==, 4096 iterations.
        let salt = STANDARD
            .decode("W22ZaJ0SNY7soEsUEjb6gQ==")
            .unwrap_or_default();
        assert_eq!(
            verifier_with_salt("pencil", &salt),
            "SCRAM-SHA-256$4096:W22ZaJ0SNY7soEsUEjb6gQ==$WG5d8oPm3OtcPnkdi4Uo7BkeZkBFzpcXkuLmtbsT4qY=:wfPLwcE6nTWhTAmQ7tl2KeoiWGPlZqQxSrmfPwDl2dU="
        );
    }

    #[test]
    fn passwords_are_prepared_the_way_postgresql_prepares_them() {
        // Mapped to a plain space, composed, width-folded and stripped of soft hyphens.
        assert_eq!(prepared("a\u{a0}b"), "a b");
        assert_eq!(prepared("e\u{301}"), "\u{e9}");
        assert_eq!(prepared("\u{ff46}ull"), "full");
        assert_eq!(prepared("so\u{ad}ft"), "soft");
        assert_eq!(prepared("plain ascii"), "plain ascii");
        // Prohibited input (private use, a control character) falls back to the original.
        assert_eq!(prepared("a\u{e000}b"), "a\u{e000}b");
        assert_eq!(prepared("a\u{7}b"), "a\u{7}b");
        // Unassigned in the RFC 3454 table although it would normalise to ASCII: PostgreSQL
        // checks the mapped input, so it falls back where a check on the output would not.
        assert_eq!(prepared("x\u{1d2c}y"), "x\u{1d2c}y");
        // Bidi: a right-to-left letter needs to begin and end the string, with no LCat.
        assert_eq!(prepared("\u{5d0}a\u{5d0}"), "\u{5d0}a\u{5d0}");
        assert_eq!(prepared("\u{5d0}\u{5d1}"), "\u{5d0}\u{5d1}");
        assert!(credential_equivalent("a b", "a\u{a0}b"));
        assert!(!credential_equivalent("a b", "a  b"));
        // The verifier of an unprepared and a prepared spelling agree.
        let salt = [7_u8; 16];
        assert_eq!(
            verifier_with_salt("a\u{a0}b", &salt),
            verifier_with_salt("a b", &salt)
        );
        assert_ne!(
            verifier_with_salt("a\u{e000}b", &salt),
            verifier_with_salt("ab", &salt)
        );
    }

    #[test]
    fn verifiers_are_salted_and_never_contain_the_password() {
        let first = verifier("correct horse battery staple").unwrap_or_default();
        let second = verifier("correct horse battery staple").unwrap_or_default();
        assert_ne!(first, second);
        assert!(first.starts_with("SCRAM-SHA-256$4096:"));
        assert!(!first.contains("horse"));
    }
}
