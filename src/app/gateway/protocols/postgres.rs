use std::collections::HashMap;

/// A routing rejection is an authorization failure, not a broken transport.
pub(crate) fn auth_error_packet() -> Vec<u8> {
    let fields = b"SFATAL\0VFATAL\0C28000\0MAccess denied for requested database\0\0";
    let mut packet = vec![b'E'];
    packet.extend_from_slice(&(fields.len() as u32 + 4).to_be_bytes());
    packet.extend_from_slice(fields);
    packet
}

pub const SSL_REQUEST_CODE: i32 = 80877103;
pub const GSSENC_REQUEST_CODE: i32 = 80877104;
pub const CANCEL_REQUEST_CODE: i32 = 80877102;
const MAX_CANCEL_KEY_BYTES: usize = 256;
const STARTUP_HEADER_LEN: usize = 8;
const PROCESS_ID_LEN: usize = 4;
const MIN_CANCEL_SECRET_LEN: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct CancelKey {
    process_id: i32,
    secret: Vec<u8>,
}

impl CancelKey {
    pub(crate) fn from_backend_data(bytes: &[u8]) -> Option<Self> {
        let valid_lengths =
            PROCESS_ID_LEN + MIN_CANCEL_SECRET_LEN..=PROCESS_ID_LEN + MAX_CANCEL_KEY_BYTES;
        if !valid_lengths.contains(&bytes.len()) {
            return None;
        }
        Some(Self {
            process_id: i32::from_be_bytes(bytes[..PROCESS_ID_LEN].try_into().ok()?),
            secret: bytes[PROCESS_ID_LEN..].to_vec(),
        })
    }
}

#[cfg(test)]
impl From<(i32, i32)> for CancelKey {
    fn from((process_id, secret): (i32, i32)) -> Self {
        Self {
            process_id,
            secret: secret.to_be_bytes().to_vec(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartupRoute {
    pub user: String,
    pub database: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum PostgresParseError {
    #[error("startup packet is too short")]
    TooShort,
    #[error("startup packet length is invalid")]
    InvalidLength,
    #[error("startup packet is missing required field {field}")]
    MissingField { field: &'static str },
    #[error("startup packet contains invalid utf8")]
    InvalidUtf8,
    #[error("direct PostgreSQL TLS requires ALPN protocol postgresql")]
    DirectTlsAlpnRequired,
    #[error("PostgreSQL startup request is unsupported")]
    UnsupportedStartupRequest,
}

pub fn is_ssl_request(bytes: &[u8]) -> bool {
    if bytes.len() != STARTUP_HEADER_LEN {
        return false;
    }
    i32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) == SSL_REQUEST_CODE
}

pub fn is_gssenc_request(bytes: &[u8]) -> bool {
    startup_request_code(bytes) == Some(GSSENC_REQUEST_CODE)
}

pub(crate) fn cancel_request_key(bytes: &[u8]) -> Option<CancelKey> {
    if startup_request_code(bytes) != Some(CANCEL_REQUEST_CODE) {
        return None;
    }
    CancelKey::from_backend_data(bytes.get(STARTUP_HEADER_LEN..)?)
}

fn startup_request_code(bytes: &[u8]) -> Option<i32> {
    if bytes.len() < STARTUP_HEADER_LEN {
        return None;
    }
    let declared_len = u32::from_be_bytes(bytes[..4].try_into().ok()?) as usize;
    if declared_len != bytes.len() {
        return None;
    }
    Some(i32::from_be_bytes(
        bytes[4..STARTUP_HEADER_LEN].try_into().ok()?,
    ))
}

pub fn parse_startup_route(bytes: &[u8]) -> Result<StartupRoute, PostgresParseError> {
    if bytes.len() < STARTUP_HEADER_LEN {
        return Err(PostgresParseError::TooShort);
    }

    let declared_len = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    if declared_len != bytes.len() || declared_len < STARTUP_HEADER_LEN {
        return Err(PostgresParseError::InvalidLength);
    }

    let mut fields = HashMap::new();
    let mut parts = bytes[STARTUP_HEADER_LEN..].split(|byte| *byte == 0);
    while let Some(key) = parts.next() {
        if key.is_empty() {
            break;
        }
        let Some(value) = parts.next() else {
            break;
        };
        let key = std::str::from_utf8(key).map_err(|_| PostgresParseError::InvalidUtf8)?;
        let value = std::str::from_utf8(value).map_err(|_| PostgresParseError::InvalidUtf8)?;
        fields.insert(key.to_string(), value.to_string());
    }

    let user = fields
        .get("user")
        .cloned()
        .ok_or(PostgresParseError::MissingField { field: "user" })?;
    let database = fields
        .get("database")
        .filter(|value| !value.is_empty())
        .cloned();

    Ok(StartupRoute { user, database })
}

/// What a proxy login's startup packet may not carry. Read only for proxy logins, so the
/// ordinary parse is untouched.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ProxyStartupFlags {
    /// Some startup key appears more than once. PostgreSQL honours the last occurrence while
    /// a log or a middlebox may read the first, so the proxy refuses any repetition rather
    /// than forwarding an ambiguous packet.
    pub(crate) duplicate_key: bool,
    /// The connection asks for a walsender (`replication=...`) session.
    pub(crate) replication: bool,
}

pub(crate) fn proxy_startup_flags(bytes: &[u8]) -> Result<ProxyStartupFlags, PostgresParseError> {
    parse_startup_route(bytes)?;
    let mut flags = ProxyStartupFlags::default();
    let mut seen = std::collections::HashSet::new();
    let mut parts = bytes[STARTUP_HEADER_LEN..].split(|byte| *byte == 0);
    while let Some(key) = parts.next() {
        if key.is_empty() || parts.next().is_none() {
            break;
        }
        flags.duplicate_key |= !seen.insert(key);
        flags.replication |= key == b"replication";
    }
    Ok(flags)
}

pub fn startup_packet_with_database(
    bytes: &[u8],
    database: &str,
) -> Result<Vec<u8>, PostgresParseError> {
    parse_startup_route(bytes)?;
    if database.is_empty() || database.as_bytes().contains(&0) || bytes.last() != Some(&0) {
        return Err(PostgresParseError::InvalidLength);
    }

    let mut offset = STARTUP_HEADER_LEN;
    while offset < bytes.len() - 1 {
        let key_start = offset;
        let key_end = find_nul(bytes, key_start)?;
        if key_end == key_start {
            break;
        }
        let value_end = find_nul(bytes, key_end + 1)?;
        if &bytes[key_start..key_end] == b"database" {
            let mut packet = Vec::with_capacity(bytes.len() + database.len());
            packet.extend_from_slice(&bytes[..key_end + 1]);
            packet.extend_from_slice(database.as_bytes());
            packet.extend_from_slice(&bytes[value_end..]);
            set_packet_length(&mut packet)?;
            return Ok(packet);
        }
        offset = value_end + 1;
    }

    let mut packet = Vec::with_capacity(bytes.len() + "database".len() + database.len() + 2);
    packet.extend_from_slice(&bytes[..bytes.len() - 1]);
    packet.extend_from_slice(b"database\0");
    packet.extend_from_slice(database.as_bytes());
    packet.extend_from_slice(b"\0\0");
    set_packet_length(&mut packet)?;
    Ok(packet)
}

fn find_nul(bytes: &[u8], offset: usize) -> Result<usize, PostgresParseError> {
    bytes
        .get(offset..)
        .and_then(|bytes| bytes.iter().position(|byte| *byte == 0))
        .and_then(|relative| offset.checked_add(relative))
        .ok_or(PostgresParseError::InvalidLength)
}

fn set_packet_length(packet: &mut [u8]) -> Result<(), PostgresParseError> {
    let len = u32::try_from(packet.len()).map_err(|_| PostgresParseError::InvalidLength)?;
    packet[..4].copy_from_slice(&len.to_be_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_user_and_optional_database() -> anyhow::Result<()> {
        let packet = startup_packet(&[("user", "app"), ("database", "app_db")]);

        let route = parse_startup_route(&packet)?;

        assert_eq!(route.user, "app");
        assert_eq!(route.database.as_deref(), Some("app_db"));

        let packet = startup_packet(&[("user", "app")]);

        let route = parse_startup_route(&packet)?;

        assert_eq!(route.database, None);

        Ok(())
    }

    #[test]
    fn proxy_flags_report_duplicate_identity_keys_and_replication() -> anyhow::Result<()> {
        let plain = startup_packet(&[("user", "px"), ("database", "db")]);
        assert_eq!(proxy_startup_flags(&plain)?, ProxyStartupFlags::default());
        let twice = startup_packet(&[("user", "px"), ("user", "tenant")]);
        assert!(proxy_startup_flags(&twice)?.duplicate_key);
        let databases = startup_packet(&[("user", "px"), ("database", "a"), ("database", "b")]);
        assert!(proxy_startup_flags(&databases)?.duplicate_key);
        // Any key, not only the identity ones.
        let options =
            startup_packet(&[("user", "px"), ("options", "-c a=1"), ("options", "-c b=2")]);
        assert!(proxy_startup_flags(&options)?.duplicate_key);
        let application = startup_packet(&[
            ("user", "px"),
            ("application_name", "a"),
            ("application_name", "b"),
        ]);
        assert!(proxy_startup_flags(&application)?.duplicate_key);
        let walsender = startup_packet(&[("user", "px"), ("replication", "database")]);
        assert!(proxy_startup_flags(&walsender)?.replication);
        assert!(proxy_startup_flags(b"\0\0\0\x08\0\x03\0\0").is_err());
        Ok(())
    }

    fn startup_packet(fields: &[(&str, &str)]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&[0, 0, 0, 0]);
        bytes.extend_from_slice(&196608_i32.to_be_bytes());
        for (key, value) in fields {
            bytes.extend_from_slice(key.as_bytes());
            bytes.push(0);
            bytes.extend_from_slice(value.as_bytes());
            bytes.push(0);
        }
        bytes.push(0);
        let len = bytes.len() as u32;
        bytes[..4].copy_from_slice(&len.to_be_bytes());
        bytes
    }
}
