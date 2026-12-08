use std::net::IpAddr;

use super::ConfigValidationError;
use crate::config::Config;

fn invalid(field: &str, message: impl Into<String>) -> ConfigValidationError {
    ConfigValidationError::InvalidReplicas {
        field: field.to_string(),
        message: message.into(),
    }
}

fn valid_hostname(host: &str) -> bool {
    host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

/// Checked only while replicas are enabled; a disabled section may hold anything.
pub(super) fn validate_replicas(config: &Config) -> Result<(), ConfigValidationError> {
    let replicas = &config.replicas;
    if !replicas.enabled {
        return Ok(());
    }
    if !config.postgres.enabled {
        return Err(invalid(
            "enabled",
            "requires the postgres listener (postgres.enabled) to be on",
        ));
    }
    let host = replicas.public_host.trim();
    if host.is_empty() {
        return Err(invalid(
            "public_host",
            "must name the host clients use to reach this node",
        ));
    }
    if host != replicas.public_host {
        return Err(invalid(
            "public_host",
            "must not have surrounding whitespace",
        ));
    }
    match host.parse::<IpAddr>() {
        Ok(ip) => {
            if ip.to_canonical().is_unspecified() {
                return Err(invalid(
                    "public_host",
                    format!("{host} is a wildcard address clients cannot connect to"),
                ));
            }
        }
        Err(_) => {
            if !valid_hostname(host) {
                return Err(invalid(
                    "public_host",
                    format!("{host:?} must be an IP address or a DNS name without scheme or port"),
                ));
            }
        }
    }
    if replicas.public_port == Some(0) {
        return Err(invalid("public_port", "must be between 1 and 65535"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ReplicasConfig;

    fn enabled() -> Config {
        Config {
            replicas: ReplicasConfig {
                enabled: true,
                public_host: "db.example.com".into(),
                public_port: None,
            },
            ..Config::default()
        }
    }

    #[track_caller]
    fn rejects(change: impl FnOnce(&mut Config), field: &str) {
        let mut config = enabled();
        change(&mut config);
        match validate_replicas(&config) {
            Err(ConfigValidationError::InvalidReplicas { field: actual, .. }) => {
                assert_eq!(actual, field);
            }
            other => panic!("expected {field} to be rejected, got {other:?}"),
        }
    }

    #[test]
    fn disabled_by_default_and_nothing_is_checked_while_off() {
        let config = Config::default();
        assert!(!config.replicas.enabled);
        assert!(config.replicas.public_host.is_empty());
        assert_eq!(config.replicas.public_port, None);

        let mut junk = Config::default();
        junk.replicas.public_host = "http://0.0.0.0:1".into();
        junk.replicas.public_port = Some(0);
        junk.postgres.enabled = false;
        assert!(validate_replicas(&junk).is_ok());
    }

    #[test]
    fn accepts_valid_endpoints() {
        assert!(validate_replicas(&enabled()).is_ok());
        for host in [
            "203.0.113.7",
            "2001:db8::1",
            "db-1.eu.example.com",
            "localhost",
        ] {
            let mut config = enabled();
            config.replicas.public_host = host.into();
            config.replicas.public_port = Some(6432);
            assert!(validate_replicas(&config).is_ok(), "{host}");
        }
    }

    #[test]
    fn rejects_each_invalid_setting() {
        rejects(|c| c.postgres.enabled = false, "enabled");
        rejects(|c| c.replicas.public_host = String::new(), "public_host");
        rejects(|c| c.replicas.public_host = "  ".into(), "public_host");
        rejects(
            |c| c.replicas.public_host = " db.example.com".into(),
            "public_host",
        );
        rejects(|c| c.replicas.public_host = "0.0.0.0".into(), "public_host");
        rejects(|c| c.replicas.public_host = "::".into(), "public_host");
        rejects(
            |c| c.replicas.public_host = "::ffff:0.0.0.0".into(),
            "public_host",
        );
        rejects(
            |c| c.replicas.public_host = "db.example.com:5432".into(),
            "public_host",
        );
        rejects(
            |c| c.replicas.public_host = "https://db.example.com".into(),
            "public_host",
        );
        rejects(
            |c| c.replicas.public_host = "db..example.com".into(),
            "public_host",
        );
        rejects(
            |c| c.replicas.public_host = "-db.example.com".into(),
            "public_host",
        );
        rejects(
            |c| c.replicas.public_host = "db_1.example.com".into(),
            "public_host",
        );
        rejects(|c| c.replicas.public_port = Some(0), "public_port");
    }

    #[test]
    fn unknown_keys_under_replicas_are_rejected() {
        assert!(
            yaml_serde::from_str::<Config>("replicas:\n  enabled: true\n  bogus: 1\n").is_err()
        );
        let config: Config =
            yaml_serde::from_str("replicas:\n  enabled: true\n  public_host: db.example.com\n")
                .expect("known keys parse");
        assert!(config.replicas.enabled);
    }
}
