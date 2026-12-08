use std::{fs::File, io::BufReader, sync::Arc};

use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use tokio_rustls::TlsAcceptor;

#[derive(Debug, thiserror::Error)]
pub enum GatewayTlsError {
    #[error("failed to open TLS cert {path}: {source}")]
    OpenCert {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to open TLS key {path}: {source}")]
    OpenKey {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to read TLS cert {path}: {source}")]
    ReadCert {
        path: String,
        #[source]
        source: rustls_pki_types::pem::Error,
    },
    #[error("failed to read TLS key {path}: {source}")]
    ReadKey {
        path: String,
        #[source]
        source: rustls_pki_types::pem::Error,
    },
    #[error("TLS cert file {path} did not contain any certificates")]
    EmptyCert { path: String },
    #[error("TLS key file {path} did not contain a private key")]
    EmptyKey { path: String },
    #[error("TLS server config failed: {0}")]
    Config(#[from] rustls::Error),
}

pub fn acceptor(cert_path: &str, key_path: &str) -> Result<TlsAcceptor, GatewayTlsError> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let certs = load_certs(cert_path)?;
    let key = load_key(key_path)?;
    let mut config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    // One certificate can serve every configured database listener. ALPN is
    // optional for the traditional handshakes, required by PostgreSQL direct
    // TLS, and expected by gRPC/HTTP clients.
    config.alpn_protocols = vec![b"postgresql".to_vec(), b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(config)))
}

fn load_certs(path: &str) -> Result<Vec<CertificateDer<'static>>, GatewayTlsError> {
    let file = File::open(path).map_err(|source| GatewayTlsError::OpenCert {
        path: path.to_string(),
        source,
    })?;
    let reader = BufReader::new(file);
    let certs = CertificateDer::pem_reader_iter(reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|source| GatewayTlsError::ReadCert {
            path: path.to_string(),
            source,
        })?;
    if certs.is_empty() {
        return Err(GatewayTlsError::EmptyCert {
            path: path.to_string(),
        });
    }
    Ok(certs)
}

fn load_key(path: &str) -> Result<PrivateKeyDer<'static>, GatewayTlsError> {
    let file = File::open(path).map_err(|source| GatewayTlsError::OpenKey {
        path: path.to_string(),
        source,
    })?;
    let reader = BufReader::new(file);
    PrivateKeyDer::from_pem_reader(reader).map_err(|source| match source {
        rustls_pki_types::pem::Error::NoItemsFound => GatewayTlsError::EmptyKey {
            path: path.to_string(),
        },
        source => GatewayTlsError::ReadKey {
            path: path.to_string(),
            source,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{CertificateParams, KeyPair, SignatureAlgorithm};
    use rustls::{ClientConfig, NamedGroup, RootCertStore, crypto::aws_lc_rs};

    async fn handshake(
        signing_algorithm: &'static SignatureAlgorithm,
        client_provider: rustls::crypto::CryptoProvider,
    ) -> anyhow::Result<NamedGroup> {
        let dir = tempfile::tempdir()?;
        let key = KeyPair::generate_for(signing_algorithm)?;
        let cert = CertificateParams::new(vec!["localhost".to_owned()])?.self_signed(&key)?;
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");
        std::fs::write(&cert_path, cert.pem())?;
        std::fs::write(&key_path, key.serialize_pem())?;
        let server = acceptor(&cert_path.to_string_lossy(), &key_path.to_string_lossy())?;
        let mut roots = RootCertStore::empty();
        roots.add(cert.der().clone())?;
        let client = ClientConfig::builder_with_provider(Arc::new(client_provider))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let client = tokio_rustls::TlsConnector::from(Arc::new(client));
        let (a, b) = tokio::io::duplex(64 * 1024);
        let (_, connection) =
            tokio::try_join!(server.accept(a), client.connect("localhost".try_into()?, b))?;
        Ok(connection
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .expect("full handshake negotiated a key exchange")
            .name())
    }

    #[tokio::test]
    async fn ml_dsa_certificate_negotiates_hybrid_key_exchange() -> anyhow::Result<()> {
        let group = handshake(&rcgen::PKCS_ML_DSA_65, aws_lc_rs::default_provider()).await?;
        assert_eq!(group, NamedGroup::X25519MLKEM768);
        Ok(())
    }

    #[tokio::test]
    async fn rsa_certificate_still_works_with_classical_key_exchange() -> anyhow::Result<()> {
        let mut client = aws_lc_rs::default_provider();
        client.kx_groups = vec![aws_lc_rs::kx_group::X25519];
        let group = handshake(&rcgen::PKCS_RSA_SHA256, client).await?;
        assert_eq!(group, NamedGroup::X25519);
        Ok(())
    }
}
