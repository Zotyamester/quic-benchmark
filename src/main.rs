use std::{
    error::Error,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Instant,
};

use quinn::{
    ClientConfig, Endpoint, ServerConfig, TransportConfig,
    congestion::CubicConfig,
    crypto::rustls::{NoInitialCipherSuite, QuicClientConfig},
    rustls::crypto::CryptoProvider,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{
    client::danger,
    crypto::{verify_tls12_signature, verify_tls13_signature},
};
use tokio::select;

use std::sync::Arc;

#[derive(Debug)]
struct SkipServerVerification(Arc<CryptoProvider>);

impl SkipServerVerification {
    fn new() -> Arc<Self> {
        Arc::new(Self(Arc::new(rustls::crypto::ring::default_provider())))
    }
}

impl danger::ServerCertVerifier for SkipServerVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<danger::ServerCertVerified, rustls::Error> {
        Ok(danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<danger::HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<danger::HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn generate_client_config(
    transport: TransportConfig,
) -> Result<ClientConfig, NoInitialCipherSuite> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let crypto = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(SkipServerVerification::new())
        .with_no_client_auth();

    let mut client_config = ClientConfig::new(Arc::new(QuicClientConfig::try_from(crypto)?));

    client_config.transport_config(Arc::new(transport));

    Ok(client_config)
}

/// Generates a public-private keypair represented as a tuple, i.e., like (pub, priv).
fn generate_self_signed_cert()
-> Result<(CertificateDer<'static>, PrivateKeyDer<'static>), Box<dyn Error>> {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;
    let cert_der = CertificateDer::from(cert.cert);
    let key: PrivateKeyDer = PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into();
    Ok((cert_der, key))
}

const SERVER_NAME: &str = "localhost";
const LOCALHOST_V4: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const CLIENT_ADDR: SocketAddr = SocketAddr::new(LOCALHOST_V4, 5000);
const SERVER_ADDR: SocketAddr = SocketAddr::new(LOCALHOST_V4, 5001);

async fn make_server(config: ServerConfig) -> Result<Endpoint, Box<dyn Error>> {
    let endpoint = Endpoint::server(config, SERVER_ADDR)?;

    Ok(endpoint)
}

async fn client(config: ClientConfig) -> Result<Endpoint, Box<dyn Error>> {
    let endpoint = Endpoint::client(CLIENT_ADDR)?;
    endpoint.set_default_client_config(config);

    Ok(endpoint)
}

const DATA: [u8; 1024 * 1024] = [69; 1024 * 1024];

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let (cert, key) = generate_self_signed_cert()?;
    let cert_chain = vec![cert]; // since the cert is self-signed, the chain is composed of that cert itself

    let server_config = ServerConfig::with_single_cert(cert_chain, key)?;
    let server_task = tokio::spawn(async move {
        let endpoint = make_server(server_config).await.unwrap(); // TODO: better error checking

        while let Some(conn) = endpoint.accept().await {
            let connection = conn.await.unwrap(); // TODO: better error checking

            let mut stream = connection.accept_uni().await.unwrap(); // TODO: better error checking

            let start = Instant::now();

            let mut data: [u8; 1024 * 1024] = [0; 1024 * 1024];
            stream.read_exact(&mut data).await.unwrap(); // TODO: better error checking

            let elapsed = start.elapsed();

            if data != DATA {
                panic!("corrupted data bytes");
            }

            let bytes = DATA.len();
            let time = elapsed.as_nanos() as f64 / 1e9;

            println!("Received {} bytes in {} seconds", bytes, time);
        }
    });

    let mut transport_config = TransportConfig::default();
    transport_config.congestion_controller_factory(Arc::new(CubicConfig::default()));

    let client_config = generate_client_config(transport_config)?;
    let client_task = tokio::spawn(async move {
        let endpoint = client(client_config).await.unwrap(); // TODO: better error checking

        let connection = endpoint
            .connect(SERVER_ADDR, SERVER_NAME)
            .unwrap()
            .await
            .unwrap(); // TODO: better error checking

        let mut stream = connection.open_uni().await.unwrap();

        let start = Instant::now();

        stream.write_all(&DATA).await.unwrap(); // TODO: better error checking
        stream.finish().unwrap();

        let elapsed = start.elapsed();

        let bytes = DATA.len();
        let time = elapsed.as_nanos() as f64 / 1e9;

        println!("Transmitted {} bytes in {} seconds", bytes, time);
    });

    select! {
        _ = server_task => {}
        _ = client_task => {}
    };

    Ok(())
}
