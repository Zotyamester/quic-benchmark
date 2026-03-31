use std::{error::Error, io, u64};

use clap::{Parser, ValueEnum};
use quinn::{
    TransportConfig, VarInt,
    congestion::{self, ControllerFactory},
    rustls::crypto::CryptoProvider,
};
use quinn_proto::EcnMode;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{
    client::danger,
    crypto::{verify_tls12_signature, verify_tls13_signature},
};

use std::sync::Arc;

#[derive(Debug)]
pub struct SkipServerVerification(Arc<CryptoProvider>);

impl SkipServerVerification {
    pub fn new() -> Arc<Self> {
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
/// Generates a public-private keypair represented as a tuple, i.e., like (pub, priv).
pub fn generate_self_signed_cert()
-> Result<(CertificateDer<'static>, PrivateKeyDer<'static>), Box<dyn Error>> {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;
    let cert_der = CertificateDer::from(cert.cert);
    let key: PrivateKeyDer = PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into();
    Ok((cert_der, key))
}

#[derive(Parser)]
pub struct CommonOpt {
    /// Configure the use of ECN administratively
    ///
    /// Note, that this does not guarantee that if ECN will actually be used as it is dependent
    /// on whether the path and the peer support it.
    #[clap(long = "ecn", default_value = "classic")]
    pub ecn: Ecn,
    /// Congestion algorithm to use
    #[clap(long = "congestion")]
    pub cong_alg: Option<CongestionAlgorithm>,
}

impl CommonOpt {
    pub fn build_transport_config(&self) -> io::Result<TransportConfig> {
        let mut transport = TransportConfig::default();

        if let Some(cong_alg) = self.cong_alg {
            transport.congestion_controller_factory(cong_alg.build());
        }

        transport.stream_receive_window(VarInt::MAX);

        transport.receive_window(VarInt::MAX);

        transport.send_window(u64::MAX);

        transport.enable_ecn(self.ecn.into());

        Ok(transport)
    }
}

#[derive(Clone, Copy, ValueEnum)]
pub enum Ecn {
    Disabled,
    Classic,
    L4S,
}

impl Into<EcnMode> for Ecn {
    fn into(self) -> EcnMode {
        match self {
            Ecn::Disabled => EcnMode::Disabled,
            Ecn::Classic => EcnMode::Classic,
            Ecn::L4S => EcnMode::L4S,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
pub enum CongestionAlgorithm {
    Cubic,
    Bbr,
    NewReno,
    Prague,
}

impl CongestionAlgorithm {
    pub fn build(self) -> Arc<dyn ControllerFactory + Send + Sync + 'static> {
        match self {
            Self::Cubic => Arc::new(congestion::CubicConfig::default()),
            Self::Bbr => Arc::new(congestion::BbrConfig::default()),
            Self::NewReno => Arc::new(congestion::NewRenoConfig::default()),
            Self::Prague => Arc::new(congestion::PragueConfig::default()),
        }
    }
}

pub fn throughput_in_mbps(size_in_bytes: usize, time_in_seconds: f64) -> f64 {
    size_in_bytes as f64 / time_in_seconds / 1_000_000.0
}

pub const N: usize = 10 * 1024 * 1024; // ~10M
pub const DATA: [u8; N] = [69; N];
