use std::{
    error::Error,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Instant,
};

use clap::Parser;
use quinn::{
    ClientConfig, Endpoint, TransportConfig,
    crypto::rustls::{NoInitialCipherSuite, QuicClientConfig},
};
use tokio::io::AsyncWriteExt;
use url::Url;

use crate::common::{CommonOpt, SkipServerVerification, throughput_in_mbps};

#[derive(Parser)]
#[command(version, about, long_about = None)]
pub struct Opt {
    /// Host to connect to
    #[clap(default_value = "perf://localhost:4443")]
    host: Url,
    /// Override DNS resolution for host
    #[clap(long)]
    ip: Option<IpAddr>,
    /// Size of transferred data in bytes (default: 1048576, i.e., 1 MB)
    #[clap(long, default_value = "1048576")]
    data_size: u64,
    /// Common options
    #[command(flatten)]
    common: CommonOpt,
}

impl Opt {
    async fn destination(&self) -> Result<(&str, SocketAddr), Box<dyn Error + 'static>> {
        let host = self
            .host
            .host_str()
            .ok_or_else(|| Box::<dyn Error>::from("no host in url"))?;
        let port = self.host.port().unwrap_or(443);
        let addr = match self.ip {
            None => tokio::net::lookup_host(format!("{host}:{port}"))
                .await?
                .next()
                .unwrap(),
            Some(ip) => SocketAddr::new(ip, port),
        };
        Ok((host, addr))
    }
}

pub fn generate_client_config(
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

pub async fn run(opt: Opt) -> Result<(), Box<dyn Error>> {
    if opt.host.scheme() != "perf" {
        return Err("Invalid scheme".into());
    }

    let (host, addr) = opt.destination().await?;
    println!("Running client connecting to {:?}", addr);

    let client_config = generate_client_config(opt.common.build_transport_config()?)?;
    let endpoint = Endpoint::client((Ipv6Addr::UNSPECIFIED, 0).into())?;
    let connection = endpoint.connect_with(client_config, addr, host)?.await?;

    let mut stream = connection.open_uni().await?;

    stream.write_u64(opt.data_size).await?;

    let bytes = opt.data_size.try_into()?;
    let chunk_size = connection.max_datagram_size().unwrap_or(1200);
    let chunk = vec![42u8; chunk_size];

    let start = Instant::now();
    let mut offset = 0;
    while offset < bytes {
        let actual_chunk_size = chunk_size.min(bytes - offset);

        let period_start = Instant::now();
        stream.write_all(&chunk[..actual_chunk_size]).await?;
        let elapsed_in_period = period_start.elapsed();

        let time = elapsed_in_period.as_nanos() as f64 / 1e9;
        let throughput = throughput_in_mbps(actual_chunk_size, time);
        println!(
            "Period: Transmitted {} bytes in {} seconds ({} Mbps)",
            actual_chunk_size, time, throughput
        );

        offset += chunk_size;
    }
    let elapsed = start.elapsed();

    stream.finish().unwrap();
    _ = stream.stopped().await;

    let time = elapsed.as_nanos() as f64 / 1e9;
    let throughput = throughput_in_mbps(bytes, time);

    println!(
        "Transmitted {} bytes in {} seconds ({} Mbps)",
        bytes, time, throughput
    );

    connection.close(0u32.into(), b"done");

    endpoint.wait_idle().await;

    Ok(())
}
