use std::{
    error::Error,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Instant,
};

use bytes::Bytes;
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

    let std_sock = std::net::UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0))?;
    let socket = socket2::Socket::from(std_sock);
    socket.set_recv_buffer_size(64 * 1024 * 1024)?; // 20 MiB
    socket.set_send_buffer_size(64 * 1024 * 1024)?; // 20 MiB
    let std_sock: std::net::UdpSocket = socket.into();

    let endpoint = Endpoint::new(
        quinn::EndpointConfig::default(),
        None,
        std_sock,
        std::sync::Arc::new(quinn::TokioRuntime),
    )?;

    let connection = endpoint.connect_with(client_config, addr, host)?.await?;

    let mut stream = connection.open_uni().await?;

    stream.write_u64(opt.data_size).await?;

    let bytes = opt.data_size.try_into()?;
    let chunk_size = 64 * 1024; // 64 KiB chunk
    let chunk = Bytes::from(vec![42u8; chunk_size]);

    let start = Instant::now();

    let mut remaining: u64 = opt.data_size.try_into()?;
    while remaining > 0 {
        let chunk_len = remaining.min(chunk.len() as u64) as usize;
        stream.write_chunk(chunk.slice(0..chunk_len)).await?;
        remaining -= chunk_len as u64;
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
