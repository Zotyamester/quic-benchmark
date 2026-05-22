use std::{error::Error, net::SocketAddr, time::Instant};

use bytes::Bytes;
use clap::Parser;
use quinn::{Endpoint, ServerConfig};
use tokio::io::AsyncReadExt;

use crate::common::{CommonOpt, generate_self_signed_cert, throughput_in_mbps};

#[derive(Parser)]
#[command(version, about, long_about = None)]
pub struct Opt {
    /// Address to bind to
    #[clap(default_value = "[::]:4443")]
    listen: SocketAddr,
    /// Common options
    #[command(flatten)]
    common: CommonOpt,
}

pub fn generate_server_config() -> Result<ServerConfig, rustls::Error> {
    let (cert, key) = generate_self_signed_cert().unwrap();
    let cert_chain = vec![cert]; // since the cert is self-signed, the chain is composed of that cert itself

    ServerConfig::with_single_cert(cert_chain, key)
}

pub async fn run(opt: Opt) -> Result<(), Box<dyn Error>> {
    let mut server_config = generate_server_config()?;
    server_config.transport_config(std::sync::Arc::new(opt.common.build_transport_config()?));

    let std_sock = std::net::UdpSocket::bind(opt.listen)?;
    let socket = socket2::Socket::from(std_sock);
    socket.set_recv_buffer_size(128 * 1024 * 1024)?; // 128 MiB
    socket.set_send_buffer_size(128 * 1024 * 1024)?; // 128 MiB
    let std_sock: std::net::UdpSocket = socket.into();

    let endpoint = Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(server_config),
        std_sock,
        std::sync::Arc::new(quinn::TokioRuntime),
    )?;

    println!("Running server at address {:?}", opt.listen);

    while let Some(conn) = endpoint.accept().await {
        let connection = conn.await?;
        println!("{} connected", connection.remote_address());

        let mut stream = connection.accept_uni().await?;

        let n: usize = stream.read_u64().await?.try_into()?;

        let start = Instant::now();

        #[rustfmt::skip]
        let mut bufs = [
            Bytes::new(), Bytes::new(), Bytes::new(), Bytes::new(),
            Bytes::new(), Bytes::new(), Bytes::new(), Bytes::new(),
            Bytes::new(), Bytes::new(), Bytes::new(), Bytes::new(),
            Bytes::new(), Bytes::new(), Bytes::new(), Bytes::new(),
            Bytes::new(), Bytes::new(), Bytes::new(), Bytes::new(),
            Bytes::new(), Bytes::new(), Bytes::new(), Bytes::new(),
            Bytes::new(), Bytes::new(), Bytes::new(), Bytes::new(),
            Bytes::new(), Bytes::new(), Bytes::new(), Bytes::new(),
        ];
        while stream.read_chunks(&mut bufs[..]).await?.is_some() {}

        let elapsed = start.elapsed();

        let time = elapsed.as_nanos() as f64 / 1e9;
        let throughput = throughput_in_mbps(n, time);

        println!(
            "Received {} bytes in {} seconds ({} Mbps)",
            n, time, throughput
        );
    }

    tokio::select! {
        _ = tokio::signal::ctrl_c() => {
            endpoint.close(0u32.into(), b"done");
        }
    }

    endpoint.wait_idle().await;

    Ok(())
}
