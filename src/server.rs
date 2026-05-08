use std::{error::Error, net::SocketAddr, time::Instant};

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
    let server_config = generate_server_config()?;

    let endpoint = Endpoint::server(server_config, opt.listen)?;

    println!("Running server at address {:?}", opt.listen);

    while let Some(conn) = endpoint.accept().await {
        let connection = conn.await?;
        println!("{} connected", connection.remote_address());

        let mut stream = connection.accept_uni().await?;

        let n = stream.read_u64().await?.try_into()?;

        println!("Begin reading");
        let mut data = vec![0; n];

        let start = Instant::now();
        stream.read_exact(&mut data).await?;
        let elapsed = start.elapsed();

        println!("Done reading");

        let bytes = data.len();
        let time = elapsed.as_nanos() as f64 / 1e9;
        let throughput = throughput_in_mbps(bytes, time);

        println!(
            "Received {} bytes in {} seconds ({} Mbps)",
            bytes, time, throughput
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
