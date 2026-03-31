use std::{error::Error, net::SocketAddr, time::Instant};

use clap::Parser;
use quinn::{Endpoint, ServerConfig};

use crate::common::{CommonOpt, DATA, N, generate_self_signed_cert, throughput_in_mbps};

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

        println!("Begin reading");
        let mut data = vec![0; N];

        let start = Instant::now();
        stream.read_exact(&mut data).await?;
        let elapsed = start.elapsed();

        println!("Done reading");

        if data != DATA {
            panic!("corrupted data bytes");
        }

        let bytes = DATA.len();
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
