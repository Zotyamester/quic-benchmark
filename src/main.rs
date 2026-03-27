use std::error::Error;

use clap::{Parser, Subcommand};

mod client;
mod common;
mod server;

#[derive(Parser)]
#[clap(long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    Server(server::Opt),
    Client(client::Opt),
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let cli = Cli::parse();

    let result = match cli.command {
        Commands::Server(opt) => server::run(opt).await,
        Commands::Client(opt) => client::run(opt).await,
    };

    if let Err(e) = result {
        println!("Err: {:#}", e);
    }

    Ok(())
}
