use std::io;
use std::net::{IpAddr, SocketAddr};

use clap::Parser;
use spr_tvc_decryption_service::{
    serve, ConcurrencyLimits, Release, Service, DEFAULT_BIND_PORT, DEFAULT_MAX_IN_FLIGHT,
    DEFAULT_MAX_IN_FLIGHT_PER_PROJECT,
};

// Static musl builds serialize concurrent allocations behind mallocng's global
// lock (`__malloc_lock`); mimalloc keeps per-thread free lists lock-free across
// multi-vCPU Nitro enclaves.
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[derive(Debug, Parser)]
#[command(name = "spr-tvc-decryption-service")]
struct Cli {
    #[arg(long, default_value = "127.0.0.1")]
    host: IpAddr,

    #[arg(long, default_value_t = DEFAULT_BIND_PORT)]
    port: u16,

    #[arg(long, default_value_t = DEFAULT_MAX_IN_FLIGHT)]
    max_in_flight: usize,

    #[arg(long, default_value_t = DEFAULT_MAX_IN_FLIGHT_PER_PROJECT)]
    max_in_flight_per_project: usize,

    #[command(flatten)]
    release: Release,
}

#[tokio::main]
async fn main() -> io::Result<()> {
    let cli = Cli::parse();
    let service = Service::load(cli.release)?.with_concurrency_limits(ConcurrencyLimits {
        max_in_flight: cli.max_in_flight,
        max_in_flight_per_project: cli.max_in_flight_per_project,
    })?;
    let listener = tokio::net::TcpListener::bind(SocketAddr::new(cli.host, cli.port)).await?;
    serve(listener, service).await
}
