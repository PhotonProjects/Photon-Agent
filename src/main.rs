//! Photon Agent
//!
//! The hypervisor control plane of Photon Panel. It runs next to a
//! virtualisation host, drives its virtual machines and containers through the
//! host's own API, and exposes one HTTP/WebSocket API that the Panel and the
//! browser speak to.

/// Opt-in allocator (`--features mimalloc`). The tuned glibc allocator is the
/// default because mimalloc costs about 10 MiB more RSS at idle.
#[cfg(feature = "mimalloc")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

mod acme;
mod banner;
mod cli;
mod config;
mod hypervisor;
mod jwt;
mod logging;
mod machine;
mod network;
mod remote;
mod router;
mod stats;
mod utils;

/// Agent version from `Cargo.toml`, shown in the banner and sent in the user
/// agent of outgoing requests.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const APP_NAME: &str = "Photon Agent";

fn main() -> std::process::ExitCode {
    // Must run before any other thread exists (see its safety note).
    utils::tune_allocator();
    utils::init_crypto();
    utils::mark_start();
    cli::main()
}
