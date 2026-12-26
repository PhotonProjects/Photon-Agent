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

mod banner;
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

    banner::print(VERSION);
    let path = config::path();
    match config::Config::load(&path) {
        Ok(cfg) => {
            println!("  configuration: {}", path.display());
            println!("  hypervisor:    {} at {}", cfg.hypervisor.driver, cfg.hypervisor.proxmox.endpoint);
            std::process::ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("\x1b[1;31merror:\x1b[0m {e:#}");
            std::process::ExitCode::FAILURE
        }
    }
}
