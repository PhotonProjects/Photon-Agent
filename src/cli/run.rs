//! The boot sequence.
//!
//! The order is deliberate. Configuration and logging first, so a failure
//! after that point is recorded. Then the hypervisor, because an agent that
//! cannot reach it has nothing to offer and should say so immediately rather
//! than serve an API that fails every call. Then the background work, and
//! only then the listener.
//!
//! Stopping the agent stops the agent. Machines keep running: they belong to
//! the hypervisor, not to this process, which is the whole reason the agent
//! can be restarted at any time.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use tokio_util::sync::CancellationToken;

use super::Cli;
use crate::config::{self, Config};
use crate::hypervisor::Backend;
use crate::machine::{Manager, sync};
use crate::network::Network;
use crate::router::{self, AppState};
use crate::stats::Collector;
use crate::{banner, jwt, logging, remote, utils};

pub fn run(cli: &Cli) -> Result<()> {
    // Pinned as early as possible: a token issued before this moment is
    // refused, because revocations live in memory and did not survive the
    // restart that would have covered it.
    jwt::mark_boot();

    if !cli.config.exists() {
        bail!(
            "the configuration file {} does not exist. Run `photon-agent configure` to fetch it from the Panel, \
             or `photon-agent config init` to write one",
            cli.config.display()
        );
    }
    let mut cfg = Config::load(&cli.config)?;
    if cli.debug {
        cfg.debug = true;
    }
    // Few workers on purpose: this process waits on the hypervisor's API, it
    // does not compute. Leaving cores to the guests is the point.
    let workers = match cfg.api.worker_threads {
        0 => std::thread::available_parallelism().map(|n| n.get()).unwrap_or(2).clamp(2, 4),
        n => n,
    };
    config::set(cfg);

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(workers)
        .max_blocking_threads(16)
        .thread_name("photon")
        .build()
        .context("unable to build the async runtime")?;
    let result = runtime.block_on(boot(cli));
    // Dropping the runtime would wait on every blocking job; a service
    // manager's stop timeout is shorter than a backup.
    runtime.shutdown_timeout(Duration::from_secs(5));
    result
}

async fn boot(cli: &Cli) -> Result<()> {
    banner::print(crate::VERSION);
    let cfg = config::get();

    let log_directory = Path::new(&cfg.system.log_directory);
    // A log directory that cannot be written is not fatal: under systemd the
    // console goes to the journal, which is enough to find out why.
    let _logs = match logging::init(cfg.debug, Some(log_directory)) {
        Ok(guard) => guard,
        Err(e) => {
            let guard = logging::init(cfg.debug, None)?;
            tracing::warn!(error = %e, directory = %log_directory.display(), "unable to write logs to disk, logging to the console only");
            guard
        }
    };
    tracing::info!(version = crate::VERSION, config = %cli.config.display(), "starting Photon Agent");

    std::fs::create_dir_all(&cfg.system.root_directory)
        .with_context(|| format!("unable to create {}", cfg.system.root_directory))?;

    // The hypervisor is reached before anything is served: an agent that
    // cannot talk to it has nothing to answer with, and failing here makes
    // the service manager say so instead of a hundred failing requests.
    let hypervisor = Arc::new(Backend::from_config(&cfg).context("unable to build the hypervisor driver")?);
    let info = hypervisor.info().await.context("unable to reach the hypervisor")?;
    tracing::info!(
        driver = hypervisor.driver_name(),
        version = %info.version,
        node = %info.node,
        nodes = info.nodes.len(),
        "connected to the hypervisor"
    );

    let network = Arc::new(Network::new(&cfg.network, Path::new(&cfg.system.root_directory))?);
    let panel = match remote::Client::is_configured() {
        true => Some(remote::Client::new()?),
        false => None,
    };
    let manager = Arc::new(Manager::new(Arc::clone(&hypervisor), Arc::clone(&network), panel));
    let stats = Collector::new(Arc::clone(&manager));

    let shutdown = CancellationToken::new();
    sync::boot(Arc::clone(&manager)).await;

    network.spawn_dhcp();
    tokio::spawn(sync::run(Arc::clone(&manager), Duration::from_secs(cfg.system.sync_interval)));
    tokio::spawn(Arc::clone(&stats).run(Duration::from_secs(cfg.system.stats_interval)));
    spawn_memory_release(shutdown.clone());

    // The certificate has to exist before the listener binds, which reads the
    // TLS settings as it starts.
    if cli.auto_tls {
        let Some(hostname) = cli.tls_hostname.clone() else {
            bail!("--auto-tls requires --tls-hostname");
        };
        let options = crate::acme::Options {
            hostname,
            email: cli.acme_email.clone(),
            directory_url: cli.acme_directory.clone(),
        };
        let paths = crate::acme::ensure_certificate(&options).await.context("unable to obtain a TLS certificate")?;
        config::update(|c| {
            c.api.ssl.enabled = true;
            c.api.ssl.cert = paths.cert.display().to_string();
            c.api.ssl.key = paths.key.display().to_string();
        });
        crate::acme::spawn_renewal(options, shutdown.clone());
    }

    let api = {
        let state = AppState { manager: Arc::clone(&manager), stats: Arc::clone(&stats) };
        let stopping = shutdown.clone();
        tokio::spawn(async move { router::serve(state, async move { stopping.cancelled().await }).await })
    };

    utils::sd_notify("READY=1");
    tracing::info!(port = cfg.api.port, "Photon Agent is ready");

    let reason = wait_for_signal(api).await;
    tracing::info!(reason, "shutting down");
    utils::sd_notify("STOPPING=1");
    shutdown.cancel();
    // A short pause so the tasks reacting to the cancellation — console close
    // frames, the last lease write — get to finish.
    tokio::time::sleep(Duration::from_millis(300)).await;

    if reason.starts_with("the api server") {
        bail!("the api server stopped unexpectedly ({reason})");
    }
    tracing::info!("goodbye, the machines keep running");
    Ok(())
}

/// Hands memory freed after a burst — a cluster listing, a console that just
/// closed — back to the system, so the node keeps it for its guests.
fn spawn_memory_release(shutdown: CancellationToken) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(120));
        tick.tick().await;
        loop {
            tokio::select! {
                _ = tick.tick() => { let _ = tokio::task::spawn_blocking(utils::release_memory).await; }
                _ = shutdown.cancelled() => break,
            }
        }
    });
}

/// Waits for a stop signal or for the API server to stop on its own.
///
/// A reason that starts with `the api server` makes the process exit non
/// zero, so that the systemd unit's `Restart=on-failure` brings it back.
async fn wait_for_signal(api: tokio::task::JoinHandle<Result<()>>) -> &'static str {
    tokio::pin!(api);
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => return "SIGINT",
            _ = terminate() => return "SIGTERM",
            result = &mut api => return match result {
                Ok(Ok(())) => "the api server stopped",
                Ok(Err(e)) => {
                    tracing::error!(error = %format!("{e:#}"), "the api server failed");
                    "the api server failed"
                }
                Err(_) => "the api server panicked",
            },
        }
    }
}

/// SIGTERM on Unix. A handler that cannot be installed leaves this pending
/// for ever rather than aborting the boot over it.
#[cfg(unix)]
async fn terminate() {
    use tokio::signal::unix::{SignalKind, signal};
    match signal(SignalKind::terminate()) {
        Ok(mut s) => {
            s.recv().await;
        }
        Err(e) => {
            tracing::warn!(error = %e, "unable to listen for SIGTERM");
            std::future::pending::<()>().await;
        }
    }
}

#[cfg(not(unix))]
async fn terminate() {
    std::future::pending::<()>().await;
}
