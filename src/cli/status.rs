//! `photon-agent status` and `photon-agent diagnostics`.
//!
//! `status` asks the running agent, which is how to tell whether it is up at
//! all. `diagnostics` asks nothing and starts nothing: it reads the
//! configuration and tries the hypervisor itself, which is what is needed
//! precisely when the agent will not start.

use anyhow::{Context, Result};
use serde_json::Value;

use super::Cli;
use crate::config::{self, Config};
use crate::hypervisor::Backend;
use crate::utils::{human_bytes, human_duration};

/// Asks the running agent what it is doing.
pub fn run(cli: &Cli) -> Result<()> {
    let cfg = Config::load(&cli.config)?;
    config::set(cfg.clone());

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("unable to build the async runtime")?;
    let system: Value = runtime.block_on(ask(&cfg, "/api/system"))?;

    println!("{} v{}", system["name"].as_str().unwrap_or("Photon Agent"), system["version"].as_str().unwrap_or("?"));
    println!("  uptime:     {}", human_duration(system["uptime"].as_u64().unwrap_or(0)));
    println!(
        "  hypervisor: {} {} on {}",
        system["driver"].as_str().unwrap_or("?"),
        system["hypervisor"]["version"].as_str().unwrap_or("?"),
        system["hypervisor"]["node"].as_str().unwrap_or("?")
    );

    match runtime.block_on(ask::<Value>(&cfg, "/api/system/utilization")) {
        Ok(usage) => {
            let node = &usage["node"];
            println!(
                "  cpu:        {:.1}% of {} cores",
                node["cpu"].as_f64().unwrap_or(0.0) * 100.0,
                node["cpu_count"].as_u64().unwrap_or(0)
            );
            println!(
                "  memory:     {} of {}",
                human_bytes(node["memory_used"].as_u64().unwrap_or(0)),
                human_bytes(node["memory_total"].as_u64().unwrap_or(0))
            );
            let machines = usage["machines"].as_array().map(Vec::len).unwrap_or(0);
            let running = usage["machines"]
                .as_array()
                .map(|all| all.iter().filter(|m| m["state"] == "running").count())
                .unwrap_or(0);
            println!("  machines:   {running} running of {machines}");
        }
        // Normal in the first seconds of a restart.
        Err(e) => println!("  machines:   not measured yet ({e})"),
    }
    Ok(())
}

/// Checks everything without starting anything.
pub fn diagnostics(cli: &Cli) -> Result<()> {
    let cfg = Config::load(&cli.config).inspect_err(|_| {
        eprintln!("the configuration could not be read, which is itself the diagnosis");
    })?;
    config::set(cfg.clone());

    println!("Photon Agent v{}", crate::VERSION);
    println!("  configuration: {} (valid)", cli.config.display());
    println!("  node uuid:     {}", blank_or(&cfg.uuid));
    println!("  panel:         {}", blank_or(&cfg.remote));
    println!(
        "  api:           {}:{} ({})",
        cfg.api.host,
        cfg.api.port,
        if cfg.api.ssl.enabled { "https" } else { "http" }
    );
    println!("  endpoint:      {}", cfg.hypervisor.proxmox.endpoint);
    println!(
        "  credentials:   {}",
        match (cfg.hypervisor.proxmox.uses_token(), cfg.hypervisor.proxmox.username.is_empty()) {
            (true, _) => "api token",
            (false, false) => "username and password",
            (false, true) => "none - the agent cannot drive this hypervisor",
        }
    );
    println!("  dhcp:          {}", if cfg.network.dhcp.enabled { "on" } else { "off" });
    println!("  address pools: {}", cfg.network.pools.len());

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("unable to build the async runtime")?;
    runtime.block_on(async {
        let backend = match Backend::from_config(&cfg) {
            Ok(backend) => backend,
            Err(e) => {
                println!("  hypervisor:    unusable ({e:#})");
                return;
            }
        };
        match backend.info().await {
            Ok(info) => {
                println!("  hypervisor:    reachable, {} {}", info.driver, info.version);
                println!("  cluster:       {}", info.cluster.as_deref().unwrap_or("standalone"));
                println!("  nodes:         {}", info.nodes.join(", "));
                match backend.list().await {
                    Ok(machines) => println!("  machines:      {}", machines.len()),
                    Err(e) => println!("  machines:      unreadable ({e})"),
                }
            }
            // The whole point of this command: say which of the many ways it
            // can fail actually happened.
            Err(e) => println!("  hypervisor:    unreachable ({e})"),
        }
    });
    Ok(())
}

/// Calls the agent's own API on loopback with the node token.
async fn ask<T: serde::de::DeserializeOwned>(cfg: &Config, path: &str) -> Result<T> {
    let scheme = if cfg.api.ssl.enabled { "https" } else { "http" };
    // Always loopback: `api.host` may be a wildcard, and a node asking itself
    // over its public address would depend on its own firewall.
    let url = format!("{scheme}://127.0.0.1:{}{path}", cfg.api.port);
    let client = reqwest::Client::builder()
        .user_agent(format!("Photon Agent/v{}", crate::VERSION))
        // The node's own certificate is often issued for its public name, not
        // for loopback, and this request never leaves the machine.
        .danger_accept_invalid_certs(true)
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .context("unable to build the HTTP client")?;

    let response = client
        .get(&url)
        .header(reqwest::header::AUTHORIZATION, format!("Bearer {}", cfg.token))
        .send()
        .await
        .with_context(|| format!("unable to reach the agent at {url}, is it running?"))?;
    let status = response.status();
    let body = response.text().await.context("unable to read the agent's answer")?;
    if !status.is_success() {
        anyhow::bail!("the agent answered {status}: {}", body.chars().take(200).collect::<String>());
    }
    serde_json::from_str(&body).context("unable to read the agent's answer")
}

fn blank_or(value: &str) -> &str {
    if value.trim().is_empty() { "not set" } else { value }
}
