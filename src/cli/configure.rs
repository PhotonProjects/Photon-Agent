//! `photon-agent configure` — fetching this node's configuration from the
//! Panel.
//!
//! The Panel holds the node's identity and token; an operator should not have
//! to copy them by hand. What the Panel does *not* hold is how to reach the
//! hypervisor, because those credentials never leave the node — so anything
//! the fetched file leaves empty keeps the value already on disk.

use std::io::Write;

use anyhow::{Context, Result, bail};

use super::{Cli, ConfigureArgs};
use crate::config::Config;

pub fn run(cli: &Cli, args: &ConfigureArgs) -> Result<()> {
    if cli.config.exists() && !args.force {
        print!("{} already exists. Overwrite it? [y/N] ", cli.config.display());
        std::io::stdout().flush().ok();
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer).context("unable to read the answer")?;
        if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
            bail!("cancelled");
        }
    }

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("unable to build the async runtime")?;
    let fetched = runtime.block_on(fetch(args))?;

    // Whatever the node already knew about its hypervisor is kept: the Panel
    // has no business holding a root password for a Proxmox cluster, so it
    // sends none and the fetched file would otherwise blank them.
    let mut merged = fetched;
    if cli.config.exists()
        && let Ok(existing) = Config::load(&cli.config)
    {
        keep_local(&mut merged, &existing);
    }
    merged.normalise();
    merged.validate().context("the configuration the panel sent is not usable")?;
    merged.save(&cli.config)?;

    println!("wrote {}", cli.config.display());
    if merged.hypervisor.proxmox.token_id.is_empty() && merged.hypervisor.proxmox.username.is_empty() {
        println!("next: set the hypervisor credentials, for example");
        println!("  photon-agent config set hypervisor.proxmox.token_id 'photon@pve!agent'");
        println!("  photon-agent config set hypervisor.proxmox.token_secret '<secret>'");
    }
    Ok(())
}

/// Keeps the values only this node knows.
fn keep_local(fetched: &mut Config, existing: &Config) {
    let proxmox = &mut fetched.hypervisor.proxmox;
    if proxmox.token_id.is_empty() && proxmox.username.is_empty() {
        proxmox.token_id = existing.hypervisor.proxmox.token_id.clone();
        proxmox.token_secret = existing.hypervisor.proxmox.token_secret.clone();
        proxmox.username = existing.hypervisor.proxmox.username.clone();
        proxmox.password = existing.hypervisor.proxmox.password.clone();
    }
    if proxmox.node.is_empty() {
        proxmox.node = existing.hypervisor.proxmox.node.clone();
    }
    // Certificates the agent obtained itself are on this disk, not the
    // Panel's.
    if fetched.api.ssl.cert.is_empty() {
        fetched.api.ssl = existing.api.ssl.clone();
    }
    if fetched.system.timezone.is_empty() {
        fetched.system.timezone = existing.system.timezone.clone();
    }
}

async fn fetch(args: &ConfigureArgs) -> Result<Config> {
    let panel = args.panel.trim().trim_end_matches('/');
    if !(panel.starts_with("http://") || panel.starts_with("https://")) {
        bail!("the panel URL must start with http:// or https://");
    }
    let url = format!("{panel}/api/application/nodes/{}/configuration", args.node);

    let client = reqwest::Client::builder()
        .user_agent(format!("Photon Agent/v{}", crate::VERSION))
        .danger_accept_invalid_certs(args.insecure)
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .context("unable to build the HTTP client")?;

    let response = client
        .get(&url)
        .header(reqwest::header::AUTHORIZATION, format!("Bearer {}", args.token))
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
        .with_context(|| format!("unable to reach {url}"))?;

    let status = response.status();
    let body = response.text().await.context("unable to read the panel's answer")?;
    if !status.is_success() {
        // The three failures worth telling apart, because each has a
        // different fix and the Panel's body rarely says which.
        let hint = match status.as_u16() {
            401 | 403 => " (is the API key valid and allowed to read nodes?)",
            404 => " (is the node identifier right?)",
            _ => "",
        };
        bail!("the panel answered {status}{hint}: {}", body.chars().take(256).collect::<String>());
    }

    // The Panel serves the file as YAML; JSON parses as YAML too, so a Panel
    // that answers JSON works without a second code path.
    serde_yaml::from_str(&body).context("unable to read the configuration the panel sent")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hypervisor_credentials_are_never_blanked_by_the_panel() {
        let mut existing = Config::default();
        existing.hypervisor.proxmox.token_id = "photon@pve!agent".into();
        existing.hypervisor.proxmox.token_secret = "secret".into();
        existing.hypervisor.proxmox.node = "pve01".into();
        existing.api.ssl.cert = "/var/lib/photon-agent/certificates/node.crt".into();
        existing.system.timezone = "Europe/Paris".into();

        let mut fetched = Config { token: "new".into(), ..Default::default() };
        keep_local(&mut fetched, &existing);

        assert_eq!(fetched.token, "new", "what the panel does own is applied");
        assert_eq!(fetched.hypervisor.proxmox.token_id, "photon@pve!agent");
        assert_eq!(fetched.hypervisor.proxmox.token_secret, "secret");
        assert_eq!(fetched.hypervisor.proxmox.node, "pve01");
        assert_eq!(fetched.api.ssl.cert, "/var/lib/photon-agent/certificates/node.crt");
        assert_eq!(fetched.system.timezone, "Europe/Paris");
    }

    #[test]
    fn credentials_the_panel_does_send_are_not_overwritten() {
        let mut existing = Config::default();
        existing.hypervisor.proxmox.token_id = "old@pve!agent".into();

        let mut fetched = Config::default();
        fetched.hypervisor.proxmox.token_id = "new@pve!agent".into();
        fetched.hypervisor.proxmox.token_secret = "fresh".into();
        keep_local(&mut fetched, &existing);

        assert_eq!(fetched.hypervisor.proxmox.token_id, "new@pve!agent");
        assert_eq!(fetched.hypervisor.proxmox.token_secret, "fresh");
    }
}
