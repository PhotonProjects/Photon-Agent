//! The command line.
//!
//! `photon-agent` with no subcommand runs the agent, which is what the
//! systemd unit does. Everything else exists so that a node can be set up,
//! inspected and repaired without a Panel in front of it.

mod config_cmd;
mod configure;
mod run;
mod status;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use crate::config;

#[derive(Parser, Debug)]
#[command(
    name = "photon-agent",
    version = crate::VERSION,
    about = "Photon Agent - the hypervisor control plane for Photon Panel",
    disable_help_subcommand = true
)]
pub struct Cli {
    /// Path of the configuration file.
    #[arg(short, long, global = true, default_value = "/etc/photon/agent.yml", env = "PHOTON_AGENT_CONFIG")]
    pub config: PathBuf,

    /// Enables debug logging.
    #[arg(long, global = true)]
    pub debug: bool,

    /// Accepts invalid TLS certificates when talking to the Panel (unsafe).
    #[arg(long, global = true)]
    pub ignore_certificate_errors: bool,

    /// Obtains and renews a TLS certificate for the API automatically
    /// (ACME HTTP-01, port 80 must be reachable). Requires --tls-hostname.
    #[arg(long)]
    pub auto_tls: bool,

    /// Public hostname of this node, used with --auto-tls.
    #[arg(long)]
    pub tls_hostname: Option<String>,

    /// Contact e-mail registered with the ACME account.
    #[arg(long)]
    pub acme_email: Option<String>,

    /// ACME directory URL. Defaults to Let's Encrypt production.
    #[arg(long)]
    pub acme_directory: Option<String>,

    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Starts the agent (the default when no subcommand is given).
    Run,
    /// Fetches this node's configuration from the Panel and writes it to disk.
    Configure(ConfigureArgs),
    /// Inspects or edits the configuration file.
    #[command(subcommand)]
    Config(ConfigCommand),
    /// Shows what a running agent is doing.
    Status,
    /// Checks the configuration and the hypervisor without starting anything.
    Diagnostics,
    /// Prints version information.
    Version,
}

#[derive(clap::Args, Debug)]
pub struct ConfigureArgs {
    /// Base URL of the Panel, for example https://panel.example.com.
    #[arg(short, long)]
    pub panel: String,
    /// Application API key with read access to nodes.
    #[arg(short, long)]
    pub token: String,
    /// Identifier of this node on the Panel.
    #[arg(short, long)]
    pub node: String,
    /// Overwrites an existing configuration file without asking.
    #[arg(short, long)]
    pub force: bool,
    /// Accepts an invalid TLS certificate for this request only.
    #[arg(long)]
    pub insecure: bool,
}

#[derive(Subcommand, Debug)]
pub enum ConfigCommand {
    /// Prints the configuration. Secrets are masked unless --reveal is given.
    Show {
        /// `yaml` or `json`.
        #[arg(short, long, default_value = "yaml")]
        format: String,
        /// Prints the secrets as they are. Not for a support channel.
        #[arg(long)]
        reveal: bool,
    },
    /// Prints one value, by dotted path: `api.port`.
    Get { key: String },
    /// Sets one value, by dotted path: `api.port 8443`.
    Set { key: String, value: String },
    /// Checks the configuration file without starting the agent.
    Validate,
    /// Prints the path of the configuration file.
    Path,
    /// Writes a configuration file with default values.
    Init {
        /// Overwrites an existing file.
        #[arg(short, long)]
        force: bool,
    },
    /// Opens the configuration in $EDITOR and validates it afterwards.
    Edit,
}

/// Parses the command line and runs what it asked for.
pub fn main() -> ExitCode {
    let cli = Cli::parse();
    config::set_path(cli.config.clone());
    crate::remote::set_insecure(cli.ignore_certificate_errors);

    let result = match &cli.command {
        None | Some(Command::Run) => run::run(&cli),
        Some(Command::Configure(args)) => configure::run(&cli, args),
        Some(Command::Config(command)) => config_cmd::run(&cli, command),
        Some(Command::Status) => status::run(&cli),
        Some(Command::Diagnostics) => status::diagnostics(&cli),
        Some(Command::Version) => {
            print_version();
            Ok(())
        }
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            // Printed rather than logged: a command run by hand must say what
            // went wrong even when logging never started.
            eprintln!("\x1b[1;31merror:\x1b[0m {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn print_version() {
    println!("{} v{}", crate::APP_NAME, crate::VERSION);
    println!("  target:  {}", std::env::consts::OS);
    // Which hypervisors this build can drive. A node told to use one that is
    // not listed here needs a different build, not a different configuration.
    println!("  drivers: {}", crate::hypervisor::DRIVERS.join(", "));
    println!("  license: AGPL-3.0-or-later");
}
