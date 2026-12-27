//! `photon-agent config …` — reading and editing the file by hand.
//!
//! Every path is dotted (`api.ssl.enabled`, `machines.id_range.0`) and every
//! write goes back through [`Config::validate`], so a typo is caught here
//! rather than at the next restart of a node nobody is watching.

use std::path::Path;

use anyhow::{Context, Result, bail};
use serde_json::Value;

use super::{Cli, ConfigCommand};
use crate::config::Config;

pub fn run(cli: &Cli, command: &ConfigCommand) -> Result<()> {
    match command {
        ConfigCommand::Path => {
            println!("{}", cli.config.display());
            Ok(())
        }
        ConfigCommand::Init { force } => init(&cli.config, *force),
        ConfigCommand::Validate => {
            let cfg = Config::load(&cli.config)?;
            println!("{} is valid", cli.config.display());
            if cfg.remote.is_empty() {
                println!("note: no panel is configured, this node is driven through its own API only");
            }
            if cfg.token.is_empty() {
                println!("note: no node token is set, every API call will be refused");
            }
            Ok(())
        }
        ConfigCommand::Show { format, reveal } => show(&cli.config, format, *reveal),
        ConfigCommand::Get { key } => get(&cli.config, key),
        ConfigCommand::Set { key, value } => set(&cli.config, key, value),
        ConfigCommand::Edit => edit(&cli.config),
    }
}

fn init(path: &Path, force: bool) -> Result<()> {
    if path.exists() && !force {
        bail!("{} already exists; pass --force to overwrite it", path.display());
    }
    let cfg = Config::default();
    cfg.save(path)?;
    println!("wrote {}", path.display());
    println!("set `remote`, `token_id`, `token` and the hypervisor credentials, then run the agent");
    Ok(())
}

fn show(path: &Path, format: &str, reveal: bool) -> Result<()> {
    let cfg = Config::load(path)?;
    let shown = if reveal { cfg } else { cfg.masked() };
    let rendered = match format {
        "json" => serde_json::to_string_pretty(&shown).context("unable to render the configuration")?,
        "yaml" | "yml" => serde_yaml::to_string(&shown).context("unable to render the configuration")?,
        other => bail!("unknown format {other}; use yaml or json"),
    };
    println!("{rendered}");
    Ok(())
}

fn get(path: &Path, key: &str) -> Result<()> {
    let cfg = Config::load(path)?;
    let document = serde_json::to_value(&cfg).context("unable to read the configuration")?;
    let found = lookup(&document, key).with_context(|| format!("there is no key named {key}"))?;
    println!("{}", render(found));
    Ok(())
}

fn set(path: &Path, key: &str, value: &str) -> Result<()> {
    let cfg = Config::load(path)?;
    let mut document = serde_json::to_value(&cfg).context("unable to read the configuration")?;
    let existing = lookup(&document, key).with_context(|| format!("there is no key named {key}"))?.clone();
    let parsed = coerce(&existing, value)
        .with_context(|| format!("{value} is not a valid value for {key}, which holds {}", kind_of(&existing)))?;

    assign(&mut document, key, parsed)?;
    let updated: Config =
        serde_json::from_value(document).with_context(|| format!("{key} cannot be set to {value}"))?;
    updated.validate().context("the resulting configuration would not be valid")?;
    updated.save(path)?;
    println!("{key} = {value}");
    Ok(())
}

fn edit(path: &Path) -> Result<()> {
    let editor = std::env::var("EDITOR").or_else(|_| std::env::var("VISUAL")).unwrap_or_else(|_| "vi".into());
    // Validate first, so the editor does not open on a file that is already
    // broken without saying so.
    let before = std::fs::read_to_string(path).with_context(|| format!("unable to read {}", path.display()))?;
    let status =
        std::process::Command::new(&editor).arg(path).status().with_context(|| format!("unable to run {editor}"))?;
    if !status.success() {
        bail!("{editor} exited with {status}");
    }
    match Config::load(path) {
        Ok(_) => {
            println!("{} is valid", path.display());
            Ok(())
        }
        Err(e) => {
            // The agent would refuse to start on it, so the operator is told
            // now, while they still remember what they changed.
            let backup = path.with_extension("yml.broken");
            let _ = std::fs::copy(path, &backup);
            std::fs::write(path, before).with_context(|| format!("unable to restore {}", path.display()))?;
            bail!(
                "the edited configuration is not valid, it was kept at {} and the file restored: {e:#}",
                backup.display()
            );
        }
    }
}

/// Follows a dotted path, with numeric segments indexing into lists.
fn lookup<'a>(document: &'a Value, key: &str) -> Option<&'a Value> {
    let mut current = document;
    for part in key.split('.') {
        current = match current {
            Value::Object(map) => map.get(part)?,
            Value::Array(items) => items.get(part.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(current)
}

fn assign(document: &mut Value, key: &str, value: Value) -> Result<()> {
    let mut current = document;
    let parts: Vec<&str> = key.split('.').collect();
    for (index, part) in parts.iter().enumerate() {
        let last = index + 1 == parts.len();
        current = match current {
            Value::Object(map) => {
                let slot = map.get_mut(*part).with_context(|| format!("there is no key named {key}"))?;
                if last {
                    *slot = value;
                    return Ok(());
                }
                slot
            }
            Value::Array(items) => {
                let at: usize = part.parse().with_context(|| format!("{part} is not a list index"))?;
                let slot = items.get_mut(at).with_context(|| format!("{key} has no element {at}"))?;
                if last {
                    *slot = value;
                    return Ok(());
                }
                slot
            }
            _ => bail!("{key} cannot be set, {part} is not a section"),
        };
    }
    bail!("there is no key named {key}")
}

/// Reads a value typed on a command line as whatever the existing value is.
///
/// The existing value is the type declaration: setting `api.port` to `"8443"`
/// has to produce a number, and setting a string to `true` has to stay a
/// string. Guessing from the text alone would do both wrong.
fn coerce(existing: &Value, raw: &str) -> Option<Value> {
    match existing {
        Value::Bool(_) => match raw.to_ascii_lowercase().as_str() {
            "true" | "yes" | "on" | "1" => Some(Value::Bool(true)),
            "false" | "no" | "off" | "0" => Some(Value::Bool(false)),
            _ => None,
        },
        Value::Number(n) if n.is_f64() && !n.is_i64() && !n.is_u64() => {
            raw.parse::<f64>().ok().and_then(serde_json::Number::from_f64).map(Value::Number)
        }
        Value::Number(_) => raw.parse::<i64>().ok().map(|v| Value::Number(v.into())),
        Value::String(_) => Some(Value::String(raw.to_string())),
        Value::Null => Some(Value::String(raw.to_string())),
        // A list or a section is given as JSON, since there is no sensible
        // shorthand for one on a command line.
        Value::Array(_) | Value::Object(_) => serde_json::from_str(raw).ok(),
    }
}

fn kind_of(value: &Value) -> &'static str {
    match value {
        Value::Bool(_) => "a true or false value",
        Value::Number(_) => "a number",
        Value::String(_) => "text",
        Value::Array(_) => "a list, which has to be given as JSON",
        Value::Object(_) => "a section, which has to be given as JSON",
        Value::Null => "nothing yet",
    }
}

/// Prints a value the way it would be typed back in.
fn render(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_dotted_path_walks_sections_and_lists() {
        let document = json!({"api": {"port": 8090, "ssl": {"enabled": false}}, "machines": {"id_range": [100, 999]}});
        assert_eq!(lookup(&document, "api.port"), Some(&json!(8090)));
        assert_eq!(lookup(&document, "api.ssl.enabled"), Some(&json!(false)));
        assert_eq!(lookup(&document, "machines.id_range.1"), Some(&json!(999)));
        assert_eq!(lookup(&document, "api.nope"), None);
        assert_eq!(lookup(&document, "api.port.deeper"), None);
    }

    #[test]
    fn a_value_keeps_the_type_the_configuration_declares() {
        assert_eq!(coerce(&json!(8090), "8443"), Some(json!(8443)));
        assert_eq!(coerce(&json!(false), "yes"), Some(json!(true)));
        assert_eq!(coerce(&json!(false), "off"), Some(json!(false)));
        assert_eq!(coerce(&json!("local-lvm"), "true"), Some(json!("true")), "text stays text");
        assert_eq!(coerce(&json!([1, 2]), "[3, 4]"), Some(json!([3, 4])));
    }

    #[test]
    fn a_value_of_the_wrong_shape_is_refused() {
        assert_eq!(coerce(&json!(8090), "eight thousand"), None);
        assert_eq!(coerce(&json!(false), "maybe"), None);
        assert_eq!(coerce(&json!([1]), "not json"), None);
    }

    #[test]
    fn assigning_reaches_into_sections_and_lists() {
        let mut document = json!({"api": {"port": 8090}, "machines": {"id_range": [100, 999]}});
        assign(&mut document, "api.port", json!(9000)).unwrap();
        assign(&mut document, "machines.id_range.0", json!(200)).unwrap();
        assert_eq!(document["api"]["port"], 9000);
        assert_eq!(document["machines"]["id_range"][0], 200);

        assert!(assign(&mut document, "api.nope", json!(1)).is_err());
        assert!(assign(&mut document, "api.port.deeper", json!(1)).is_err());
    }

    #[test]
    fn setting_a_real_key_keeps_the_configuration_valid() {
        let mut document = serde_json::to_value(Config::default()).unwrap();
        assign(&mut document, "api.port", json!(8443)).unwrap();
        let updated: Config = serde_json::from_value(document).unwrap();
        assert_eq!(updated.api.port, 8443);
        updated.validate().unwrap();
    }

    #[test]
    fn a_value_prints_the_way_it_would_be_typed_back() {
        assert_eq!(render(&json!("local-lvm")), "local-lvm");
        assert_eq!(render(&json!(8090)), "8090");
        assert_eq!(render(&json!(true)), "true");
    }
}
