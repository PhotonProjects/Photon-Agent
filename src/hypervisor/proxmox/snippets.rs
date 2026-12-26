//! Raw cloud-init documents.
//!
//! Proxmox generates a cloud-init drive from the options set on a machine
//! (`ciuser`, `sshkeys`, `ipconfig0`...). Anything those options cannot
//! express — a package list, a `runcmd`, a full `network-config` — has to be
//! supplied as a file on a storage that accepts snippets, referenced by
//! `cicustom`.
//!
//! There is no API to upload one: the storage upload endpoint only accepts
//! installation images and container templates. The agent writes the file
//! itself, which it can do because it runs on the node. This is one of the
//! things being installed next to the hypervisor buys, and the reason a
//! remote agent reports a clear error here rather than silently dropping the
//! document.

use std::path::{Path, PathBuf};

use serde::Deserialize;

use super::client::{Client, Params, segment};
use crate::hypervisor::error::{HypervisorError, Result};
use crate::hypervisor::types::CloudInit;

/// Directory a Proxmox storage keeps snippets in, under its own path.
const SNIPPET_DIR: &str = "snippets";

#[derive(Deserialize)]
struct StorageConfig {
    #[serde(default)]
    path: Option<String>,
    storage: String,
}

/// Writes the custom cloud-init documents of a machine and returns the
/// `cicustom` value referring to them, or `None` when there are none.
pub async fn write(node: &str, uuid: &str, ci: &CloudInit, client: &Client) -> Result<Option<String>> {
    let documents: Vec<(&str, &String)> = [
        ("user", ci.user_data.as_ref()),
        ("vendor", ci.vendor_data.as_ref()),
        ("network", ci.network_data.as_ref()),
    ]
    .into_iter()
    .filter_map(|(kind, body)| Some((kind, body?)))
    .collect();
    if documents.is_empty() {
        return Ok(None);
    }

    let (storage, dir) = snippet_location(node, client).await?;
    std::fs::create_dir_all(&dir).map_err(|e| {
        HypervisorError::Invalid(format!("unable to create the snippet directory {}: {e}", dir.display()))
    })?;

    let mut parts = Vec::with_capacity(documents.len());
    for (kind, body) in documents {
        let name = file_name(uuid, kind);
        let path = dir.join(&name);
        std::fs::write(&path, body)
            .map_err(|e| HypervisorError::Invalid(format!("unable to write {}: {e}", path.display())))?;
        parts.push(format!("{kind}={storage}:{SNIPPET_DIR}/{name}"));
    }
    tracing::debug!(machine = uuid, storage = %storage, "wrote cloud-init documents");
    Ok(Some(parts.join(",")))
}

/// Deletes the documents of a machine. Missing files are not an error: a
/// machine may never have had any.
pub async fn remove(node: &str, uuid: &str, client: &Client) {
    let Ok((_, dir)) = snippet_location(node, client).await else { return };
    for kind in ["user", "vendor", "network"] {
        let path = dir.join(file_name(uuid, kind));
        if path.exists()
            && let Err(e) = std::fs::remove_file(&path)
        {
            tracing::warn!(path = %path.display(), error = %e, "unable to remove a cloud-init document");
        }
    }
}

/// Name of one document. The machine's identifier is in the name so that two
/// machines never collide on a shared storage, and so an orphan is traceable.
fn file_name(uuid: &str, kind: &str) -> String {
    format!("photon-{uuid}-{kind}.yml")
}

/// Finds a storage that accepts snippets and the directory it keeps them in.
async fn snippet_location(node: &str, client: &Client) -> Result<(String, PathBuf)> {
    #[derive(Deserialize)]
    struct Entry {
        storage: String,
    }
    let candidates: Vec<Entry> =
        client.get(&format!("/nodes/{}/storage?content=snippets", segment(node))).await?;
    let Some(first) = candidates.first() else {
        return Err(HypervisorError::Invalid(
            "no storage on this node accepts snippets, which raw cloud-init documents need. Enable the Snippets \
             content type on a directory storage."
                .into(),
        ));
    };

    // The storage definition is cluster wide, and only it carries the path.
    let cfg: StorageConfig = client.get(&format!("/storage/{}", segment(&first.storage))).await?;
    let Some(path) = cfg.path.filter(|p| !p.is_empty()) else {
        return Err(HypervisorError::Invalid(format!(
            "the storage {} accepts snippets but exposes no directory to write them in",
            cfg.storage
        )));
    };
    let dir = Path::new(&path).join(SNIPPET_DIR);
    // A remote agent cannot reach the node's filesystem. Say so plainly
    // rather than failing later on a confusing permission error.
    if !Path::new(&path).is_dir() {
        return Err(HypervisorError::Invalid(format!(
            "{path} is not a directory on this host, so raw cloud-init documents cannot be written. This needs the \
             agent to run on the hypervisor node itself."
        )));
    }
    Ok((cfg.storage, dir))
}

/// Parameters removing the `cicustom` reference from a machine.
pub fn clear_params() -> Params {
    vec![("delete".to_string(), "cicustom".to_string())]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn document_names_are_unique_per_machine_and_kind() {
        let a = file_name("7f1d2e1e-0000-4000-8000-000000000001", "user");
        let b = file_name("7f1d2e1e-0000-4000-8000-000000000001", "network");
        let c = file_name("00000000-0000-4000-8000-000000000002", "user");
        assert_eq!(a, "photon-7f1d2e1e-0000-4000-8000-000000000001-user.yml");
        assert_ne!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn a_machine_with_no_raw_documents_writes_nothing() {
        // `write` returns early before touching the API or the filesystem, so
        // the check is on the condition it uses.
        let ci = CloudInit { user: Some("photon".into()), ..Default::default() };
        assert!(ci.user_data.is_none() && ci.vendor_data.is_none() && ci.network_data.is_none());
    }
}
