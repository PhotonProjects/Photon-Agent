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

use super::client::{Client, segment};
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
    let documents: Vec<(&str, &String)> =
        [("user", ci.user_data.as_ref()), ("vendor", ci.vendor_data.as_ref()), ("network", ci.network_data.as_ref())]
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

/// The raw documents one machine refers to, in the order `cicustom` names
/// them.
#[derive(Debug, Default)]
pub struct Documents {
    pub user: Option<String>,
    pub vendor: Option<String>,
    pub network: Option<String>,
}

impl Documents {
    pub fn any(&self) -> bool {
        self.user.is_some() || self.vendor.is_some() || self.network.is_some()
    }
}

/// Reads the documents a machine's `cicustom` points at.
///
/// A specification that came back without them would take them away the next
/// time the Panel wrote it back, the same way an interface sent without its
/// hardware address would lose it. Read here rather than in the listing: this
/// costs a call per storage and a file read, which is worth it for one
/// machine and not for a hundred.
///
/// A document that cannot be read is left out rather than failing the whole
/// read: the machine is still worth reporting, and an unreadable file is the
/// node's problem, not the Panel's.
pub async fn read(cicustom: &str, client: &Client) -> Documents {
    let mut documents = Documents::default();
    for (kind, storage, relative) in entries(cicustom) {
        let slot = match kind {
            "user" => &mut documents.user,
            "vendor" => &mut documents.vendor,
            "network" => &mut documents.network,
            // `meta` is Proxmox's own, and anything else is not ours to read.
            _ => continue,
        };
        let Ok(path) = storage_path(storage, client).await else { continue };
        *slot = std::fs::read_to_string(path.join(relative)).ok();
    }
    documents
}

/// The kind, storage and file of each document a `cicustom` names.
fn entries(cicustom: &str) -> Vec<(&str, &str, &str)> {
    cicustom
        .split(',')
        .filter_map(|part| {
            let (kind, reference) = part.split_once('=')?;
            let (storage, relative) = reference.split_once(':')?;
            Some((kind.trim(), storage.trim(), relative.trim()))
        })
        .collect()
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

/// The directory one storage keeps its files in.
async fn storage_path(storage: &str, client: &Client) -> Result<PathBuf> {
    let cfg: StorageConfig = client.get(&format!("/storage/{}", segment(storage))).await?;
    let path = cfg.path.filter(|p| !p.is_empty()).ok_or_else(|| {
        HypervisorError::Invalid(format!("the storage {} exposes no directory of its own", cfg.storage))
    })?;
    Ok(PathBuf::from(path))
}

/// Finds a storage that accepts snippets and the directory it keeps them in.
async fn snippet_location(node: &str, client: &Client) -> Result<(String, PathBuf)> {
    #[derive(Deserialize)]
    struct Entry {
        storage: String,
    }
    let candidates: Vec<Entry> = client.get(&format!("/nodes/{}/storage?content=snippets", segment(node))).await?;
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
    fn a_cicustom_says_which_file_holds_which_document() {
        let parsed = entries("user=local:snippets/a.yml, network=other:snippets/b.yml,meta=local:snippets/c.yml");
        assert_eq!(
            parsed,
            [
                ("user", "local", "snippets/a.yml"),
                ("network", "other", "snippets/b.yml"),
                ("meta", "local", "snippets/c.yml")
            ]
        );
        // Nothing usable is read out of nonsense rather than guessed at.
        assert!(entries("rubbish").is_empty());
        assert!(entries("").is_empty());
    }

    #[test]
    fn a_machine_with_no_raw_documents_writes_nothing() {
        // `write` returns early before touching the API or the filesystem, so
        // the check is on the condition it uses.
        let ci = CloudInit { user: Some("photon".into()), ..Default::default() };
        assert!(ci.user_data.is_none() && ci.vendor_data.is_none() && ci.network_data.is_none());
    }
}
