//! Proxmox property strings.
//!
//! Almost every value in a machine's configuration is a comma separated list
//! of `key=value` pairs, sometimes opening with a bare value whose meaning
//! depends on the option it belongs to:
//!
//! ```text
//! scsi0: local-lvm:vm-100-disk-0,size=32G,ssd=1,discard=on,iothread=1
//! net0:  virtio=BC:24:11:3A:4F:01,bridge=vmbr0,firewall=1,tag=42
//! ```
//!
//! Here `local-lvm:vm-100-disk-0` is the bare value of `scsi0`, while `net0`
//! hides its hardware address in the key naming the device model.
//!
//! The order of the pairs is preserved on the way out. Proxmox does not care,
//! but a configuration that keeps its shape between two reads is far easier to
//! diff when something goes wrong on a node.

use std::fmt;

/// A parsed property string.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PropString {
    /// The leading value with no key, when there is one.
    pub bare: Option<String>,
    pairs: Vec<(String, String)>,
}

impl PropString {
    pub fn new() -> Self {
        Self::default()
    }

    /// Parses a property string. Never fails: an entry that is neither a bare
    /// value nor a `key=value` pair is kept as a key with an empty value, so
    /// re-serialising does not silently drop what was not understood.
    pub fn parse(s: &str) -> Self {
        let mut out = Self::default();
        for (i, part) in s.split(',').enumerate() {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            match part.split_once('=') {
                Some((k, v)) => out.pairs.push((k.trim().to_string(), v.trim().to_string())),
                // Only the first element may omit its key.
                None if i == 0 => out.bare = Some(part.to_string()),
                None => out.pairs.push((part.to_string(), String::new())),
            }
        }
        out
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
    }

    /// Reads one of the flags Proxmox spells `0`/`1`, and occasionally
    /// `on`/`off` or `yes`/`no`.
    pub fn get_bool(&self, key: &str) -> Option<bool> {
        self.get(key).map(parse_bool)
    }

    pub fn get_u64(&self, key: &str) -> Option<u64> {
        self.get(key).and_then(|v| v.parse().ok())
    }

    pub fn get_u16(&self, key: &str) -> Option<u16> {
        self.get(key).and_then(|v| v.parse().ok())
    }

    pub fn get_u8(&self, key: &str) -> Option<u8> {
        self.get(key).and_then(|v| v.parse().ok())
    }

    pub fn get_f32(&self, key: &str) -> Option<f32> {
        self.get(key).and_then(|v| v.parse().ok())
    }

    /// Reads a size such as `32G`, `512M` or a bare byte count, in bytes.
    pub fn get_size(&self, key: &str) -> Option<u64> {
        self.get(key).and_then(parse_size)
    }

    /// Sets a pair, replacing it in place when it already exists.
    pub fn set(&mut self, key: &str, value: impl fmt::Display) -> &mut Self {
        let value = value.to_string();
        match self.pairs.iter_mut().find(|(k, _)| k == key) {
            Some((_, v)) => *v = value,
            None => self.pairs.push((key.to_string(), value)),
        }
        self
    }

    /// Sets a pair only when `value` is `Some`.
    pub fn set_opt(&mut self, key: &str, value: Option<impl fmt::Display>) -> &mut Self {
        if let Some(v) = value {
            self.set(key, v);
        }
        self
    }

    /// Sets a flag the way Proxmox writes it, as `0` or `1`.
    pub fn set_bool(&mut self, key: &str, value: bool) -> &mut Self {
        self.set(key, u8::from(value))
    }

    /// Sets a flag only when it differs from the hypervisor's own default,
    /// which keeps written configurations close to what an administrator
    /// would have typed.
    pub fn set_bool_unless(&mut self, key: &str, value: bool, default: bool) -> &mut Self {
        if value != default {
            self.set_bool(key, value);
        }
        self
    }

    pub fn remove(&mut self, key: &str) -> &mut Self {
        self.pairs.retain(|(k, _)| k != key);
        self
    }

    pub fn set_bare(&mut self, value: impl fmt::Display) -> &mut Self {
        self.bare = Some(value.to_string());
        self
    }

    pub fn keys(&self) -> impl Iterator<Item = &str> {
        self.pairs.iter().map(|(k, _)| k.as_str())
    }

    pub fn is_empty(&self) -> bool {
        self.bare.is_none() && self.pairs.is_empty()
    }
}

impl fmt::Display for PropString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut first = true;
        if let Some(b) = &self.bare {
            f.write_str(b)?;
            first = false;
        }
        for (k, v) in &self.pairs {
            if !first {
                f.write_str(",")?;
            }
            first = false;
            write!(f, "{k}={v}")?;
        }
        Ok(())
    }
}

/// Reads the several spellings Proxmox uses for a flag. Anything unrecognised
/// is false, which matches how the hypervisor itself treats a missing option.
pub fn parse_bool(v: &str) -> bool {
    matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "on" | "yes" | "true")
}

/// Reads a size with an optional binary unit suffix, in bytes.
///
/// Proxmox writes disk sizes as `32G` and memory as a plain number of
/// mebibytes; only the first form reaches this function.
pub fn parse_size(v: &str) -> Option<u64> {
    let v = v.trim();
    if v.is_empty() {
        return None;
    }
    let (digits, unit) = match v.char_indices().find(|(_, c)| !c.is_ascii_digit() && *c != '.') {
        Some((i, _)) => v.split_at(i),
        None => (v, ""),
    };
    let n: f64 = digits.parse().ok()?;
    let scale: u64 = match unit.trim().to_ascii_uppercase().as_str() {
        "" | "B" => 1,
        "K" | "KB" | "KIB" => 1 << 10,
        "M" | "MB" | "MIB" => 1 << 20,
        "G" | "GB" | "GIB" => 1 << 30,
        "T" | "TB" | "TIB" => 1u64 << 40,
        "P" | "PB" | "PIB" => 1u64 << 50,
        _ => return None,
    };
    Some((n * scale as f64) as u64)
}

/// Writes a size the way Proxmox expects it: whole gibibytes when it divides
/// evenly, otherwise mebibytes, which is the smallest unit it accepts for a
/// disk.
pub fn format_size(bytes: u64) -> String {
    const GIB: u64 = 1 << 30;
    const MIB: u64 = 1 << 20;
    if bytes >= GIB && bytes.is_multiple_of(GIB) {
        format!("{}G", bytes / GIB)
    } else {
        // Round up: a disk that is a little smaller than asked for is worse
        // than one that is a little larger.
        format!("{}M", bytes.div_ceil(MIB))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_disk() {
        let p = PropString::parse("local-lvm:vm-100-disk-0,size=32G,ssd=1,discard=on,iothread=1");
        assert_eq!(p.bare.as_deref(), Some("local-lvm:vm-100-disk-0"));
        assert_eq!(p.get("size"), Some("32G"));
        assert_eq!(p.get_size("size"), Some(32 * (1 << 30)));
        assert_eq!(p.get_bool("ssd"), Some(true));
        assert_eq!(p.get_bool("discard"), Some(true));
        assert_eq!(p.get_bool("backup"), None);
    }

    #[test]
    fn parses_an_interface_whose_key_is_the_model() {
        let p = PropString::parse("virtio=BC:24:11:3A:4F:01,bridge=vmbr0,firewall=1,tag=42");
        assert_eq!(p.bare, None);
        assert_eq!(p.get("virtio"), Some("BC:24:11:3A:4F:01"));
        assert_eq!(p.get("bridge"), Some("vmbr0"));
        assert_eq!(p.get_u16("tag"), Some(42));
        // The model is found by looking at which key carries the address.
        assert!(p.keys().any(|k| k == "virtio"));
    }

    #[test]
    fn round_trips_without_reordering() {
        let s = "local-lvm:vm-100-disk-0,size=32G,ssd=1";
        assert_eq!(PropString::parse(s).to_string(), s);
    }

    #[test]
    fn set_replaces_in_place_and_appends_otherwise() {
        let mut p = PropString::parse("local-lvm:vm-1-disk-0,size=10G,ssd=1");
        p.set("size", "20G").set("discard", "on");
        assert_eq!(p.to_string(), "local-lvm:vm-1-disk-0,size=20G,ssd=1,discard=on");
    }

    #[test]
    fn unparsable_entries_survive_a_round_trip() {
        // A future Proxmox option with no value must not be dropped.
        let p = PropString::parse("virtio=AA:BB:CC:DD:EE:FF,link_down");
        assert_eq!(p.get("link_down"), Some(""));
        assert_eq!(p.to_string(), "virtio=AA:BB:CC:DD:EE:FF,link_down=");
    }

    #[test]
    fn flags_are_only_written_when_they_differ_from_the_default() {
        let mut p = PropString::new();
        p.set_bool_unless("backup", true, true).set_bool_unless("ssd", true, false);
        assert_eq!(p.to_string(), "ssd=1");
    }

    #[test]
    fn sizes_are_read_in_every_unit() {
        assert_eq!(parse_size("1024"), Some(1024));
        assert_eq!(parse_size("1K"), Some(1024));
        assert_eq!(parse_size("8M"), Some(8 << 20));
        assert_eq!(parse_size("32G"), Some(32u64 << 30));
        assert_eq!(parse_size("2T"), Some(2u64 << 40));
        assert_eq!(parse_size("1.5G"), Some(1_610_612_736));
        assert_eq!(parse_size("nonsense"), None);
        assert_eq!(parse_size(""), None);
    }

    #[test]
    fn sizes_are_written_back_without_losing_any() {
        assert_eq!(format_size(32u64 << 30), "32G");
        assert_eq!(format_size(512 << 20), "512M");
        // Never round down: 1.5 GiB must not become 1G.
        assert_eq!(format_size(1_610_612_736), "1536M");
        // A size that is not a whole mebibyte still fits the disk asked for.
        assert_eq!(format_size((1 << 20) + 1), "2M");
    }

    #[test]
    fn booleans_accept_every_spelling_proxmox_uses() {
        for yes in ["1", "on", "yes", "true", "ON"] {
            assert!(parse_bool(yes), "{yes} should be true");
        }
        for no in ["0", "off", "no", "false", ""] {
            assert!(!parse_bool(no), "{no} should be false");
        }
    }
}
