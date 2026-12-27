//! Reading what Virtualizor answers.
//!
//! Virtualizor is PHP, and its API is `json_encode` applied to whatever the
//! panel's own code was holding. Three consequences shape everything here:
//!
//! - **A number may be a string.** `"ram": 1024` and `"ram": "1024"` are both
//!   normal, often in the same document, because one came out of a database
//!   and the other out of a calculation.
//! - **An empty collection changes type.** PHP has one array type, so
//!   `json_encode` writes a populated one as an object keyed by its indexes
//!   and an empty one as `[]`. A field that is a map of virtual servers is a
//!   list the moment there are none.
//! - **The field set moves between releases.** A record gains fields with each
//!   version of Virtualizor and keeps the old ones, so reading only what is
//!   needed, and tolerating its absence, is the only way a driver survives an
//!   upgrade it was not built against.
//!
//! So a record is read as a map rather than deserialised into a structure. The
//! cost is that a typo in a field name is silently a zero; the gain is that a
//! release this agent has never seen still answers every call. [`Record::has`]
//! exists for the one case where the difference between "absent" and "empty"
//! matters: whether a listing carries the notes a machine's identity lives in.

use serde_json::Value;

/// One object of a Virtualizor answer, read leniently.
#[derive(Debug, Clone, Default)]
pub struct Record(serde_json::Map<String, Value>);

impl Record {
    /// Wraps an object. Anything else has no fields to read.
    pub fn of(value: &Value) -> Option<Record> {
        value.as_object().cloned().map(Record)
    }

    /// Whether the field is there at all, whatever is in it.
    pub fn has(&self, key: &str) -> bool {
        self.0.contains_key(key)
    }

    pub fn get(&self, key: &str) -> Option<&Value> {
        self.0.get(key)
    }

    /// A field as text. A number reads as the digits it is written with, so
    /// an identifier is the same string whichever type it arrived as.
    pub fn text(&self, key: &str) -> String {
        self.0.get(key).map(text_of).unwrap_or_default()
    }

    /// A field as text, or nothing when it is absent, empty or `0` — which is
    /// how Virtualizor writes "no value here" for a name or a path.
    pub fn named(&self, key: &str) -> Option<String> {
        let text = self.text(key);
        (!text.is_empty() && text != "0").then_some(text)
    }

    /// A field as a count or a size. Negative and fractional values round
    /// towards zero, since every field read this way is a quantity.
    pub fn number(&self, key: &str) -> u64 {
        self.decimal(key).max(0.0) as u64
    }

    /// A field as a number that may be negative, which Virtualizor uses for
    /// "unlimited" on a speed and for a failed task's status.
    pub fn signed(&self, key: &str) -> i64 {
        self.decimal(key) as i64
    }

    pub fn decimal(&self, key: &str) -> f64 {
        match self.0.get(key) {
            Some(Value::Number(n)) => n.as_f64().unwrap_or(0.0),
            Some(Value::String(s)) => s.trim().parse().unwrap_or(0.0),
            Some(Value::Bool(b)) => f64::from(u8::from(*b)),
            _ => 0.0,
        }
    }

    /// A field as a switch. Virtualizor writes one as `1`, `"1"`, `"y"` or
    /// `true` depending on where in the panel it came from.
    pub fn flag(&self, key: &str) -> bool {
        match self.0.get(key) {
            Some(Value::Bool(b)) => *b,
            Some(Value::String(s)) => matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "y" | "yes" | "true"),
            Some(Value::Number(n)) => n.as_f64().unwrap_or(0.0) != 0.0,
            _ => false,
        }
    }

    /// The records held in a field, whether it was written as a map or a list.
    pub fn list(&self, key: &str) -> Vec<Record> {
        records(self.0.get(key))
    }

    /// The strings held in a field, which is how addresses and name servers
    /// arrive.
    pub fn strings(&self, key: &str) -> Vec<String> {
        match self.0.get(key) {
            Some(Value::Array(items)) => items.iter().map(text_of).filter(|s| !s.is_empty()).collect(),
            Some(Value::Object(fields)) => fields.values().map(text_of).filter(|s| !s.is_empty()).collect(),
            Some(Value::String(s)) if !s.is_empty() => vec![s.clone()],
            _ => Vec::new(),
        }
    }
}

/// Every record of a collection, whichever shape PHP gave it.
pub fn records(value: Option<&Value>) -> Vec<Record> {
    match value {
        Some(Value::Object(fields)) => fields.values().filter_map(Record::of).collect(),
        Some(Value::Array(items)) => items.iter().filter_map(Record::of).collect(),
        _ => Vec::new(),
    }
}

/// Every record of a collection with the key it was filed under.
///
/// Virtualizor keys its listings by the identifier of what they hold — the
/// virtual servers by `vpsid`, the templates by `osid` — and a few releases
/// leave that identifier out of the record itself. The key is the one place it
/// is always written.
pub fn entries(value: Option<&Value>) -> Vec<(String, Record)> {
    match value {
        Some(Value::Object(fields)) => {
            fields.iter().filter_map(|(key, value)| Some((key.clone(), Record::of(value)?))).collect()
        }
        Some(Value::Array(items)) => {
            items.iter().enumerate().filter_map(|(i, v)| Some((i.to_string(), Record::of(v)?))).collect()
        }
        _ => Vec::new(),
    }
}

/// One value as the text Virtualizor would have written it as.
fn text_of(value: &Value) -> String {
    match value {
        Value::String(s) => s.trim().to_string(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => u8::from(*b).to_string(),
        _ => String::new(),
    }
}

/// Virtualizor counts a disk in gibibytes and memory in mebibytes; the model
/// above counts both in bytes.
pub fn from_gib(value: f64) -> u64 {
    (value.max(0.0) * (1u64 << 30) as f64) as u64
}

pub fn from_mib(value: f64) -> u64 {
    (value.max(0.0) * (1u64 << 20) as f64) as u64
}

/// The other direction, rounded up: a disk asked for in bytes has to be at
/// least as large as it was asked for, and Virtualizor will only hear whole
/// gibibytes.
pub fn to_gib(bytes: u64) -> u64 {
    bytes.div_ceil(1 << 30)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn record(value: Value) -> Record {
        Record::of(&value).expect("an object")
    }

    #[test]
    fn a_number_is_read_whichever_type_it_arrived_as() {
        // Both of these come back from the same listing, from different
        // columns of the same row.
        let r = record(json!({"vpsid": 37, "ram": "1024", "cpu_percent": "12.50", "cores": true}));
        assert_eq!(r.number("vpsid"), 37);
        assert_eq!(r.text("vpsid"), "37", "an identifier is the same string either way");
        assert_eq!(r.number("ram"), 1024);
        assert_eq!(r.decimal("cpu_percent"), 12.5);
        assert_eq!(r.number("cores"), 1);
        // A field nobody wrote is zero rather than a decode error.
        assert_eq!(r.number("bandwidth"), 0);
        assert_eq!(r.text("bandwidth"), "");
    }

    #[test]
    fn unlimited_is_negative_and_stays_negative() {
        let r = record(json!({"upload_speed": "-1", "network_speed": 0}));
        assert_eq!(r.signed("upload_speed"), -1);
        assert_eq!(r.number("upload_speed"), 0, "a count never goes below nothing");
        assert_eq!(r.signed("network_speed"), 0);
    }

    #[test]
    fn a_switch_is_read_however_the_panel_wrote_it() {
        let r = record(json!({"vnc": 1, "suspended": "0", "rescue": "y", "hvm": true, "acpi": "1"}));
        assert!(r.flag("vnc") && r.flag("rescue") && r.flag("hvm") && r.flag("acpi"));
        assert!(!r.flag("suspended"));
        assert!(!r.flag("nothing_here"));
    }

    #[test]
    fn an_empty_collection_is_a_list_and_a_full_one_is_a_map() {
        // Exactly what PHP does to the same field in two answers.
        let empty = json!({"vs": []});
        let full = json!({"vs": {"37": {"vpsid": "37"}, "41": {"vpsid": "41"}}});
        assert!(records(empty.get("vs")).is_empty());
        assert_eq!(records(full.get("vs")).len(), 2);
        assert!(records(None).is_empty());
        assert!(records(json!({"vs": null}).get("vs")).is_empty());

        // And the key is the identifier when the record forgot to carry one.
        let keyed = json!({"ostemplates": {"955": {"name": "debian-12"}}});
        let entries = entries(keyed.get("ostemplates"));
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0, "955");
        assert_eq!(entries[0].1.text("name"), "debian-12");
    }

    #[test]
    fn an_absent_field_is_told_apart_from_an_empty_one() {
        // The whole reason this exists: a listing that does not carry notes at
        // all means the identity has to be read elsewhere, while one that
        // carries an empty note means the machine simply has none.
        let silent = record(json!({"vpsid": "37"}));
        let empty = record(json!({"vpsid": "37", "notes": ""}));
        assert!(!silent.has("notes"));
        assert!(empty.has("notes"));
        assert_eq!(empty.text("notes"), "");
    }

    #[test]
    fn names_that_mean_nothing_are_nothing() {
        let r = record(json!({"iso": "", "sec_iso": "0", "os_name": "Debian 12"}));
        assert_eq!(r.named("iso"), None);
        assert_eq!(r.named("sec_iso"), None, "zero is how Virtualizor writes an empty slot");
        assert_eq!(r.named("os_name").as_deref(), Some("Debian 12"));
    }

    #[test]
    fn sizes_convert_both_ways_without_losing_a_byte() {
        assert_eq!(from_gib(20.0), 20 << 30);
        assert_eq!(from_mib(1024.0), 1 << 30);
        assert_eq!(to_gib(20 << 30), 20);
        // A disk asked for in bytes is never rounded down to less than asked.
        assert_eq!(to_gib((20 << 30) + 1), 21);
        assert_eq!(to_gib(1), 1);
        assert_eq!(to_gib(0), 0);
    }

    #[test]
    fn addresses_are_read_from_a_list_or_a_map() {
        let listed = record(json!({"ips": ["192.0.2.10", "192.0.2.11"]}));
        assert_eq!(listed.strings("ips"), ["192.0.2.10", "192.0.2.11"]);
        let keyed = record(json!({"ips": {"4": "192.0.2.10"}}));
        assert_eq!(keyed.strings("ips"), ["192.0.2.10"]);
        assert!(record(json!({"ips": []})).strings("ips").is_empty());
    }
}
