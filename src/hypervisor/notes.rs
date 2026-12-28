//! The line an agent writes on a machine whose hypervisor has nowhere else to
//! keep a Panel identifier.
//!
//! The Panel knows a machine by a UUID. Hypervisors know one by a number or a
//! name of their own, and most of them have no field meant for somebody else's
//! identifier: Proxmox has tags and a description, Virtualizor has only the
//! administrator's notes. Both of those are free text a person reads and
//! writes, so whatever the agent puts there has to behave itself — be
//! recognisable, take one line, and leave everything around it exactly as it
//! was found.
//!
//! ```text
//! [photon] uuid=7f1d2e1e-0000-4000-8000-000000000001 tags=web,prod protected
//! the note an administrator wrote, which is none of the agent's business
//! ```
//!
//! Everything that is not that line is the machine's description as far as the
//! Panel is concerned, and it goes back untouched. An administrator who had
//! written something about a guest still has it, with one more line above it,
//! and releasing the machine removes that line and nothing else.
//!
//! # Why not simply a tag
//!
//! Proxmox used to carry the whole UUID in one, and
//! `photon-7f1d2e1e-0000-4000-8000-000000000001` is forty-three characters of
//! noise next to every guest in the tree. The tag is now the marker alone —
//! `photon`, one short word that says who owns the guest — and the identifier
//! it stands for lives here. Which half answers which question is up to the
//! driver: see [`crate::hypervisor::proxmox`].

/// Reads and writes the agent's line in a free-text field.
///
/// Holds the marker, which is built from `machines.tag_prefix` so that an
/// operator who renames the agent's tag renames what it writes in a note too.
pub struct Notebook {
    marker: String,
}

/// What the Panel knows about a machine that its hypervisor cannot hold.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Identity {
    /// The Panel's identifier. Empty on a machine the Panel does not own.
    pub uuid: String,
    /// Only for a hypervisor with no tags of its own.
    pub tags: Vec<String>,
    /// Only for a hypervisor with no protection flag of its own.
    pub protected: bool,
}

impl Identity {
    /// Whether there is anything worth writing a line for.
    pub fn is_empty(&self) -> bool {
        self.uuid.is_empty() && self.tags.is_empty() && !self.protected
    }
}

/// A free-text field, split into the line the agent owns and the rest of it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Notes {
    pub identity: Identity,
    /// Everything that was not the agent's line.
    pub description: Option<String>,
}

impl Notebook {
    pub fn new(prefix: &str) -> Self {
        let prefix = prefix.trim();
        Self { marker: format!("[{}]", if prefix.is_empty() { "photon" } else { prefix }) }
    }

    /// Reads a free-text field.
    ///
    /// Only a line that *starts* with the marker is the agent's. A line that
    /// merely mentions it — "this one is managed by [photon] now" — belongs to
    /// whoever wrote it and survives untouched.
    pub fn read(&self, text: &str) -> Notes {
        let mut identity = Identity::default();
        let mut rest: Vec<&str> = Vec::new();
        for line in text.lines() {
            let Some(fields) = line.trim_start().strip_prefix(&self.marker) else {
                rest.push(line);
                continue;
            };
            for token in fields.split_whitespace() {
                match token.split_once('=') {
                    Some(("uuid", value)) => identity.uuid = value.to_ascii_lowercase(),
                    Some(("tags", value)) => {
                        identity.tags = value.split(',').map(sanitise_tag).filter(|t| !t.is_empty()).collect();
                    }
                    // A key this version does not know belongs to a newer
                    // agent, not to this one, and is not guessed at.
                    Some(_) => {}
                    None if token == "protected" => identity.protected = true,
                    None => {}
                }
            }
        }
        let description = rest.join("\n").trim().to_string();
        Notes { identity, description: Some(description).filter(|d| !d.is_empty()) }
    }

    /// Writes one back.
    ///
    /// The agent's line comes first, so an administrator opening the guest's
    /// notes sees who owns it before they see what it is for.
    pub fn render(&self, notes: &Notes) -> String {
        let mut out = String::new();
        if !notes.identity.is_empty() {
            out.push_str(&self.marker);
            if !notes.identity.uuid.is_empty() {
                out.push_str(" uuid=");
                out.push_str(&notes.identity.uuid);
            }
            // Sanitised here and not only on the way in, because this is the
            // line that has to be readable again: a tag with a space in it
            // would silently take the rest of the line with it.
            let tags: Vec<String> =
                notes.identity.tags.iter().map(|t| sanitise_tag(t)).filter(|t| !t.is_empty()).collect();
            if !tags.is_empty() {
                out.push_str(" tags=");
                out.push_str(&tags.join(","));
            }
            if notes.identity.protected {
                out.push_str(" protected");
            }
        }
        if let Some(description) = notes.description.as_deref().map(str::trim).filter(|d| !d.is_empty()) {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(description);
        }
        out
    }

    /// The whole field for a machine that answers to `uuid`, keeping whatever
    /// description it already had.
    ///
    /// The common case for a driver whose hypervisor holds the tags and the
    /// protection itself, and needs this only for the identifier — which is
    /// Proxmox, and why this is built only where that driver is.
    #[cfg(any(feature = "proxmox", test))]
    pub fn written(&self, uuid: &str, description: Option<&str>) -> String {
        self.render(&Notes {
            identity: Identity { uuid: uuid.to_ascii_lowercase(), ..Identity::default() },
            description: description.map(str::to_string),
        })
    }
}

/// Strips what would break the line a tag is written on.
///
/// Tags are stored space and comma separated, so a tag may contain neither.
pub fn sanitise_tag(tag: &str) -> String {
    tag.trim().chars().filter(|c| !c.is_whitespace() && *c != ',' && *c != '=').collect()
}

/// Whether a word is shaped like the UUID the Panel identifies a machine by.
///
/// Used where an identifier has to be told from an ordinary word an
/// administrator wrote — which is reading a Proxmox tag, and nowhere else.
/// Deliberately loose about the version and variant nibbles: the Panel's
/// identifiers are its own business, and a stricter rule here would quietly
/// stop recognising machines the agent itself claimed.
#[cfg(any(feature = "proxmox", test))]
pub fn looks_like_uuid(value: &str) -> bool {
    let groups: Vec<&str> = value.split('-').collect();
    groups.len() == 5
        && [8, 4, 4, 4, 12] == groups.iter().map(|g| g.len()).collect::<Vec<_>>()[..]
        && groups.iter().all(|g| g.chars().all(|c| c.is_ascii_hexdigit()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn book() -> Notebook {
        Notebook::new("photon")
    }

    #[test]
    fn an_identity_round_trips_through_a_note() {
        let book = book();
        let notes = Notes {
            identity: Identity {
                uuid: "7f1d2e1e-0000-4000-8000-000000000001".into(),
                tags: vec!["web".into(), "prod".into()],
                protected: true,
            },
            description: Some("the public web server".into()),
        };
        let text = book.render(&notes);
        assert_eq!(
            text,
            "[photon] uuid=7f1d2e1e-0000-4000-8000-000000000001 tags=web,prod protected\nthe public web server"
        );
        assert_eq!(book.read(&text), notes);
    }

    #[test]
    fn what_an_administrator_wrote_survives_being_adopted() {
        let book = book();
        let existing = "billed to account 4412\ndo not reboot during business hours";
        let before = book.read(existing);
        assert_eq!(before.identity, Identity::default(), "nobody owns it yet");
        assert_eq!(before.description.as_deref(), Some(existing));

        let after = book.written("u-1", before.description.as_deref());
        assert!(after.starts_with("[photon] uuid=u-1\n"));
        assert!(after.contains("billed to account 4412"), "{after}");
        assert!(after.contains("do not reboot during business hours"), "{after}");

        // And releasing it leaves exactly what was there to begin with.
        let released = book.render(&Notes { identity: Identity::default(), description: before.description });
        assert_eq!(released, existing);
    }

    #[test]
    fn only_a_line_that_starts_with_the_marker_is_the_agents() {
        let book = book();
        let notes = book.read("this one is managed by [photon] now\n[photon] uuid=u-2");
        assert_eq!(notes.identity.uuid, "u-2");
        assert_eq!(notes.description.as_deref(), Some("this one is managed by [photon] now"));
    }

    #[test]
    fn a_key_a_newer_agent_wrote_is_left_alone() {
        let book = book();
        let notes = book.read("[photon] uuid=u-3 pool=fast tags=a");
        assert_eq!(notes.identity.uuid, "u-3");
        assert_eq!(notes.identity.tags, ["a"]);
        assert_eq!(notes.description, None, "its line is still the agent's line");
    }

    #[test]
    fn tags_cannot_break_the_line_they_are_written_on() {
        let book = book();
        let notes = Notes {
            identity: Identity { uuid: "u".into(), tags: vec!["two words".into(), "a,b".into()], protected: false },
            description: None,
        };
        let text = book.render(&notes);
        assert_eq!(book.read(&text).identity.tags, ["twowords", "ab"]);
    }

    #[test]
    fn an_empty_identity_writes_no_line_at_all() {
        let book = book();
        assert_eq!(book.render(&Notes::default()), "");
        assert_eq!(
            book.render(&Notes { identity: Identity::default(), description: Some("just a note".into()) }),
            "just a note"
        );
        assert_eq!(book.written("", None), "");
    }

    #[test]
    fn the_marker_follows_the_configured_prefix() {
        let book = Notebook::new("acme");
        let text = book.written("u-9", Some("a note"));
        assert_eq!(text, "[acme] uuid=u-9\na note");
        assert_eq!(book.read(&text).identity.uuid, "u-9");
        // And the default agent cannot read it, so two prefixes on one node
        // never claim each other's machines.
        assert_eq!(Notebook::new("photon").read(&text).identity.uuid, "");

        // A prefix nobody set still has to produce a marker that can be found.
        assert!(Notebook::new("   ").written("u-9", None).starts_with("[photon] "));
    }

    #[test]
    fn an_identifier_is_told_from_a_word_somebody_wrote() {
        assert!(looks_like_uuid("7f1d2e1e-0000-4000-8000-000000000001"));
        assert!(looks_like_uuid("11111111-1111-4111-8111-000000000900"));
        assert!(!looks_like_uuid("staging"));
        assert!(!looks_like_uuid("7f1d2e1e-0000-4000-8000"));
        assert!(!looks_like_uuid("7f1d2e1e-0000-4000-8000-00000000000g"));
        assert!(!looks_like_uuid(""));
    }
}
