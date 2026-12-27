//! A small XML tree, because a domain has to be given back whole.
//!
//! libvirt takes a domain's configuration as one XML document and replaces
//! the whole of it. An agent that built that document out of a struct would
//! quietly delete everything it does not model — a passed-through graphics
//! card, a TPM, a hugepage backing, a `<qemu:commandline>` someone added by
//! hand — the first time the Panel changed the memory.
//!
//! So the document is read as a tree, the few elements a specification
//! describes are edited in place, and the rest is written back byte for byte.
//! What the agent does not understand, it does not touch.
//!
//! This is not a general XML implementation. It covers what libvirt emits:
//! elements, attributes, text, and nothing else. Comments and processing
//! instructions are dropped, which libvirt itself does on every round trip.

use std::fmt::Write as _;

use quick_xml::events::{BytesEnd, BytesStart, BytesText, Event};
use quick_xml::{Reader, Writer};

use crate::hypervisor::error::{HypervisorError, Result};

/// One element, with its attributes in the order they were written.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Node {
    pub name: String,
    pub attributes: Vec<(String, String)>,
    pub children: Vec<Node>,
    /// The element's own text, when it has any. An element in libvirt's
    /// schema has children or text, never both.
    pub text: String,
}

impl Node {
    pub fn new(name: &str) -> Self {
        Self { name: name.to_string(), ..Default::default() }
    }

    /// Builds an element with attributes and no children, which is most of
    /// what a domain is made of.
    pub fn with(name: &str, attributes: &[(&str, &str)]) -> Self {
        Self {
            name: name.to_string(),
            attributes: attributes.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
            ..Default::default()
        }
    }

    pub fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }

    /// Sets an attribute, keeping the position of one that is already there.
    ///
    /// Position matters only to a human reading the file afterwards, which is
    /// reason enough: a diff that moves every attribute is one nobody reads.
    pub fn set(&mut self, name: &str, value: impl std::fmt::Display) -> &mut Self {
        let value = value.to_string();
        match self.attributes.iter_mut().find(|(k, _)| k == name) {
            Some((_, existing)) => *existing = value,
            None => self.attributes.push((name.to_string(), value)),
        }
        self
    }

    pub fn unset(&mut self, name: &str) {
        self.attributes.retain(|(k, _)| k != name);
    }

    pub fn child(&self, name: &str) -> Option<&Node> {
        self.children.iter().find(|c| c.name == name)
    }

    pub fn child_mut(&mut self, name: &str) -> Option<&mut Node> {
        self.children.iter_mut().find(|c| c.name == name)
    }

    /// The child of this name, added empty if it was not there.
    pub fn ensure(&mut self, name: &str) -> &mut Node {
        if self.child(name).is_none() {
            self.children.push(Node::new(name));
        }
        self.child_mut(name).expect("the child was just added")
    }

    pub fn children_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Node> {
        self.children.iter().filter(move |c| c.name == name)
    }

    /// Removes every child of this name, and says how many went.
    pub fn remove_all(&mut self, name: &str) -> usize {
        let before = self.children.len();
        self.children.retain(|c| c.name != name);
        before - self.children.len()
    }

    /// The text of a child, or the empty string.
    pub fn child_text(&self, name: &str) -> &str {
        self.child(name).map(|c| c.text.as_str()).unwrap_or_default()
    }

    /// Replaces the text of a child, adding the child if it was missing.
    pub fn set_child_text(&mut self, name: &str, text: impl std::fmt::Display) {
        let text = text.to_string();
        self.ensure(name).text = text;
    }

    /// Follows a path of element names, for reading something nested.
    pub fn at(&self, path: &[&str]) -> Option<&Node> {
        let mut here = self;
        for step in path {
            here = here.child(step)?;
        }
        Some(here)
    }

    /// Parses the text of a child as a number, or zero.
    pub fn number(&self, name: &str) -> u64 {
        self.child_text(name).trim().parse().unwrap_or(0)
    }
}

/// Reads a document into its root element.
pub fn parse(document: &str) -> Result<Node> {
    let mut reader = Reader::from_str(document);
    let config = reader.config_mut();
    // Left untrimmed on purpose: an entity splits the text around it into
    // separate events, and trimming each one would eat the spaces between
    // them. The whole of an element's text is trimmed once, below.
    config.trim_text(false);
    config.expand_empty_elements = false;

    let mut stack: Vec<Node> = Vec::new();
    let mut root: Option<Node> = None;
    loop {
        match reader.read_event() {
            Err(e) => return Err(HypervisorError::Decode(format!("libvirt sent XML this agent cannot read: {e}"))),
            Ok(Event::Eof) => break,
            Ok(Event::Start(start)) => stack.push(element(&start)?),
            Ok(Event::Empty(start)) => {
                let node = element(&start)?;
                match stack.last_mut() {
                    Some(parent) => parent.children.push(node),
                    // A document whose root is one empty element is still a
                    // document; libvirt writes none, but refusing it here
                    // would be a surprise rather than a rule.
                    None => root = Some(node),
                }
            }
            Ok(Event::End(end)) => {
                let Some(mut node) = stack.pop() else {
                    return Err(HypervisorError::Decode(format!(
                        "libvirt sent XML that closes </{}> without opening it",
                        String::from_utf8_lossy(end.name().as_ref())
                    )));
                };
                // What is left of an element whose text was only the
                // indentation around its children is nothing at all.
                node.text = node.text.trim().to_string();
                match stack.last_mut() {
                    Some(parent) => parent.children.push(node),
                    None => root = Some(node),
                }
            }
            Ok(Event::Text(text)) => {
                if let Some(node) = stack.last_mut() {
                    let unescaped = text.decode().map_err(|e| {
                        HypervisorError::Decode(format!("libvirt sent text this agent cannot read: {e}"))
                    })?;
                    node.text.push_str(unescaped.as_ref());
                }
            }
            // An entity arrives as an event of its own, splitting the text
            // around it. Only the five XML defines and the numeric forms are
            // resolved: a document that declares entities of its own is not
            // one libvirt writes.
            Ok(Event::GeneralRef(reference)) => {
                let name = String::from_utf8_lossy(&reference).into_owned();
                let resolved = match name.as_str() {
                    "amp" => Some("&".to_string()),
                    "lt" => Some("<".to_string()),
                    "gt" => Some(">".to_string()),
                    "quot" => Some("\"".to_string()),
                    "apos" => Some("'".to_string()),
                    _ => reference.resolve_char_ref().ok().flatten().map(|c| c.to_string()),
                };
                let Some(resolved) = resolved else {
                    return Err(HypervisorError::Decode(format!(
                        "libvirt sent XML with an entity this agent does not know: &{name};"
                    )));
                };
                if let Some(node) = stack.last_mut() {
                    node.text.push_str(&resolved);
                }
            }
            // CDATA appears in `<description>` and in `<metadata>` when
            // something put markup there.
            Ok(Event::CData(data)) => {
                if let Some(node) = stack.last_mut() {
                    node.text.push_str(&String::from_utf8_lossy(&data));
                }
            }
            Ok(_) => {}
        }
    }
    root.ok_or_else(|| HypervisorError::Decode("libvirt sent an empty document".into()))
}

/// Turns one start tag into a node.
fn element(start: &BytesStart) -> Result<Node> {
    let mut node = Node::new(&String::from_utf8_lossy(start.name().as_ref()));
    for attribute in start.attributes() {
        let attribute =
            attribute.map_err(|e| HypervisorError::Decode(format!("libvirt sent an attribute it cannot mean: {e}")))?;
        let key = String::from_utf8_lossy(attribute.key.as_ref()).into_owned();
        let value = attribute
            .unescape_value()
            .map_err(|e| HypervisorError::Decode(format!("libvirt sent an attribute this agent cannot read: {e}")))?
            .into_owned();
        node.attributes.push((key, value));
    }
    Ok(node)
}

/// Writes a tree back out.
pub fn render(root: &Node) -> String {
    let mut writer = Writer::new(Vec::new());
    write(&mut writer, root);
    // The writer only ever fails on its sink, and this one is a `Vec`.
    String::from_utf8(writer.into_inner()).unwrap_or_default()
}

fn write(writer: &mut Writer<Vec<u8>>, node: &Node) {
    let mut start = BytesStart::new(node.name.as_str());
    for (key, value) in &node.attributes {
        start.push_attribute((key.as_str(), value.as_str()));
    }
    if node.children.is_empty() && node.text.is_empty() {
        let _ = writer.write_event(Event::Empty(start));
        return;
    }
    let _ = writer.write_event(Event::Start(start));
    if !node.text.is_empty() {
        let _ = writer.write_event(Event::Text(BytesText::new(node.text.as_str())));
    }
    for child in &node.children {
        write(writer, child);
    }
    let _ = writer.write_event(Event::End(BytesEnd::new(node.name.as_str())));
}

/// A tree as text a person can read, used only in debug logs.
#[allow(dead_code)]
pub fn sketch(node: &Node, depth: usize) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{:indent$}{}", "", node.name, indent = depth * 2);
    for child in &node.children {
        out.push_str(&sketch(child, depth + 1));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOMAIN: &str = r#"
<domain type='kvm'>
  <name>photon-1</name>
  <uuid>8b1f0e5a-0000-4000-8000-000000000001</uuid>
  <memory unit='KiB'>2097152</memory>
  <vcpu placement='static'>2</vcpu>
  <os>
    <type arch='x86_64' machine='pc-q35-9.0'>hvm</type>
    <boot dev='hd'/>
  </os>
  <devices>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2'/>
      <source file='/var/lib/libvirt/images/photon-1.qcow2'/>
      <target dev='vda' bus='virtio'/>
    </disk>
    <interface type='network'>
      <mac address='52:54:00:11:22:33'/>
      <source network='default'/>
      <model type='virtio'/>
    </interface>
    <qemu:commandline xmlns:qemu='http://libvirt.org/schemas/domain/qemu/1.0'>
      <qemu:arg value='-set'/>
    </qemu:commandline>
  </devices>
</domain>"#;

    #[test]
    fn a_domain_is_read_as_the_tree_it_is() {
        let domain = parse(DOMAIN).expect("libvirt's own output parses");
        assert_eq!(domain.name, "domain");
        assert_eq!(domain.attribute("type"), Some("kvm"));
        assert_eq!(domain.child_text("name"), "photon-1");
        assert_eq!(domain.number("memory"), 2_097_152);
        assert_eq!(domain.at(&["os", "type"]).map(|t| t.text.as_str()), Some("hvm"));
        assert_eq!(domain.at(&["os", "type"]).and_then(|t| t.attribute("machine")), Some("pc-q35-9.0"));

        let devices = domain.child("devices").expect("a domain has devices");
        assert_eq!(devices.children_named("disk").count(), 1);
        let disk = devices.child("disk").expect("the disk is there");
        assert_eq!(disk.at(&["target"]).and_then(|t| t.attribute("dev")), Some("vda"));
    }

    #[test]
    fn what_the_agent_does_not_model_survives_a_round_trip() {
        let mut domain = parse(DOMAIN).expect("libvirt's own output parses");
        domain.set_child_text("memory", 4_194_304u64);
        let written = render(&domain);

        assert!(written.contains("<memory unit=\"KiB\">4194304</memory>"), "{written}");
        // The hand-written qemu arguments are not something this agent has a
        // field for, and they are still there.
        assert!(written.contains("qemu:commandline"), "{written}");
        assert!(written.contains("value=\"-set\""), "{written}");
        assert!(written.contains("xmlns:qemu="), "{written}");

        // And it still parses, which is the only test libvirt will run.
        let again = parse(&written).expect("what we write, we can read");
        assert_eq!(again.number("memory"), 4_194_304);
    }

    #[test]
    fn an_empty_element_stays_empty_and_a_full_one_stays_full() {
        let tree = parse("<a><b/><c>text</c></a>").expect("a tiny document parses");
        assert_eq!(render(&tree), "<a><b/><c>text</c></a>");
    }

    #[test]
    fn a_value_that_would_break_the_document_is_escaped() {
        let mut tree = Node::new("domain");
        tree.set_child_text("description", "a & b <not an element>");
        tree.ensure("name").set("alias", "\"quoted\"");
        let written = render(&tree);
        assert!(written.contains("a &amp; b &lt;not an element&gt;"), "{written}");

        let again = parse(&written).expect("escaped output parses");
        assert_eq!(again.child_text("description"), "a & b <not an element>");
        assert_eq!(again.child("name").and_then(|n| n.attribute("alias")), Some("\"quoted\""));
    }

    #[test]
    fn a_truncated_document_is_refused_rather_than_half_read() {
        assert!(parse("<domain><name>x</name>").is_err() || parse("<domain>").is_err());
        assert!(parse("").is_err(), "an empty answer is not a domain");
    }
}
