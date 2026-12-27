//! Cloud-init documents built from the Panel's structured settings.
//!
//! Proxmox has settings of its own for an account, a password, SSH keys and
//! an address per interface, and renders the drive from them. Incus has none:
//! it carries three documents — `cloud-init.user-data`,
//! `cloud-init.vendor-data`, `cloud-init.network-config` — and hands them to
//! the guest untouched.
//!
//! So the agent renders them, and a raw document the Panel supplied replaces
//! what is rendered here rather than being merged with it. Merging two
//! cloud-config documents is not something either side could predict the
//! result of, and a Panel that sends a `user-data` of its own means it.

use crate::hypervisor::types::{AddressMode, CloudInit, NicSpec};

/// Renders `user-data`, or `None` when there is nothing to say.
pub fn user_data(ci: &CloudInit) -> Option<String> {
    let account = ci.user.as_deref().filter(|u| !u.is_empty());
    let has_account = account.is_some() && (!ci.ssh_keys.is_empty() || ci.password.is_some());
    if !has_account && ci.hostname.is_none() && !ci.upgrade_packages {
        return None;
    }

    let mut out = String::from("#cloud-config\n");
    if let Some(hostname) = &ci.hostname {
        out.push_str(&format!("hostname: {}\n", quoted(hostname)));
        // Without this cloud-init only sets the transient host name, and the
        // guest goes back to the image's on the next boot.
        out.push_str("preserve_hostname: false\n");
    }

    if let Some(user) = account {
        out.push_str("users:\n");
        out.push_str("  - name: ");
        out.push_str(&quoted(user));
        out.push('\n');
        // An account the Panel created is the one an operator administers the
        // guest with, so it gets sudo; cloud-init's own default account is
        // kept alongside it rather than replaced.
        out.push_str("    sudo: ALL=(ALL) NOPASSWD:ALL\n");
        out.push_str("    shell: /bin/bash\n");
        out.push_str("    lock_passwd: false\n");
        if !ci.ssh_keys.is_empty() {
            out.push_str("    ssh_authorized_keys:\n");
            for key in &ci.ssh_keys {
                out.push_str(&format!("      - {}\n", quoted(key.trim())));
            }
        }
    }

    if let (Some(user), Some(password)) = (account, ci.password.as_deref().filter(|p| !p.is_empty())) {
        // Written as plain text and hashed by cloud-init in the guest. The
        // agent has no password hashing of its own, and adding one to put a
        // crypt(3) string in a document that travels the same way would buy
        // nothing: whoever can read the instance's config can read either.
        out.push_str("chpasswd:\n  expire: false\n  list: |\n");
        out.push_str(&format!("    {user}:{password}\n"));
        out.push_str("ssh_pwauth: true\n");
    }

    if ci.upgrade_packages {
        out.push_str("package_update: true\npackage_upgrade: true\n");
    }
    Some(out)
}

/// Renders `network-config` version 2, or `None` when every interface is left
/// to find its own address.
pub fn network_config(ci: &CloudInit, nics: &[NicSpec]) -> Option<String> {
    let configured: Vec<&crate::hypervisor::types::IpConfig> =
        ci.ip_configs.iter().filter(|c| !matches!((&c.v4, &c.v6), (AddressMode::None, AddressMode::None))).collect();
    if configured.is_empty() {
        return None;
    }

    let mut out = String::from("version: 2\nethernets:\n");
    for config in &configured {
        // cloud-init matches an interface by the name the guest gave it,
        // which for a virtio device on a modern distribution is `enp5s0` and
        // not `eth0`. Matching on the hardware address instead is the only
        // way to be sure the right interface is configured.
        let mac = nics.iter().find(|n| n.index == config.index).and_then(|n| n.mac);
        out.push_str(&format!("  id{}:\n", config.index));
        if let Some(mac) = mac {
            out.push_str(&format!("    match:\n      macaddress: {}\n", mac.to_string().to_ascii_lowercase()));
            out.push_str(&format!("    set-name: eth{}\n", config.index));
        }

        let mut addresses = Vec::new();
        let mut gateways = Vec::new();
        for (mode, family) in [(&config.v4, 4u8), (&config.v6, 6u8)] {
            match mode {
                AddressMode::Dhcp => out.push_str(&format!("    dhcp{family}: true\n")),
                AddressMode::Auto if family == 6 => out.push_str("    accept-ra: true\n"),
                AddressMode::Auto => out.push_str("    dhcp4: true\n"),
                AddressMode::Static { address, gateway } => {
                    addresses.push(address.to_string());
                    if let Some(gateway) = gateway {
                        gateways.push((family, gateway.to_string()));
                    }
                }
                AddressMode::None => {}
            }
        }
        if !addresses.is_empty() {
            out.push_str("    addresses:\n");
            for address in &addresses {
                out.push_str(&format!("      - {address}\n"));
            }
        }
        for (family, gateway) in &gateways {
            // `gateway4` and `gateway6` are deprecated in netplan in favour
            // of a default route, but every cloud-init in the wild still
            // reads them and not every one reads the replacement.
            out.push_str(&format!("    gateway{family}: {gateway}\n"));
        }

        if !ci.nameservers.is_empty() || ci.search_domain.is_some() {
            out.push_str("    nameservers:\n");
            if let Some(domain) = &ci.search_domain {
                out.push_str(&format!("      search: [{}]\n", quoted(domain)));
            }
            if !ci.nameservers.is_empty() {
                let list: Vec<String> = ci.nameservers.iter().map(|n| n.to_string()).collect();
                out.push_str(&format!("      addresses: [{}]\n", list.join(", ")));
            }
        }
    }
    Some(out)
}

/// Quotes a scalar so that a value holding a colon, a `#` or a leading digit
/// is still the value it was meant to be.
fn quoted(value: &str) -> String {
    let safe = !value.is_empty()
        && value.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        && !value.starts_with(|c: char| c.is_ascii_digit());
    if safe { value.to_string() } else { format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\"")) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hypervisor::types::{IpConfig, MacAddress};

    #[test]
    fn nothing_to_say_writes_no_document() {
        assert!(user_data(&CloudInit::default()).is_none());
        // An account with no way to log in to it is nothing to say either.
        let bare = CloudInit { user: Some("photon".into()), ..CloudInit::default() };
        assert!(user_data(&bare).is_none());
    }

    #[test]
    fn an_account_gets_its_keys_and_its_password() {
        let ci = CloudInit {
            user: Some("photon".into()),
            password: Some("s3cr#t: value".into()),
            ssh_keys: vec!["ssh-ed25519 AAAAC3Nz user@host".into()],
            hostname: Some("web-01".into()),
            upgrade_packages: true,
            ..CloudInit::default()
        };
        let document = user_data(&ci).expect("there is something to say");
        assert!(document.starts_with("#cloud-config\n"), "{document}");
        assert!(document.contains("hostname: web-01"), "{document}");
        assert!(document.contains("- name: photon"), "{document}");
        assert!(document.contains("- \"ssh-ed25519 AAAAC3Nz user@host\""), "{document}");
        assert!(document.contains("photon:s3cr#t: value"), "{document}");
        assert!(document.contains("package_upgrade: true"), "{document}");

        // And it has to be a document, not something that looks like one.
        let parsed: serde_yaml::Value = serde_yaml::from_str(&document).expect("valid yaml");
        assert_eq!(parsed["hostname"].as_str(), Some("web-01"));
        assert_eq!(parsed["users"][0]["name"].as_str(), Some("photon"));
    }

    #[test]
    fn an_interface_is_matched_by_its_address_not_its_name() {
        let mac: MacAddress = "00:16:3e:11:22:33".parse().unwrap();
        let ci = CloudInit {
            ip_configs: vec![IpConfig {
                index: 0,
                v4: AddressMode::Static {
                    address: "192.0.2.10/24".parse().unwrap(),
                    gateway: Some("192.0.2.1".parse().unwrap()),
                },
                v6: AddressMode::Dhcp,
            }],
            nameservers: vec!["1.1.1.1".parse().unwrap()],
            search_domain: Some("example.com".into()),
            ..CloudInit::default()
        };
        let nics = vec![NicSpec { index: 0, mac: Some(mac), ..NicSpec::default() }];
        let document = network_config(&ci, &nics).expect("an address was configured");

        let parsed: serde_yaml::Value = serde_yaml::from_str(&document).expect("valid yaml");
        assert_eq!(parsed["version"].as_u64(), Some(2));
        let eth = &parsed["ethernets"]["id0"];
        assert_eq!(eth["match"]["macaddress"].as_str(), Some("00:16:3e:11:22:33"));
        assert_eq!(eth["addresses"][0].as_str(), Some("192.0.2.10/24"));
        assert_eq!(eth["gateway4"].as_str(), Some("192.0.2.1"));
        assert_eq!(eth["dhcp6"].as_bool(), Some(true));
        assert_eq!(eth["nameservers"]["addresses"][0].as_str(), Some("1.1.1.1"));
        assert_eq!(eth["nameservers"]["search"][0].as_str(), Some("example.com"));
    }

    #[test]
    fn an_interface_left_alone_writes_no_document() {
        let ci = CloudInit {
            ip_configs: vec![IpConfig { index: 0, v4: AddressMode::None, v6: AddressMode::None }],
            ..CloudInit::default()
        };
        assert!(network_config(&ci, &[]).is_none());
    }

    #[test]
    fn a_value_that_would_break_the_document_is_quoted() {
        assert_eq!(quoted("photon"), "photon");
        assert_eq!(quoted("web-01.example.com"), "web-01.example.com");
        assert_eq!(quoted("01-web"), "\"01-web\"");
        assert_eq!(quoted("a: b"), "\"a: b\"");
        assert_eq!(quoted("say \"hi\""), "\"say \\\"hi\\\"\"");
        assert_eq!(quoted(""), "\"\"");
    }
}
