//! The networks gone into before, kept so that the recovery may go into
//! them again: what a file holds, how it reads, and how a network goes into
//! it and out of it again.
//!
//! What is kept is kept here and nowhere else: the supplicant's own file is
//! written by the supplicant, and is gone with the ramdisk.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::supplicant::Security;

/// The networks gone into before, and whether one in range is joined by
/// itself.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Saved {
    /// Whether a network kept here is joined by itself when it is in range.
    pub auto: bool,
    /// The networks, the one gone into last first.
    pub networks: Vec<SavedNetwork>,
}

/// A network gone into before, and what it takes to go into it again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedNetwork {
    /// The name as bytes, which is what a scan reports and what the
    /// supplicant is given.
    pub ssid: Vec<u8>,
    /// The name as shown, which a name that does not read as text keeps
    /// apart from its bytes.
    pub name: String,
    pub security: Security,
    /// The password the network was joined with; empty for one that takes
    /// none.
    pub password: String,
}

impl SavedNetwork {
    /// A network joined with a password, as the screen knows it.
    pub fn joined(ssid: Vec<u8>, name: String, security: Security, password: &str) -> SavedNetwork {
        SavedNetwork { ssid, name, security, password: password.to_owned() }
    }
}

/// What the file holds: the networks, and the one setting beside them. A
/// field left out reads as what it is here.
#[derive(Serialize, Deserialize)]
struct File {
    #[serde(default)]
    auto: bool,
    #[serde(default)]
    networks: Vec<Item>,
}

/// One network as the file holds it: the security by name, so that a file
/// reads as it was written.
#[derive(Serialize, Deserialize)]
struct Item {
    ssid: Vec<u8>,
    name: String,
    security: String,
    #[serde(default)]
    password: String,
}

impl Saved {
    /// Read what the file says. A network whose security this build does not
    /// know is left out and the rest are kept, so that a file written by a
    /// later build still gives what this one can use.
    pub fn read(text: &str) -> Result<Saved> {
        let file: File = serde_json::from_str(text).context("read the networks kept")?;
        let networks = file
            .networks
            .into_iter()
            .filter_map(|item| {
                let security = Security::of_name(&item.security)?;
                Some(SavedNetwork { ssid: item.ssid, name: item.name, security, password: item.password })
            })
            .collect();
        Ok(Saved { auto: file.auto, networks })
    }

    /// What is written, which reads back as what is here.
    pub fn text(&self) -> String {
        let file = File { auto: self.auto, networks: self.networks.iter().map(Item::of).collect() };
        serde_json::to_string_pretty(&file).expect("the networks kept are written as JSON")
    }

    /// The network with these bytes, if it was gone into before.
    pub fn get(&self, ssid: &[u8]) -> Option<&SavedNetwork> {
        self.networks.iter().find(|net| net.ssid == ssid)
    }

    /// Keep `network` in the place of the one with the same bytes, or at the
    /// front, as the one gone into last.
    pub fn keep(&mut self, network: SavedNetwork) {
        self.networks.retain(|net| net.ssid != network.ssid);
        self.networks.insert(0, network);
    }

    /// Forget the network with these bytes; whether there was one.
    pub fn forget(&mut self, ssid: &[u8]) -> bool {
        let before = self.networks.len();
        self.networks.retain(|net| net.ssid != ssid);
        before != self.networks.len()
    }
}

impl Item {
    fn of(net: &SavedNetwork) -> Item {
        Item { ssid: net.ssid.clone(), name: net.name.clone(), security: net.security.name().to_owned(), password: net.password.clone() }
    }
}

impl Security {
    /// How the security is named in a file kept here.
    fn name(self) -> &'static str {
        match self {
            Security::Open => "open",
            Security::Owe => "owe",
            Security::Wep => "wep",
            Security::Psk => "psk",
            Security::Sae => "sae",
            Security::PskSae => "psk-sae",
            Security::Enterprise => "enterprise",
        }
    }

    /// The security a name in a file kept here stands for, if this build
    /// knows it.
    fn of_name(name: &str) -> Option<Security> {
        Some(match name {
            "open" => Security::Open,
            "owe" => Security::Owe,
            "wep" => Security::Wep,
            "psk" => Security::Psk,
            "sae" => Security::Sae,
            "psk-sae" => Security::PskSae,
            "enterprise" => Security::Enterprise,
            _ => return None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn home() -> SavedNetwork {
        SavedNetwork::joined(b"Home".to_vec(), "Home".to_owned(), Security::Psk, "hunter2")
    }

    #[test]
    fn what_is_written_reads_back_as_what_was_kept() {
        let mut saved = Saved { auto: true, networks: Vec::new() };
        saved.keep(home());
        let back = Saved::read(&saved.text()).expect("the text written reads");
        assert_eq!(back, saved);
    }

    #[test]
    fn a_network_kept_again_takes_the_place_of_the_one_before_it() {
        let mut saved = Saved::default();
        saved.keep(home());
        saved.keep(SavedNetwork::joined(b"Work".to_vec(), "Work".to_owned(), Security::Sae, "swordfish"));
        saved.keep(SavedNetwork::joined(b"Home".to_vec(), "Home".to_owned(), Security::Psk, "hunter3"));
        assert_eq!(saved.networks.len(), 2);
        assert_eq!(saved.get(b"Home").map(|net| net.password.as_str()), Some("hunter3"));
        assert_eq!(saved.networks[0].name, "Home");
    }

    #[test]
    fn a_network_forgotten_is_gone_and_says_so() {
        let mut saved = Saved::default();
        saved.keep(home());
        assert!(saved.forget(b"Home"));
        assert!(!saved.forget(b"Home"));
        assert!(saved.networks.is_empty());
    }

    #[test]
    fn a_security_this_build_does_not_know_leaves_the_rest_kept() {
        let text = r#"{"auto":false,"networks":[{"ssid":[72,111,109,101],"name":"Home","security":"psk","password":"hunter2"},{"ssid":[66,97,114],"name":"Bar","security":"wpa4","password":"x"}]}"#;
        let saved = Saved::read(text).expect("the text reads");
        assert_eq!(saved.networks.len(), 1);
        assert_eq!(saved.networks[0].name, "Home");
    }

    #[test]
    fn a_field_left_out_reads_as_what_it_is_here() {
        let text = r#"{"networks":[{"ssid":[67,97,102,101],"name":"Cafe","security":"open"}]}"#;
        let saved = Saved::read(text).expect("the text reads");
        assert!(!saved.auto);
        assert_eq!(saved.networks[0].password, "");
        assert_eq!(saved.networks[0].security, Security::Open);
    }
}