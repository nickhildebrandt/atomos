// SPDX-License-Identifier: Apache-2.0

//! `WireGuard`: what the machine needs of itself for an access (Q-132).
//!
//! What is written for it, run against an in-memory image with a stand-in for
//! the sandbox. Its profile is the profiles' maker's and its port the
//! firewall's, each tested there; whether the tunnel comes up with the vault's
//! key is the acceptance test's question, asked on a booted machine.

mod base;

use std::collections::BTreeMap;
use std::sync::Mutex;

use atomos_config::parse;
use atomos_engine::plan::{self, Auxiliary};
use atomos_engine::run;
use atomos_engine::store::Cache;
use atomos_modulekit::sandbox::{Refusal, Sandbox};
use atomos_modulekit::{Rootfs, Sources};

/// A sandbox that installs nothing and remembers what it was asked for.
#[derive(Default)]
struct Recording {
    asked: Mutex<Vec<String>>,
}

impl Sandbox for Recording {
    fn run(
        &self,
        _: &mut Rootfs,
        commands: &[Vec<String>],
        _: &BTreeMap<String, String>,
    ) -> Result<(), Refusal> {
        let mut asked = self.asked.lock().expect("nothing else holds it");
        for command in commands {
            asked.extend(command.iter().cloned());
        }
        Ok(())
    }
}

fn build(source: &str, sandbox: &Recording) -> Rootfs {
    let config = parse("wireguard.yaml", source).expect("the fixture parses");
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
    let mut image = base::image();
    run::run(
        &plan,
        &registry,
        &mut image,
        &Sources::new("/nonexistent"),
        sandbox,
        &Cache::none(),
    )
    .unwrap_or_else(|error| panic!("{error}"));
    image
}

/// A gateway with a `WireGuard` network of its own on `WireGuard`'s port, and
/// an office network with a wire joined on another.
const GATEWAY: &str = "name: gw\nnetworks:\n  - name: uplink\n    role: consumer\n    \
     address: dhcp\n    public: true\n  - name: vpn\n    role: provider\n    \
     address: 10.99.0.1/24\n  - name: office\n    role: provider\n    vlan: 20\n    \
     address: 10.98.0.1/24\n\
     dns:\n  upstream: [9.9.9.9, 149.112.112.112]\nusers:\n  - name: nick\n\
     vault:\n  unlock: passphrase\n\
     wireguard:\n  - network: vpn\n    peers:\n      - name: nick-laptop\n        \
     user: nick\n        address: 10.99.0.2\n        \
     key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n  - network: office\n    port: 51821\n    \
     peers:\n      - name: nick-phone\n        user: nick\n        address: 10.98.0.2\n        \
     key: +/v8/f7/AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBk=\n";

const SYSCTL: &str = "/etc/sysctl.d/70-atomos-wireguard.conf";

#[test]
fn an_access_brings_wg_loose_filtering_on_each_tunnel_and_an_answer_beside_a_wire() {
    let sandbox = Recording::default();
    let image = build(GATEWAY, &sandbox);
    let asked = sandbox.asked.lock().expect("nothing else holds it").clone();
    assert!(asked.contains(&"wireguard-tools".to_owned()), "{asked:?}");
    let sysctl = String::from_utf8(image.read(SYSCTL).expect("written").to_vec()).expect("text");
    for line in [
        "net.ipv4.conf.vpn.rp_filter = 2\n",
        // The tunnel beside the office's wire, and the wire answering for
        // its peers.
        "net.ipv4.conf.office-wg.rp_filter = 2\n",
        "net.ipv4.conf.office.proxy_arp = 1\n",
    ] {
        assert!(sysctl.contains(line), "{line:?} in:\n{sysctl}");
    }
    assert!(
        !sysctl.contains("uplink") && !sysctl.contains("office.rp_filter"),
        "every other interface keeps the strict mode:\n{sysctl}"
    );
    assert!(
        !sysctl.contains("vpn.proxy_arp"),
        "a network of its own has no wire to answer on:\n{sysctl}"
    );
}

#[test]
fn a_machine_with_no_access_has_none_of_it() {
    let sandbox = Recording::default();
    // Without an access the VPN's networks would be ordinary ones, with a
    // VLAN each, and its vault one opened for nothing: the machine keeps its
    // uplink and its users.
    let image = build(
        "name: gw\nnetworks:\n  - name: uplink\n    role: consumer\n    address: dhcp\n    \
         public: true\nusers:\n  - name: nick\n",
        &sandbox,
    );
    assert!(!image.exists(SYSCTL));
    let asked = sandbox.asked.lock().expect("nothing else holds it").clone();
    assert!(!asked.contains(&"wireguard-tools".to_owned()), "{asked:?}");
}

#[test]
fn a_step_that_does_not_say_its_tunnels_is_refused() {
    use atomos_modulekit::{Build, Module as _, Step};

    let mut image = base::image();
    let sandbox = Recording::default();
    let Err(error) = atomos_modules::wireguard::WireGuard.run(
        &Step::new("wireguard", "configure it"),
        &mut Build {
            image: &mut image,
            sources: &Sources::new("/nonexistent"),
            sandbox: &sandbox,
            written: &atomos_modulekit::Written::default(),
        },
    ) else {
        panic!("a step with no tunnels in it");
    };
    assert!(error.to_string().contains("no tunnels"), "{error}");
}
