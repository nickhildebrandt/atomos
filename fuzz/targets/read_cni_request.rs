// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-FIREWALL-233, REQ-FIREWALL-234. Technique: property. Oracle: invariant.
//!
//! The network configuration the runtime hands the pods' bridge's plugin
//! on its standard input (§7: every parser boundary; roadmap M5.157), read
//! raw as `atomos_pod_ports::request::read` reads it -- its version, its
//! bridge, the chain's previous result and GC's valid attachments --, then
//! the binding its previous result says of the bridge's port, every
//! interface taken as a port of the bridge.
//!
//! What reads speaks a version the plugin speaks, names a bridge and
//! attachments that are names; a binding's port is an interface's name,
//! its element the set's key's 28 bytes, its line names the port quoted
//! and the pod's address, and the binding is read back from its line.
//!
//! Checksums: none.

use atomos_pod_ports::attachment;
use atomos_pod_ports::binding::{self, Binding};
use atomos_pod_ports::request::{self, SUPPORTED};

/// One run: read the input as a configuration and, where it reads, the
/// binding of its previous result.
fn exercise(data: &[u8]) {
    let Ok(asked) = request::read(data) else {
        return;
    };
    assert!(SUPPORTED.contains(&asked.version.as_str()));
    if let Some(valid) = &asked.valid {
        for attachment in valid {
            assert!(attachment::is_file_name(&attachment.file_name()));
        }
    }
    let (Some(previous), Some(bridge)) = (&asked.previous, asked.bridge.as_deref()) else {
        return;
    };
    assert!(attachment::is_interface(bridge));
    if let Ok(bound) = Binding::of(previous, bridge, |_| true) {
        assert!(attachment::is_interface(bound.port()));
        assert_ne!(bound.port(), bridge);
        let element = bound.element().expect("an element of a checked port");
        assert_eq!(element.key.len(), 28);
        assert_eq!(
            binding::port_of(&element),
            Some(bound.port().as_bytes().to_vec())
        );
        let line = bound.line();
        assert!(line.contains(&format!("\"{}\"", bound.port())));
        assert!(line.ends_with(&format!(" . {} }}", bound.address())));
        assert_eq!(Binding::written(&line), Some(bound));
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
