// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-KUBERNETES-3, REQ-KUBERNETES-4. Technique: fuzz. Oracle: invariant.
//!
//! What Kubernetes' API server answers, read by the one reader of its
//! objects and lists (`atomos_kubernetes::object::read`, §7: every parser
//! boundary), and each kind's view on it -- a Lease, a node, a pod.
//! Whatever the bytes are, the reader refuses them or reads objects
//! whose names the API admits, each written back reading as it was read
//! -- never a crash -- and each view refuses or reads.

use atomos_kubernetes::lease::Lease;
use atomos_kubernetes::node::Node;
use atomos_kubernetes::object::{self, Name};
use atomos_kubernetes::pod::Pod;

/// One run: read the answer, and hold what is read to what it says.
fn exercise(data: &[u8]) {
    let Ok(objects) = object::read(data) else {
        return;
    };
    for read in objects {
        assert_eq!(Name::read(read.name().as_str()).as_ref(), Some(read.name()));
        let again = object::read(&read.written(|_| {})).expect("read again");
        assert_eq!(again.first(), Some(&read));
        if let Ok(node) = Node::of(&read) {
            assert_eq!(&node.labels, read.labels());
        }
        if let Ok(pod) = Pod::of(read.clone()) {
            assert_eq!(pod.uid.as_str().len(), 36);
        }
        if let Ok(lease) = Lease::of(read) {
            assert!(i32::try_from(lease.transitions()).is_ok());
        }
    }
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_kubernetes_object: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
