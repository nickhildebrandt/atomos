// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-KUBERNETES-8. Technique: fuzz. Oracle: invariant.
//!
//! What Kubernetes' API server answers of a Secret, read by the one reader
//! of it (`atomos_kubernetes::secret::read`, decision 0389; §7: every parser
//! boundary). Whatever the bytes are, the reader refuses them or reads a
//! Secret whose name, namespace and keys the API admits -- never a crash. It
//! reads the Secret's names, labels, annotations and keys, never its values,
//! and refuses it by where it stops being a Secret, never by a value it
//! holds. The answer is a cluster's API server's. Its seeds are a Secret an
//! apply answered and one with no data.
//!
//! Checksums: none.

use atomos_kubernetes::object::{Name, Namespace};
use atomos_kubernetes::secret::{self, Key};

/// One run: read the Secret, and hold what is read to what it says.
fn exercise(data: &[u8]) {
    let Ok(read) = secret::read(data) else {
        return;
    };
    assert_eq!(Name::read(read.name().as_str()).as_ref(), Some(read.name()));
    assert_eq!(
        Namespace::read(read.namespace().as_str()).as_ref(),
        Some(read.namespace())
    );
    for key in read.keys() {
        assert_eq!(Key::read(key.as_str()).as_ref(), Some(key));
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
