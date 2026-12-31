// SPDX-License-Identifier: Apache-2.0

//! What the keyring's tests that stand up its sockets share: a vault, a
//! directory of the test's own, a socket's path through that directory's
//! descriptor, and a stand-in for `/proc` that says which unit asks.

use std::path::{Path, PathBuf};

use atomos_cryptography::password::Cost;
use atomos_secret::{Buffer, SecretBox};
use atomos_vault::Vault;

/// A vault with one entry, at the floor's cost.
pub(crate) fn a_vault() -> Vault {
    let passphrase = SecretBox::new("a long passphrase".to_owned().into_boxed_str());
    let mut vault = Vault::create(&passphrase, Cost::FLOOR).expect("a vault");
    vault
        .put("api_token", &Buffer::from(&b"the token"[..]))
        .expect("put");
    vault
}

/// Where a socket named `name` in `directory` is bound: through the
/// directory's open descriptor, `/proc/self/fd/N`, as the directory's own path
/// may be longer than a socket's address holds (108 bytes) where the checkout
/// lies deep.
pub(crate) fn socket_in(directory: &std::fs::File, name: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(format!(
        "/proc/self/fd/{}/{name}",
        std::os::fd::AsRawFd::as_raw_fd(directory)
    ))
}

/// A directory of the test's own.
pub(crate) fn directory(name: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(&format!("atomos-keyring-{name}-"))
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own")
}

/// A directory in `at` standing for `/proc`, which says this process runs
/// in `unit` of the system's manager -- in none, a slice's group, for
/// `None`: where the keyring reads which unit asks it.
pub(crate) fn processes(at: &Path, unit: Option<&str>) -> PathBuf {
    let processes = at.join("proc");
    let group = unit.map_or_else(
        || "/system.slice".to_owned(),
        |unit| format!("/system.slice/{unit}"),
    );
    atomos_testkit_bus::peers::placed(&processes, std::process::id(), &group);
    processes
}
