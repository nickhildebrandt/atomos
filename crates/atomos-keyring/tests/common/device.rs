// SPDX-License-Identifier: Apache-2.0

//! What the device vault's tests that ask the keyring as systemd asks it
//! share: a connection from a unit, its end named as systemd names it, and
//! what the keyring gives over it.

use std::os::unix::net::UnixStream;
use std::path::Path;

/// The part of an end's name systemd makes at random: 16 hexadecimal
/// digits, this process's number and a count of its own, so that no two
/// ends of this binary's tests -- threads of one process -- and of another
/// run of it share an abstract name, which is the network namespace's.
pub(crate) fn random_part() -> String {
    static COUNT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    // Ordering: Relaxed -- a sequence that makes names unique, whose
    // own value is all that is read; no other data is published through it.
    let count = COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    format!("{:08x}{count:08x}", std::process::id())
}

/// What the keyring gives over a connection whose end is named as systemd
/// names it, for `unit` and `credential`.
pub(crate) fn asked_as_systemd(socket: &Path, unit: &str, credential: &str) -> Vec<u8> {
    use std::io::Read as _;
    let mut given = Vec::new();
    connected_as_systemd(socket, unit, credential)
        .read_to_end(&mut given)
        .expect("read");
    given
}

/// A connection to the keyring whose end is named as systemd names it, for
/// `unit` and `credential`.
pub(crate) fn connected_as_systemd(socket: &Path, unit: &str, credential: &str) -> UnixStream {
    let end = atomos_syscall::net::socket(
        atomos_syscall::net::AddressFamily::UNIX,
        atomos_syscall::net::SocketType::STREAM,
        None,
    )
    .expect("a socket");
    let name = format!("{}/unit/{unit}/{credential}", random_part());
    atomos_syscall::net::bind(
        &end,
        &atomos_syscall::net::SocketAddrUnix::new_abstract_name(name.as_bytes()).expect("a name"),
    )
    .expect("bound");
    atomos_syscall::net::connect(
        &end,
        &atomos_syscall::net::SocketAddrUnix::new(socket).expect("a path"),
    )
    .expect("connected");
    UnixStream::from(end)
}
