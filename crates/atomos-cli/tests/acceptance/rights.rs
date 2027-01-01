// SPDX-License-Identifier: Apache-2.0

//! The administrators' rights on a running machine (decision 0096): a right
//! admits an administrator to what reads the machine from afar, and makes
//! no account at it -- the machine's logins are its declared people's.

use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::thread::JoinHandle;

use super::vaulted::{PASSPHRASE, atomos_typed};
use crate::common::administrator::acknowledging;
use crate::common::fixtures::{BY_STICK, bounded_updated_by_stick};
use crate::common::founding::plane_written;

/// The account name decision 0096's diagnostics right was once served by,
/// before 2026-12-23: the name an administrator's key is offered for to
/// show that the right makes no account at the machine.
pub(crate) const RETIRED_PRINCIPAL: &str = "atomos-diagnostics";

/// The project of the machine `bounded` in `at`, told what decision 0096
/// is tested with: the project's first administrator, `tester`, who holds
/// `full`, and dora, admitted to `diagnostics` on `bounded`, by a key made
/// here, with no passphrase, that `ssh` offers. Answers dora's private key.
pub(crate) fn admitted_to_diagnose(at: &Path) -> PathBuf {
    let project = at.join(atomos_config::project::FILE);
    // A project with an administrator signs versions (decision 0098): the
    // form of bounded such a project builds.
    let machine = at.join("bounded.atomos.yaml");
    let text = std::fs::read_to_string(&machine).expect("the machine");
    std::fs::write(&machine, bounded_updated_by_stick(&text)).expect("a writable machine");
    // One owner, whatever rights the others are given: the lone
    // administrator a machine that weighs warns of (decision 0097).
    super::vaulted::admitted(at.as_os_str());
    // Admitted, the machine's versions come by stick alone, as it
    // acknowledges.
    acknowledging(at, "bounded.atomos.yaml", BY_STICK);
    // Two administrators: the project writes its plane, on its one machine,
    // as one without has one (D-20261229-2152-16).
    plane_written(at, "bounded");
    let dora = admitted_holding_diagnostics(at, "dora", "bounded");
    let listed = std::fs::read_to_string(&project).expect("the project");
    assert!(
        listed.contains("      - right: diagnostics\n        machines:\n          - bounded\n"),
        "{listed}"
    );
    dora
}

/// `name`, admitted by `tester` to `diagnostics` on the machine `machine`
/// of the project in `at`, by a key made for them in `at`: its private half.
fn admitted_holding_diagnostics(at: &Path, name: &str, machine: &str) -> PathBuf {
    let key = at.join(format!("{name}.key"));
    let made = atomos_testkit::run::command("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", ""])
        .args(["-C", &format!("{name}@test"), "-f"])
        .arg(&key)
        .status()
        .expect("ssh-keygen runs; the effect stage checks that it is installed");
    assert!(made.success(), "no key was made for {name}");
    let public = std::fs::read_to_string(key.with_extension("key.pub")).expect("its public half");
    let fingerprint = atomos_vault::administrator::PublicKey::read(public.trim())
        .expect("a key")
        .fingerprint();
    atomos_typed(
        &[
            "--yes".as_ref(),
            "admin".as_ref(),
            "add".as_ref(),
            at.as_os_str(),
            name.as_ref(),
            "--key".as_ref(),
            public.trim().as_ref(),
            "--fingerprint".as_ref(),
            fingerprint.as_ref(),
            "--mail".as_ref(),
            format!("{name}@example.org").as_ref(),
            "--right".as_ref(),
            format!("diagnostics:machines={machine}").as_ref(),
        ],
        &[PASSPHRASE],
    );
    key
}

/// What `ssh` said, and how it ended, offering `key` alone as `user` to
/// the server at `port` on this host.
fn offered(user: &str, port: u16, key: &Path) -> std::process::Output {
    atomos_testkit::run::command("ssh")
        .args(["-n", "-i"])
        .arg(key)
        .args([
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "BatchMode=yes",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            super::login::CONNECT_TIMEOUT,
            "-p",
            &port.to_string(),
            &format!("{user}@127.0.0.1"),
            "true",
        ])
        .output()
        .expect("ssh runs; the effect stage checks that it is installed")
}

/// Whether `ssh`'s `out` is `sshd` refusing the key it offered: the login
/// ended by `ssh` itself, exit 255, `Permission denied (publickey)`, and
/// never by a command's own failure.
fn refused_by_sshd(out: &std::process::Output) -> bool {
    out.status.code() == Some(255)
        && String::from_utf8_lossy(&out.stderr).contains("Permission denied (publickey)")
}

/// Whether `sshd` behind `port` refuses `user` the key `key`
/// ([`refused_by_sshd`]).
pub(crate) fn refused_by_key(user: &str, port: u16, key: &Path) -> bool {
    let _until_it_ended = super::connection::admitted_by_its_firewall(port);
    refused_by_sshd(&offered(user, port, key))
}

/// One connection to `sshd` behind `port`, relayed from a port of this
/// host's own so that the connection's source port is known: what QEMU's
/// user network keeps as it hands the connection to the guest (libslirp
/// puts its own address, 10.0.2.2, in place of the loopback's and keeps
/// the port), and what `sshd` names in its journal (`from 10.0.2.2 port N`).
struct Relayed {
    /// The port `ssh` is pointed at.
    port: u16,
    /// The source port of the connection the guest's `sshd` is handed.
    source: u16,
    relaying: JoinHandle<()>,
}

/// A listener on a free port of the loopback for one connection, and the
/// connection to `port` it relays it to, opened at once. The wait for `ssh`
/// to connect is bounded by `Timeout::Start`; the relay's reads end with
/// the connection, which `ssh` ends as it exits (`BatchMode`, a command of
/// its own) and `sshd` ends once the login fails or its grace time, 20 s,
/// is out.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn relayed(port: u16) -> Relayed {
    let listener =
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a free port on the loopback");
    listener
        .set_nonblocking(true)
        .expect("a listener that does not wait");
    let listening = listener.local_addr().expect("its address").port();
    let onward = TcpStream::connect(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
        .expect("the forwarded port answers");
    let source = onward.local_addr().expect("its address").port();
    let relaying = std::thread::spawn(move || {
        // ssh's connection is the event, waited for within Timeout::Start.
        assert!(
            atomos_testkit::peers::waiting(&listener),
            "ssh did not connect to the relay within the start's bound"
        );
        let (inward, _) = listener.accept().unwrap_or_else(|error| {
            panic!(
                "ssh did not connect to the relay: {}",
                atomos_error::said(&error)
            )
        });
        inward
            .set_nonblocking(false)
            .expect("a connection that waits");
        let (inward_back, onward_back) = (
            inward.try_clone().expect("a second handle"),
            onward.try_clone().expect("a second handle"),
        );
        let back = std::thread::spawn(move || copy(onward_back, inward_back));
        copy(inward, onward);
        back.join().expect("the way back ends without a panic");
    });
    Relayed {
        port: listening,
        source,
        relaying,
    }
}

/// What `from` says copied to `to` until `from` ends -- or is reset, as
/// `sshd` may end a refused connection -- and then `to`'s writing half
/// shut, as the end is passed on.
fn copy(mut from: TcpStream, mut to: TcpStream) {
    let _ = std::io::copy(&mut from, &mut to);
    let _ = to.shutdown(Shutdown::Write);
}

/// The administrator's key `key`, offered as `user` through a connection
/// [`relayed`] to `port`: whether `sshd` refused it, what `ssh` said, and
/// the connection's source port as the guest saw it.
pub(crate) fn refused_through_a_relay(user: &str, port: u16, key: &Path) -> (bool, String, u16) {
    let (out, source) = offered_through_a_relay(user, port, key);
    (
        refused_by_sshd(&out),
        String::from_utf8_lossy(&out.stderr).into_owned(),
        source,
    )
}

/// `key` offered as `user` through a connection [`relayed`] to `port`,
/// to run `true`: what `ssh` said and how it ended, and the connection's
/// source port as the guest saw it -- by which `sshd` names it.
pub(crate) fn offered_through_a_relay(
    user: &str,
    port: u16,
    key: &Path,
) -> (std::process::Output, u16) {
    let _until_it_ended = super::connection::admitted_by_its_firewall(port);
    let relay = relayed(port);
    let out = offered(user, relay.port, key);
    relay
        .relaying
        .join()
        .expect("the relay ends without a panic");
    (out, relay.source)
}
