// SPDX-License-Identifier: Apache-2.0

//! What a machine keeps from boot to boot: its host keys and its vault's
//! secrets, kept in its project, and the passphrase it asks for.

use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_qemu::machine::{Forward, Network, StaticAddress};
use atomos_testkit::listening::{self, Transport};
use atomos_testkit::qemu::{Machine, plain};
use atomos_testkit::timeout::Timeout;

use super::booted::tail;
use super::vaulted::{PASSPHRASE, admitted};
use super::vm::in_its_project;

/// A virtual machine that keeps its SSH host key in its vault.
const KEPT_CONFIGURATION: &str = "data/machines/kept/kept.atomos.yaml";

/// The kept machine's project, copied into `at` with the machine's file as
/// `changed` makes it of the fixture's; and its vault made under
/// [`PASSPHRASE`]. Answers the machine's file.
pub(crate) fn kept_in_its_project(at: &Path, changed: impl FnOnce(String) -> String) -> PathBuf {
    std::fs::create_dir_all(at).expect("a directory for the project");
    in_its_project(at, KEPT_CONFIGURATION);
    let configuration = at.join("kept.atomos.yaml");
    std::fs::write(
        &configuration,
        changed(std::fs::read_to_string(KEPT_CONFIGURATION).expect("the fixture")),
    )
    .expect("a writable configuration");
    admitted(at.as_os_str());
    configuration
}

/// What the project's vault in `project` holds as `entry`, revealed: a
/// machine's own passphrase, which its hypervisor is handed.
pub(crate) fn vault_secret(project: &Path, entry: &str) -> String {
    let out = crate::common::atomos()
        .env("ATOMOS_ADMIN_KEY", super::vaulted::administrator_key_file())
        .args(["--yes", "vault", "show"])
        .args([project])
        .args([entry, "--reveal", "--passphrase-file", "-"])
        .stdin(format!("{PASSPHRASE}\n"))
        .timeout(Timeout::Start)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("text")
}

/// The machine `machine`'s own vault, as the project's vault in `project`
/// keeps it in the machine's compartment (Q-489) and its images carry it:
/// what the test's stand-in for atomos Setup derives the machine's unlock
/// key from ([`super::building::staged_unlock_key`]).
pub(crate) fn machine_vault(project: &Path, machine: &str) -> String {
    vault_secret(project, &format!("machines/{machine}/vault"))
}

/// The machine `machine`'s own vault ([`machine_vault`]) and the passphrase
/// it opens with, both as the project's vault in `project` keeps them in
/// the machine's compartment (Q-489).
pub(crate) fn machine_own(project: &Path, machine: &str) -> (String, String) {
    (
        machine_vault(project, machine),
        vault_secret(project, &format!("machines/{machine}/passphrase")),
    )
}

/// The vault the machine `machine` of the project in `project` was built
/// with -- the one its images carry, which its project's vault keeps in the
/// machine's compartment (Q-489) -- written to a file of the test's own in
/// `at`, for `atomos test` of an image to be named with `--vault`: its
/// path.
pub(crate) fn machine_vault_file(project: &Path, machine: &str, at: &Path) -> String {
    let file = at.join(format!("{machine}.vault"));
    let shown = machine_vault(project, machine);
    std::fs::write(&file, format!("{}\n", shown.trim_end())).expect("the machine's vault");
    file.display().to_string()
}

/// The claims a machine that keeps its host key answers, on every boot.
pub(crate) const KEPT_CLAIMS: &[&str] = &[
    "vault:opened_by/hypervisor",
    "vault:device_vault_kept",
    "vault:device_vault_on_pool",
    "vault:device_vault_dataset",
    "ssh:host_key_ed25519",
    "ssh:host_key_kept",
    "ssh:host_key_agent",
    "ssh:host_key_withheld",
];

/// The machine's port its sshd listens at, which [`with_ssh_forwarded`]
/// forwards a port of the host's to.
pub(crate) const SSHD: u16 = 22;

/// A machine `boot` starts on the user network it is handed -- one whose
/// port of the loopback the hypervisor forwards to the machine's sshd --
/// and that port, once QEMU's own socket listens on it
/// (`atomos_testkit::listening`): a port found free can be another's by the
/// time QEMU binds it, and QEMU then ends and is started again on another.
/// A connection kept to an earlier machine on the port is ended, and the
/// firewall of the new one reckoned whole ([`super::connection::anew`]).
pub(crate) fn with_ssh_forwarded(boot: impl Fn(Network) -> Machine) -> (Machine, u16) {
    with_ssh_forwarded_to(None, boot)
}

/// [`with_ssh_forwarded`], to the machine at `address` on the network, where
/// it stands there at an address of its own -- a network it provides
/// ([`StaticAddress`]).
pub(crate) fn with_ssh_forwarded_to(
    address: Option<StaticAddress>,
    boot: impl Fn(Network) -> Machine,
) -> (Machine, u16) {
    let (machine, port) = listening::started(
        Transport::Tcp,
        |port| {
            Ok(boot(Network::User {
                forwards: vec![Forward {
                    host: port,
                    guest: SSHD,
                }],
                address,
            }))
        },
        Machine::pid,
    )
    .expect("QEMU forwards a port of its own to the machine's sshd");
    super::connection::anew(port, super::connection::Again::Started);
    (machine, port)
}

/// The host keys of `kinds` the sshd behind `port` answers with, as a client
/// that has never seen it is told: what `ssh-keyscan` prints, the kind and
/// the key, once it answers at all.
pub(crate) fn host_keys_at(port: u16, kinds: &str, patience: Duration) -> Vec<String> {
    let until = std::time::Instant::now() + patience;
    loop {
        // A connection of ssh-keyscan's for each kind, each taking its turn
        // in the firewall's limit.
        let turns: Vec<_> = kinds
            .split(',')
            .map(|_| super::connection::admitted_by_its_firewall(port))
            .collect();
        let scanned = atomos_testkit::run::command("ssh-keyscan")
            .args(["-T", "5", "-t", kinds, "-p", &port.to_string(), "127.0.0.1"])
            .output()
            .expect("ssh-keyscan runs; the effect stage checks that it is installed");
        drop(turns);
        let said = String::from_utf8_lossy(&scanned.stdout);
        let keys: Vec<String> = said
            .lines()
            .filter(|line| !line.starts_with('#'))
            .filter_map(|line| line.split_once(' ').map(|(_, key)| key.to_owned()))
            .collect();
        // The server's banner, as a comment: it answered, with or without a
        // key of those kinds.
        let answered = said
            .lines()
            .any(|line| line.starts_with('#') && line.contains(" SSH-2.0-"));
        if answered || !keys.is_empty() || std::time::Instant::now() > until {
            return keys;
        }
        // Thirty new connections a minute is what the firewall lets a client
        // make; a scan every three seconds stays well under it.
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): sshd's answer to ssh-keyscan, scanned again every three seconds to stay under the firewall's thirty connections a minute; the event it should wait on instead: sshd's readiness as the guest says it -- `Started ssh.service`, its unit's READY=1, on the serial console (the serial log's growth, told by inotify's IN_MODIFY on the file QEMU writes the console to, each growth read once) -- after which one scan is made"
        )]
        std::thread::sleep(Duration::from_secs(3));
    }
}

/// The machine ID `atomos-init` says it put in place, and whether it made it
/// now rather than reading it off the ESP.
pub(crate) fn machine_id(said: &str) -> (String, bool) {
    let line = said
        .lines()
        .find_map(|line| {
            line.split_once("atomos-init: the machine ID is ")
                .map(|(_, rest)| rest)
        })
        .unwrap_or_else(|| {
            panic!(
                "atomos-init said nothing of the machine ID:\n{}",
                tail(said)
            )
        });
    let (id, how) = line.split_once(", ").expect("the ID, and where it is kept");
    (id.to_owned(), how.starts_with("made now"))
}

/// Waits until `text` has been said `times` times, or `patience` is over,
/// and answers what was said by then.
pub(crate) fn said_times(
    machine: &Machine,
    text: &str,
    times: usize,
    patience: Duration,
) -> String {
    let until = std::time::Instant::now() + patience;
    loop {
        let said = plain(&machine.said());
        if said.matches(text).count() >= times || std::time::Instant::now() > until {
            return said;
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): a text said a number of times on the serial console, the console's log read again every quarter second; the event it should wait on instead: the serial log's growth, told by inotify's IN_MODIFY on the file QEMU writes the console to, each growth read once"
        )]
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// The host key agent's unit.
const AGENT_UNIT: &str = "atomos-ssh-host-key-agent.service";

/// Whether the host key agent and `ssh.service` were each started anew by
/// `act`, run as root through `port` with the key `root`, and whether
/// `ssh.service` is active: `agent anew ssh anew active` where both were.
/// Read once both are active again with the agent's invocation another, or
/// after twenty seconds. Each on a connection of its own: the server a
/// login reaches after the restart is the subject ([`Anew::Login`]), which
/// a connection kept from before it would never ask.
///
/// [`Anew::Login`]: super::connection::Anew::Login
pub(crate) fn agent_and_sshd_after(port: u16, root: &Path, act: &str) -> String {
    let script = format!(
        "agent={AGENT_UNIT}; \
         invocation() {{ systemctl show -p InvocationID --value \"$1\"; }}; \
         a=$(invocation $agent); s=$(invocation ssh.service); {act}; \
         for i in $(seq 100); do sleep 0.2; \
         test \"$(invocation $agent)\" != \"$a\" && systemctl is-active -q $agent && \
         systemctl is-active -q ssh.service && break; done; sleep 1; \
         echo \"agent $(test \"$(invocation $agent)\" != \"$a\" && echo anew || echo same) \
         ssh $(test \"$(invocation ssh.service)\" != \"$s\" && echo anew || echo same) \
         $(systemctl is-active ssh.service)\""
    );
    let (ran, said) =
        super::login::logged_in_anew("root", port, root, &script, super::connection::Anew::Login);
    assert!(ran, "root's script did not run: {said}");
    said.trim().to_owned()
}
