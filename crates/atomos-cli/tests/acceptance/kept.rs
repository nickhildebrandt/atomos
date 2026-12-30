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
use crate::common::fixtures::{unlocked_by_a_passphrase, with_no_machine_sealed};

/// A virtual machine that keeps its SSH host key in its vault.
const KEPT_CONFIGURATION: &str = "data/machines/kept/kept.atomos.yaml";

/// The kept machine's project, copied into `at` with the machine's file as
/// `changed` makes it of the fixture's; and its vault made under
/// [`PASSPHRASE`]. Answers the machine's file.
pub(crate) fn kept_in_its_project(at: &Path, changed: impl FnOnce(String) -> String) -> PathBuf {
    kept_with_its_project(at, changed, str::to_owned)
}

/// [`kept_in_its_project`], the machine's file as `changed` makes it of the
/// fixture's with its vault opened by a passphrase typed at its console
/// rather than by its TPM ([`unlocked_by_a_passphrase`]), and its
/// project's file without what only a machine its TPM opens raises
/// ([`with_no_machine_sealed`]). Answers the machine's file.
pub(crate) fn kept_typed_in_its_project(
    at: &Path,
    changed: impl FnOnce(String) -> String,
) -> PathBuf {
    kept_with_its_project(
        at,
        |fixture| unlocked_by_a_passphrase(&changed(fixture)),
        with_no_machine_sealed,
    )
}

/// The kept machine's project, copied into `at` as `project` makes its
/// file of the fixture's, with the machine's file as `changed` makes it;
/// and its vault made under [`PASSPHRASE`]. Answers the machine's file.
fn kept_with_its_project(
    at: &Path,
    changed: impl FnOnce(String) -> String,
    project: fn(&str) -> String,
) -> PathBuf {
    std::fs::create_dir_all(at).expect("a directory for the project");
    in_its_project(at, KEPT_CONFIGURATION);
    let declared = at.join(atomos_config::project::FILE);
    let fixture = std::fs::read_to_string(&declared).expect("the project");
    std::fs::write(&declared, project(&fixture)).expect("a writable project");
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
/// machine's own passphrase, which gives the unlock key the test's stand-in
/// for atomos Setup installs its vault with
/// ([`super::building::setup_credential`]).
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
    "vault:opened_by/tpm",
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

/// What systemd says on the console once sshd is ready: `ssh.service`'s
/// `READY=1`, which sshd sends once it listens (a boot's console says
/// `sshd[471]: Server listening on 0.0.0.0 port 22.` before it). A client
/// asked after it reaches sshd through QEMU's user network, whose own TCP
/// stack sends the guest the connection's SYN again until the guest
/// answers -- within ssh's `ConnectTimeout` of ten seconds, where the guest
/// takes its address a tenth of a second after sshd started (a boot's
/// console: `Started ssh.service` at 3.879 s, the lease at 3.961 s).
pub(crate) const SSHD_STARTED: &str = "Started ssh.service";

/// What systemd says on the console once every user but root may log in:
/// `systemd-user-sessions.service` has removed `/run/nologin`
/// (systemd-user-sessions.service(8)).
pub(crate) const LOGINS_PERMITTED: &str = "Finished systemd-user-sessions.service";

/// Waits until what `machine` said on its console, escape sequences taken
/// out, `holds` -- the guest's journal is there, at info and louder, as a
/// test image's kernel line forwards it
/// (`systemd.journald.forward_to_console=1`) -- looked at again each time
/// QEMU writes to the console's log, and at its end; and answers what it
/// said. Fails within `patience`, saying that `what` was not said, with
/// the console's end.
pub(crate) fn said_when(
    machine: &Machine,
    what: &str,
    patience: Duration,
    holds: impl Fn(&str) -> bool,
) -> String {
    plain(&machine.waiting_for(what, patience, |said| holds(&plain(said))))
}

/// Waits until `machine` has said every one of `lines` on its console
/// ([`said_when`]), and answers what it said.
pub(crate) fn said_on_the_console(machine: &Machine, lines: &[&str], patience: Duration) -> String {
    said_when(machine, &format!("{lines:?}"), patience, |said| {
        lines.iter().all(|line| said.contains(line))
    })
}

/// How many times `machine`'s console said `line`, escape sequences taken
/// out: what a wait for it once more counts from.
pub(crate) fn times_on_the_console(machine: &Machine, line: &str) -> usize {
    plain(&machine.said()).matches(line).count()
}

/// Waits until `machine` says `line` once more than the `before` times it
/// had ([`Machine::until_said`]), within `patience`; fails saying `what`
/// did not happen, with the console's end.
pub(crate) fn said_once_more(
    machine: &Machine,
    line: &str,
    before: usize,
    patience: Duration,
    what: &str,
) {
    if let Err(unheard) = machine.try_until_said(line, before + 1, patience) {
        panic!("{what}: {}", unheard.told(&format!("{line:?} again")));
    }
}

/// The host keys of `kinds` the sshd of `machine` behind `port` answers
/// with, as a client that has never seen it is told: what `ssh-keyscan`
/// prints, the kind and the key -- scanned once, after the machine said
/// sshd is ready ([`SSHD_STARTED`]), which is waited for within
/// `patience`. Fails where sshd does not answer the scan. Its boot's word
/// is all it waits for: a caller that started sshd again since has waited
/// for it to be active itself ([`agent_and_sshd_after`]). Where no SSH
/// server is to start, [`host_keys_where_none_serves`] asks instead: it
/// waits for no line that must not come.
pub(crate) fn host_keys_at(
    machine: &Machine,
    port: u16,
    kinds: &str,
    patience: Duration,
) -> Vec<String> {
    said_on_the_console(machine, &[SSHD_STARTED], patience);
    let (keys, answered, said) = scanned(port, kinds);
    assert!(
        answered || !keys.is_empty(),
        "sshd did not answer ssh-keyscan once it was ready: {said}"
    );
    keys
}

/// The host keys of `kinds` a client is told behind `port` of `machine`,
/// whose boot is over and where no SSH server is to start: the console
/// never said sshd started ([`SSHD_STARTED`]) -- failing where it did --
/// and one scan, at once, of whatever answers; none is what the caller
/// expects.
pub(crate) fn host_keys_where_none_serves(
    machine: &Machine,
    port: u16,
    kinds: &str,
) -> Vec<String> {
    let said = plain(&machine.said());
    assert!(
        !said.contains(SSHD_STARTED),
        "the SSH server started where none was to:\n{}",
        tail(&said)
    );
    scanned(port, kinds).0
}

/// One scan by `ssh-keyscan` of the host keys of `kinds` behind `port`:
/// the keys it printed, whether a server answered it -- its banner, as a
/// comment, with or without a key of those kinds -- and what it said.
fn scanned(port: u16, kinds: &str) -> (Vec<String>, bool, String) {
    // A connection of ssh-keyscan's for each kind, each taking its turn in
    // the firewall's limit.
    let turns: Vec<_> = kinds
        .split(',')
        .map(|_| super::connection::admitted_by_its_firewall(port))
        .collect();
    let scanned = atomos_testkit::run::command("ssh-keyscan")
        .args(["-T", &Timeout::Answer.duration().as_secs().to_string()])
        .args(["-t", kinds, "-p", &port.to_string(), "127.0.0.1"])
        .output()
        .expect("ssh-keyscan runs; the effect stage checks that it is installed");
    drop(turns);
    let said = String::from_utf8_lossy(&scanned.stdout);
    let keys: Vec<String> = said
        .lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| line.split_once(' ').map(|(_, key)| key.to_owned()))
        .collect();
    let answered = said
        .lines()
        .any(|line| line.starts_with('#') && line.contains(" SSH-2.0-"));
    let told = format!("{said}{}", String::from_utf8_lossy(&scanned.stderr));
    (keys, answered, told)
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
