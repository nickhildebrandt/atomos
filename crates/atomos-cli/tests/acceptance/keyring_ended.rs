// SPDX-License-Identifier: Apache-2.0

//! The keyring's end at a start, said, and SSH's logins going on without it
//! (the coordinator's ruling on speed-r15 D-1 (a), 2026-12-31): on the
//! pooled machine, whose device vault keeps its SSH host key, the keyring
//! killed is said once, critical, on the console and in the journal, by the
//! unit its own names to start as it fails; the SSH host key agent, killed
//! after it, comes back with the key its first start of the boot kept in
//! systemd's store, asking the keyring for nothing, and root logs in to the
//! same host key. Each half with its breaker: the unit the keyring's starts
//! as it fails held back by a condition that fails, nothing says the end;
//! the agent's store emptied as root and the agent killed, no key is served,
//! and nobody logs in.

use std::path::Path;

use atomos_testkit::qemu::{Machine, plain};
use atomos_testkit::timeout::Timeout;

use super::booted::tail;
use super::connection::Anew;
use super::device_vault_lost::{greeted_at, host_key_fingerprint, started_again};
use super::kept::vault_secret;
use super::login::{logged_in_anew, output_as};
use super::pooled::{AT_ERROR_LEVEL, as_root, booted_on_its_pool};
use super::vm::{root_logs_in, root_logs_in_anew};

/// The keyring's unit.
const KEYRING: &str = "atomos-keyring.service";

/// The unit the keyring's starts as it fails.
const ENDED: &str = "atomos-keyring-ended.service";

/// The SSH host key agent's unit.
const AGENT: &str = "atomos-ssh-host-key-agent.service";

/// What the keyring's end is said with, the catalogue's name before it, as
/// the console and the journal have it, up to the end systemd told.
const SAID: &str =
    "[keyring-ended] atomos-keyring.service ended at this start (signal: killed KILL";

/// The journal's cursor now, as `$cursor`: what is said after it is read
/// with `--after-cursor`, never by a second the clock rounds down to, which
/// would let a line said before it count.
const CURSOR: &str =
    "cursor=$(journalctl --lines=0 --show-cursor --quiet | sed -n 's/^-- cursor: //p')";

/// `systemd-notify` told where systemd's own notification socket is: a
/// login has no `$NOTIFY_SOCKET` of its own, which a unit's process is given.
const NOTIFY: &str = "NOTIFY_SOCKET=/run/systemd/notify systemd-notify";

/// The name the agent's record is kept under in its unit's store.
const RECORD: &str = "host-key";

/// Where the machine's credential tables are, root's alone
/// (`atomos_vault::CREDENTIAL_TABLES`).
const TABLES: &str = "/etc/atomos/credentials.d";

/// The units the credential tables `tables` -- their files' lines, as root
/// reads them on the machine -- give a secret of the vault as systemd
/// starts them, each once, in order: a `give`, `issue`, `peer` or `pool`
/// line's unit, the second field (the tables' form,
/// `atomos_keyring::credentials`).
fn given_by_the_tables(tables: &str) -> Vec<&str> {
    let mut given: Vec<&str> = tables
        .lines()
        .filter_map(|line| {
            let mut fields = line.split('\t');
            match (fields.next(), fields.next()) {
                (Some("give" | "issue" | "peer" | "pool"), Some(unit)) => Some(unit),
                _ => None,
            }
        })
        .collect();
    given.sort_unstable();
    given.dedup();
    given
}

/// The whole line the keyring's end is said with, the catalogue's name
/// before it, where systemd told the run `invocation` of [`KEYRING`] killed:
/// the units `given` a secret named, and the agent's key kept.
fn said_whole(invocation: &str, given: &[&str]) -> String {
    let waiting = if given.is_empty() {
        String::new()
    } else {
        format!(" ({})", given.join(", "))
    };
    format!(
        "{SAID}, its run {invocation}) and is not started again (decision 0031): the \
         vault's secrets are given no more, a unit given a secret of it does not start \
         again{waiting}, and the certificates the keyring renews are not renewed; what \
         {AGENT} took is kept across its own restarts, so logins over SSH go on. Start the \
         machine again when it suits: the vault opens at its start"
    )
}

/// How the SSH host key agent is killed: its `ssh-agent` alone, or the
/// whole unit, every process of it, by systemd.
#[derive(Debug, Clone, Copy)]
enum Killed {
    /// The unit's `ssh-agent`, its main process left to end with it.
    Agent,
    /// Every process of the unit (`systemctl kill --signal=SIGKILL`).
    Unit,
}

/// The coordinator's ruling on speed-r15 D-1 (a), 2026-12-31: the pooled
/// machine built in `at`, its keyring killed. At its first start, the unit
/// the keyring's starts as it fails held back for the start -- the breaker
/// -- the keyring's end is said by nothing ([`said_by_nothing`]). At its
/// second, the keyring killed is said once, the whole line -- its run, the
/// units given a secret the build named, the agent's key kept --, at the
/// critical priority, on the console -- red, as the console shows what is
/// an error or worse -- and in the journal, by [`ENDED`]; root logs in. The
/// SSH host key agent then killed twice -- its `ssh-agent` alone, then
/// every process of its unit by systemd --, the agent's unit is started
/// again by systemd each time -- its restarts counted one, then two --,
/// serves the key from the record its first start kept, asking no keyring,
/// and root logs in, the host key's fingerprint the boot's first; the
/// record is read by no `read(2)` of root's, by no confined unit, and none
/// is planted beside it by a process of the unit not its main one
/// ([`out_of_reach`]). Its store then emptied as root -- the breaker --
/// and the agent killed, the agent's start finds no record and no keyring,
/// says it holds no key, and root does not log in.
///
/// # Panics
///
/// Where any of that is not so, naming what was found.
pub(crate) fn the_keyring_s_end_is_said_and_ssh_goes_on(at: &Path) {
    let (mut machine, port, root, _) = booted_on_its_pool(at);
    // The project's vault, which the build laid in `at`.
    let own = vault_secret(at, "machines/pooled/passphrase");
    let fingerprint = host_key_fingerprint(port, &root);
    said_by_nothing(port, &root);
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("the machine did not power off: {why}"));
    drop(machine);

    let (machine, port) = started_again(at, "keyring-ended", &own, &[]);
    let _booted = machine.until(&["TESTD summary"], Timeout::Boot.duration());
    root_logs_in(&machine, port, &root);
    let invocation = output_as(
        "root",
        port,
        &root,
        &format!(
            "systemctl show --property=InvocationID --value {KEYRING} && \
             systemctl kill --signal=SIGKILL {KEYRING}"
        ),
        Timeout::Scenario,
    );
    let invocation = String::from_utf8_lossy(&invocation);
    let console = machine.until(&[SAID], Timeout::Start.duration());
    said_once_critical(&machine, &console, port, &root, invocation.trim());
    // Each login after a kill on a connection of its own: a session on the
    // one kept from before needs no handshake, and proves nothing of the
    // server or its host key agent since.
    root_logs_in_anew(&machine, port, &root);
    for (restarts, killed) in [(1, Killed::Agent), (2, Killed::Unit)] {
        assert_eq!(
            agent_killed(port, &root, killed),
            restarts.to_string(),
            "the agent's restarts, killed as {killed:?}"
        );
        root_logs_in_anew(&machine, port, &root);
        assert_eq!(
            host_key_fingerprint(port, &root),
            fingerprint,
            "the host key after the agent's restart {restarts}"
        );
    }
    let kept = as_root(
        port,
        &root,
        &format!(
            "journalctl --boot --output=cat --unit={AGENT} | grep -c 'from the record kept in \
             systemd' || true"
        ),
    );
    assert_eq!(kept.trim(), "2", "each restart served the record's key");
    out_of_reach(port, &root);
    store_emptied(port, &root);
    drop(machine);
}

/// The breaker of the keyring's end said: on the machine reached through
/// `port` as root by `root`'s key, the unit the keyring's names to start as
/// it fails held back for this start by a condition that fails, in a
/// drop-in of `/run` -- a drop-in cannot take a dependency such as
/// `OnFailure=` away (systemd.unit(5)), and the unit masked for the start
/// (`systemctl mask --runtime`) was started all the same (measured,
/// 2026-12-31) -- and the keyring killed: once systemd has
/// asked its failure's units to start and skipped [`ENDED`], nothing has
/// said its end -- no line of it in the journal.
fn said_by_nothing(port: u16, root: &Path) {
    let said = as_root(
        port,
        root,
        &format!(
            "mkdir -p /run/systemd/system/{ENDED}.d && \
             printf '[Unit]\\nConditionPathExists=/breaker\\n' \
             >/run/systemd/system/{ENDED}.d/breaker.conf && systemctl daemon-reload && \
             {CURSOR} && systemctl kill --signal=SIGKILL {KEYRING} && \
             [ \"$(timeout 60 journalctl --follow --after-cursor=\"$cursor\" --output=cat \
             --unit={ENDED} | grep --max-count=1 --count 'unmet condition')\" = 1 ] && \
             echo skipped && journalctl --boot --output=cat | grep -c '\\[keyring-ended\\]' || true"
        ),
    );
    assert!(
        said.contains("skipped") && said.lines().last().map(str::trim) == Some("0"),
        "the keyring whose failure starts nothing had its end said:\n{said}"
    );
}

/// That the keyring's end the console `console` of `machine` shows was said
/// once, red, on the console, and once in the journal at the critical
/// priority, by [`ENDED`], the whole line ([`said_whole`]) where systemd
/// told the run `invocation` killed, naming the units the machine's own
/// tables give a secret -- what the build handed the unit, held to the
/// tables the machine has -- read as root through `port` by `root`'s key.
fn said_once_critical(machine: &Machine, console: &str, port: u16, root: &Path, invocation: &str) {
    let tables = output_as(
        "root",
        port,
        root,
        &format!("cat {TABLES}/*"),
        Timeout::Scenario,
    );
    let tables = String::from_utf8_lossy(&tables);
    assert!(
        tables.contains(&format!("take\t{AGENT}\t")),
        "the agent takes its key itself, as the tables say:\n{tables}"
    );
    let whole = said_whole(invocation, &given_by_the_tables(&tables));
    let lines: Vec<&str> = console
        .lines()
        .filter(|line| plain(line).contains(SAID))
        .collect();
    assert!(
        lines.len() == 1 && lines[0].contains(AT_ERROR_LEVEL),
        "the keyring's end was not said once, red, on the console:\n{}",
        tail(&plain(&machine.said()))
    );
    let journal = output_as(
        "root",
        port,
        root,
        &format!(
            "journalctl --boot --output=cat --priority=2..2 --unit={ENDED} | \
             grep '\\[keyring-ended\\]' || true"
        ),
        Timeout::Scenario,
    );
    assert_eq!(
        String::from_utf8_lossy(&journal)
            .lines()
            .collect::<Vec<_>>(),
        [whole.as_str()],
        "the keyring's end in the journal at the critical priority, once and whole"
    );
}

/// The SSH host key agent on the machine reached through `port` as root by
/// `root`'s key killed as `killed` says, and the agent's unit started again
/// by systemd: its restarts, as systemd counts them, once its main process
/// said it holds the key again and the SSH server, started again with it
/// (c451b81e5bf1), is active -- the console's word of the boot's start says
/// nothing of this one, so a login after it is not sent while the server
/// starts.
fn agent_killed(port: u16, root: &Path, killed: Killed) -> String {
    let kill = match killed {
        Killed::Agent => format!(
            "for process in $(cat /sys/fs/cgroup$(systemctl show --property=ControlGroup \
             --value {AGENT})/cgroup.procs); do \
             [ \"$(cat /proc/$process/comm)\" = ssh-agent ] && kill -KILL $process; done"
        ),
        Killed::Unit => format!("systemctl kill --signal=SIGKILL {AGENT}"),
    };
    let said = as_root(
        port,
        root,
        &format!(
            "{CURSOR} && {kill}; \
             [ \"$(timeout 60 journalctl --follow --after-cursor=\"$cursor\" --output=cat \
             --unit={AGENT} | grep --max-count=1 --count 'keyring-host-key-held')\" = 1 ] && \
             {{ for i in $(seq 100); do systemctl is-active -q ssh.service && break; sleep 0.2; \
             done; systemctl show --property=NRestarts --value {AGENT}; }}"
        ),
    );
    said.trim().to_owned()
}

/// The record in systemd's store, attacked as root on the machine reached
/// through `port` by `root`'s key (the security review of the ruling on
/// speed-r15 D-1 (a)): it is a file of secret memory among PID 1's
/// descriptors, which no `read(2)` reads -- root's own `dd` through
/// `/proc/1/fd` gets nothing --; a unit confined as atomos confines one --
/// a user of the moment, `ProtectProc=invisible` -- does not see PID 1 at
/// all, where the same unit without that wall does, and its `cat` of the
/// record is refused; and what a process of the agent's unit not its main
/// one tells systemd's store -- a shell moved into its control group as
/// root, and the `systemd-notify` it starts there, whichever of the two
/// the message is sent as -- is refused (`NotifyAccess=main`, which
/// systemd 257 says at the debug level alone): neither the record let go
/// (`FDSTOREREMOVE=1`), which systemd does at once for the main process
/// ([`store_emptied`]), nor another planted in its place -- the store holds
/// the one record still.
fn out_of_reach(port: u16, root: &Path) {
    let seen = |walls: &str| {
        format!(
            "systemd-run --wait --pipe --quiet --property=DynamicUser=yes {walls} \
             test -e /proc/1/fd && echo seen || echo hidden"
        )
    };
    let said = as_root(
        port,
        root,
        &format!(
            "kept=$(for fd in /proc/1/fd/*; do case \"$(readlink $fd)\" in *secretmem*) \
             echo $fd;; esac; done | head -n 1) && echo \"record:${{kept:+there}}\" && \
             {{ dd if=$kept bs=64 count=1 status=none 2>/dev/null | wc -c; }} && \
             {{ {}; }} && {{ {}; }} && \
             {{ systemd-run --wait --pipe --quiet --property=DynamicUser=yes \
             --property=ProtectProc=invisible cat $kept >/dev/null 2>&1 && echo read \
             || echo refused; }} && \
             sh -c 'echo $$ >/sys/fs/cgroup$(systemctl show --property=ControlGroup --value \
             {AGENT})/cgroup.procs && grep -q {AGENT} /proc/self/cgroup && echo moved && \
             {NOTIFY} FDSTOREREMOVE=1 FDNAME={RECORD} && \
             {NOTIFY} --fd=3 FDSTORE=1 FDNAME={RECORD} 3</etc/hostname && echo told; \
             true' && \
             systemctl show --property=NFileDescriptorStore --value {AGENT}",
            seen(""),
            seen("--property=ProtectProc=invisible")
        ),
    );
    let lines: Vec<&str> = said.lines().map(str::trim).collect();
    assert_eq!(
        lines,
        [
            "record:there",
            "0",
            "seen",
            "hidden",
            "refused",
            "moved",
            "told",
            "1"
        ],
        "the record in systemd's store, as root and a confined unit reach it, and one \
         planted beside it:\n{said}"
    );
}

/// The breaker of the agent's store: on the machine reached through `port`
/// as root by `root`'s key, the agent's store emptied as root -- told in
/// the name of the unit's main process (`FDSTOREREMOVE=1`), as systemd
/// lets root -- it holds no record, and the agent killed with the keyring
/// ended, its start finds neither: it says it holds no host key, and root
/// does not log in on a connection made anew -- refused because no SSH
/// server answers at the port, not for another cause: the kept connection
/// outlives the server's stop and needs no handshake.
fn store_emptied(port: u16, root: &Path) {
    let said = as_root(
        port,
        root,
        &format!(
            "{NOTIFY} --pid=$(systemctl show --property=MainPID --value {AGENT}) \
             FDSTOREREMOVE=1 FDNAME={RECORD} && \
             systemctl show --property=NFileDescriptorStore --value {AGENT} && \
             {CURSOR} && systemctl kill --signal=SIGKILL {AGENT} && \
             timeout 60 journalctl --follow --after-cursor=\"$cursor\" --output=cat --unit={AGENT} | \
             grep --max-count=1 --count 'keyring-host-key-not-held'"
        ),
    );
    let lines: Vec<&str> = said.lines().map(str::trim).collect();
    assert_eq!(
        lines,
        ["0", "1"],
        "the agent's store emptied and the agent killed with the keyring ended:\n{said}"
    );
    let (ran, said) = logged_in_anew("root", port, root, "true", Anew::Login);
    assert!(
        !ran,
        "root logged in with the agent's store emptied and no keyring:\n{said}"
    );
    let greeted = greeted_at(port);
    assert!(
        !greeted.starts_with(b"SSH-"),
        "root's login was refused, but an SSH server answers at its port: {}\n{said}",
        String::from_utf8_lossy(&greeted)
    );
}
