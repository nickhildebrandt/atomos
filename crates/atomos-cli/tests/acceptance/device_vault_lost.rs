// SPDX-License-Identifier: Apache-2.0

//! A device vault made before and missing is never made again (roadmap
//! M19.69, the owner's D-20261225-0413-3): the pooled machine's device vault
//! is made once, at the start after its pool's creation planned it in the
//! pool's record (decision 0033 as amended 2026-12-27); its file lost, the
//! start after says so and holds what takes from it; given up by an
//! administrator, it is made anew; put back, it opens again. At every
//! start, the device vault's two units run under their `AppArmor`
//! profiles, enforced, and the kernel refuses nothing (roadmap M4.9).

use std::path::Path;

use atomos_config::schema::update::RECEIVE_PORT;
use atomos_qemu::machine::{self, Forward, Network};
use atomos_testkit::listening::{self, Transport};
use atomos_testkit::qemu::{Machine, Said, plain};
use atomos_testkit::timeout::Timeout;

use super::booted::{
    every_claim_it_makes_about_itself, nothing_failed_to_start_but, reported, tail,
};
use super::building::started_from;
use super::kept::vault_secret;
use super::login::logged_in_as;
use super::pooled::{
    AT_ERROR_LEVEL, DEVICE_VAULT_MADE, ORDINARY, as_root, booted_on_its_pool, pooled_started_as,
    started_on_the_network,
};
use super::vaulted::{ADMINISTRATOR_KEY, PASSPHRASE};
use super::vm::root_logs_in;

/// The pool's record's entry of the device vault: the user property
/// `atomos:made` of the pool's root, one `<key>=<stage>` among its words.
const ENTRY: &str = "data/atomos-keyring#vault";

/// The claims a start of the pooled machine whose device vault is refused
/// fails, and no other: the device vault not kept, and the SSH server and
/// its host key's agent held with it.
const DEVICE_VAULT_REFUSED: [(&str, &str); 2] = [
    (
        "vault:device_vault_kept",
        "the device vault is lost, and refused at this start",
    ),
    (
        "ssh:",
        "the SSH server is held with the device vault it takes its host key from",
    ),
];

/// The device vault's two units, each run under its `AppArmor` profile,
/// enforced (roadmap M4.9; D-20261225-0413-3): the unit that reads its
/// pool's record and tells the keyring, and the gate that asks the keyring
/// whether it is kept.
const ENFORCED: [&str; 2] = [
    atomos_config::schema::vault::RECORD_UNIT,
    atomos_config::schema::vault::KEPT_UNIT,
];

/// Roadmap M19.69, the owner's D-20261225-0413-3 (REQ-VAULT-342,
/// REQ-VAULT-343, REQ-VAULT-344, REQ-VAULT-345): the pooled machine built
/// in `at`. Its first start creates the pool, whose creation plans the
/// device vault in the pool's record; the device vault is made at that
/// start, said once at info, and the record holds it made. The record set
/// back to planned while it runs -- a start cut after the making and
/// before the record was written --, the next start finds the file there,
/// makes nothing, records it made, and serves the same host key. Its file
/// removed and the machine started again, the start makes no device vault:
/// the keyring says it lost at the error level as its own catalogue
/// message, the claim `vault:device_vault_kept` fails, and the SSH claims,
/// and no other; the SSH server is skipped by its condition, never failed,
/// so that a version on trial is not taken for it, nothing answers at its
/// port, and no unit failed. An administrator then gives it up through the
/// machine's receiver (decision 0033 as amended 2026-12-28, REQ-VAULT-348 to
/// REQ-VAULT-350, REQ-VAULT-358, [`forfeited_through`]): the act is
/// recorded, the device vault made anew, the SSH server it held started
/// with a new host key, and the act again refused; the start after opens
/// it and makes none ([`opened_after_the_act`]). The file put back -- the
/// machine's disk as it was before the loss, as a backup of it puts it
/// back --, the next start opens it: every claim holds, root logs in, the
/// host key's fingerprint is the one before, and an SSH server that fails for a cause of its own
/// still holds the boot's assessment back
/// ([`a_server_that_fails_holds_the_assessment`]). Its pool's record then
/// garbled and its file removed again, the next start takes the device
/// vault for not known: the unit that reads the record says it unread and
/// tells the keyring nothing, and the keyring says it not known at the
/// error level -- never lost, never made -- and holds the SSH server as
/// before ([`not_known_once_its_record_is_garbled`]). The breaker, the old
/// making -- a new device vault at every start that finds no file --, makes
/// one where the file was removed and starts the SSH server with a new host
/// key, and fails this. At each of the six starts, the device vault's two
/// units run under their profiles: each held by the kernel in enforce mode
/// and its unit ordered after the one loader, as the claims of the way say,
/// and nothing refused by `AppArmor` in the boot
/// ([`under_their_enforced_profiles`]); at the first, the kernel's list of
/// profiles and the units' own say so to root as well
/// ([`listed_enforced`]).
///
/// # Panics
///
/// Where any of that is not so, naming what was found.
pub(crate) fn never_makes_anew_a_device_vault_it_lost(at: &Path) {
    let file = format!("{}/vault", atomos_config::schema::vault::DEVICE_VAULT_MOUNT);
    let (mut machine, port, root, first) = booted_on_its_pool(at);
    under_their_enforced_profiles("made", &first);
    listed_enforced(port, &root);
    // The project's vault, which the build laid in `at`.
    let own = vault_secret(at, "machines/pooled/passphrase");
    assert_eq!(
        first.matches(DEVICE_VAULT_MADE).count(),
        1,
        "the first start did not make the device vault once:\n{}",
        tail(&first)
    );
    assert_eq!(stage(port, &root), "made", "the record after the making");
    let fingerprint = host_key_fingerprint(port, &root);

    // Cut after the making, before the record: set back to planned, the
    // next start makes nothing and records it made.
    as_root(
        port,
        &root,
        &format!(
            "zfs set atomos:made=\"$(zfs get -H -o value atomos:made data | \
             sed 's|{ENTRY}=made|{ENTRY}=planned|')\" data && sync"
        ),
    );
    assert_eq!(stage(port, &root), "planned", "the record set back");
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("the machine did not power off: {why}"));
    drop(machine);
    let (mut machine, port) = started_again(at, "recorded", &own, &[]);
    let (_, said) = summary_of_the_start("recorded", &machine, &[]);
    assert!(
        !said.contains("[keyring-device-vault-made]")
            && said.contains(&format!(
                "[thing-made] {ENTRY} is made, and recorded made: it is never made again"
            )),
        "a device vault there was made again, or not recorded made:\n{}",
        tail(&said)
    );
    root_logs_in(&machine, port, &root);
    assert_eq!(stage(port, &root), "made", "the record after the cut");
    assert_eq!(
        host_key_fingerprint(port, &root),
        fingerprint,
        "the host key is the one the device vault kept"
    );

    // The disk as it is, kept aside: the backup that puts the file back.
    // Then the file removed; the start after holds.
    as_root(port, &root, "sync");
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("the machine did not power off: {why}"));
    drop(machine);
    let kept = at.join("before-the-loss.qcow2");
    std::fs::copy(started_from(at), &kept).expect("the disk kept aside");
    let (mut machine, port) = started_again(at, "removing", &own, &[]);
    summary_of_the_start("removing", &machine, &[]);
    root_logs_in(&machine, port, &root);
    as_root(port, &root, &format!("rm {file} && sync"));
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("the machine did not power off: {why}"));
    drop(machine);
    lost_then_given_up(at, (&own, &root), (&file, &fingerprint));

    // Put back: the next start opens it, the host key the one before.
    std::fs::copy(&kept, started_from(at)).expect("the disk put back");
    let (machine, port) = started_again(at, "put-back", &own, &[]);
    let (_, said) = summary_of_the_start("put-back", &machine, &[]);
    assert!(
        !said.contains("[keyring-device-vault-made]"),
        "the device vault put back was made again:\n{}",
        tail(&said)
    );
    root_logs_in(&machine, port, &root);
    assert_eq!(
        host_key_fingerprint(port, &root),
        fingerprint,
        "the host key is the one the device vault kept"
    );
    a_server_that_fails_holds_the_assessment(port, &root);
    not_known_once_its_record_is_garbled(at, (machine, port), &root, (&own, &file));
}

/// The start of the pooled machine built in `at`, its passphrase `own`,
/// after its device vault's file `file` was removed: lost, said at the
/// error level and held ([`held_without_its_device_vault`]); then given up
/// by an administrator through its receiver ([`forfeited_through`]), the
/// host key served then another than `before`; and the start after
/// ([`opened_after_the_act`]). Root reached by `root`'s key.
///
/// # Panics
///
/// Where any of that is not so, naming what was found.
fn lost_then_given_up(at: &Path, (own, root): (&str, &Path), (file, before): (&str, &str)) {
    let failing: Vec<&str> = DEVICE_VAULT_REFUSED.iter().map(|(id, _)| *id).collect();
    let lost = at.join("lost");
    std::fs::create_dir_all(&lost).expect("a directory for the start");
    let handed: Vec<_> = atomos_testkit::qemu::failing(&failing)
        .into_iter()
        .collect();
    let (mut machine, port, receiver) = pooled_received_as(at, &lost, own, (None, &handed));
    let (console, said) = summary_of_the_start("lost", &machine, &DEVICE_VAULT_REFUSED);
    let refusal = format!(
        "[keyring-device-vault-lost] the device vault at {file} is not there, and its pool's \
         record does not hold it planned"
    );
    assert!(
        console
            .lines()
            .any(|line| line.contains(AT_ERROR_LEVEL) && plain(line).contains(&refusal)),
        "the lost device vault was not said at the error level ({refusal}):\n{}",
        tail(&said)
    );
    if let Err(why) = held_without_its_device_vault(&said, port, root) {
        panic!("the start whose device vault is lost was not held: {why}");
    }
    let forfeited = forfeited_through(at, (&machine, port, receiver), root, (file, before));
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("the machine did not power off: {why}"));
    drop(machine);
    opened_after_the_act(at, own, root, &forfeited);
}

/// The pooled machine built in `at`, running as `machine` reached through
/// `port` as root by `root`'s key with its device vault open, its pool's
/// record garbled ([`GARBLED`]) and the device vault's file `file` removed,
/// and started again with its own passphrase `own`: the unit that reads the
/// record tells the keyring nothing, and the start takes the device vault
/// for not known -- never lost, never made -- and holds the SSH server
/// ([`not_known_where_its_record_is_garbled`],
/// [`held_without_its_device_vault`]).
fn not_known_once_its_record_is_garbled(
    at: &Path,
    (mut machine, port): (atomos_testkit::qemu::Machine, u16),
    root: &Path,
    (own, file): (&str, &str),
) {
    as_root(
        port,
        root,
        &format!("zfs set atomos:made={GARBLED} data && rm {file} && sync"),
    );
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("the machine did not power off: {why}"));
    drop(machine);
    let failing: Vec<&str> = DEVICE_VAULT_REFUSED.iter().map(|(id, _)| *id).collect();
    let (machine, port) = started_again(at, "not-known", own, &failing);
    let (console, said) = summary_of_the_start("not-known", &machine, &DEVICE_VAULT_REFUSED);
    if let Err(why) = not_known_where_its_record_is_garbled(&console, file) {
        panic!("the start whose pool's record is garbled: {why}");
    }
    if let Err(why) = held_without_its_device_vault(&said, port, root) {
        panic!("the start whose device vault is not known was not held: {why}");
    }
    drop(machine);
}

/// What the pool's record is set to where it is garbled: no word of it a
/// key and its stage, so that no record reads it.
const GARBLED: &str = "garbled";

/// That the start whose console said `console`, its pool's record garbled
/// ([`GARBLED`]) and its device vault's file `file` removed, took the
/// device vault for not known, said at the error level, after the unit that
/// reads the record said the record unread, at the error level too, and
/// told the keyring nothing --
/// and neither said it lost nor made it; `Ok`, or what is not so. The
/// predicate a keyring that takes silence for a loss must not pass.
fn not_known_where_its_record_is_garbled(console: &str, file: &str) -> Result<(), String> {
    let said = plain(console);
    let mut wrong = Vec::new();
    let refusal = format!(
        "[keyring-device-vault-not-known] the device vault at {file} is not there, and this \
         machine's storage gave no answer about it"
    );
    if !console
        .lines()
        .any(|line| line.contains(AT_ERROR_LEVEL) && plain(line).contains(&refusal))
    {
        wrong.push(format!(
            "the device vault was not said not known at the error level ({refusal})"
        ));
    }
    // Said at the error level by the unit that reads the record, which
    // then ends well: the error is its word, and the keyring's refusal.
    let unread = "[dataset-record-not-read] the record of the pool data's datasets";
    if !console.lines().any(|line| {
        line.contains(AT_ERROR_LEVEL)
            && plain(line).contains(unread)
            && plain(line).contains("its maker is told nothing")
    }) {
        wrong.push(format!(
            "the unit that reads the record did not say it unread and untold at the error level \
             ({unread})"
        ));
    }
    for never in ["[keyring-device-vault-lost]", "[keyring-device-vault-made]"] {
        if said.contains(never) {
            wrong.push(format!("the keyring said {never}"));
        }
    }
    if wrong.is_empty() {
        Ok(())
    } else {
        Err(format!("{}:\n{}", wrong.join("; "), tail(&said)))
    }
}

/// The pooled machine built in `at` started again from its disk, what QEMU
/// keeps of the start in a directory of its own called `name`, its own
/// passphrase `own` handed to it, and `failing` handed to its daemon as the
/// claims this start fails.
fn started_again(
    at: &Path,
    name: &str,
    own: &str,
    failing: &[&str],
) -> (atomos_testkit::qemu::Machine, u16) {
    let workspace = at.join(name);
    std::fs::create_dir_all(&workspace).expect("a directory for the start");
    let handed: Vec<_> = atomos_testkit::qemu::failing(failing).into_iter().collect();
    pooled_started_as(at, &workspace, own, (None, &handed))
}

/// What the start `start` of the pooled machine `machine` said by its
/// daemon's summary, as the console has it and plain: every claim it makes
/// held but those of `failing`, and the device vault's two units under
/// their enforced profiles ([`under_their_enforced_profiles`]).
fn summary_of_the_start(
    start: &str,
    machine: &atomos_testkit::qemu::Machine,
    failing: &[(&str, &str)],
) -> (Said, Said) {
    let console = machine.until(&["TESTD summary"], Timeout::Boot.duration());
    let said = console.plain();
    every_claim_it_makes_about_itself(&said, failing, 20);
    under_their_enforced_profiles(start, &said);
    (console, said)
}

/// That the start `start` of the pooled machine, which said `said`, ran
/// each of [`ENFORCED`] under its profile, enforced, as its daemon asked
/// the claims of the way at the start: the kernel's policy holds the
/// profile in enforce mode (`hardening:apparmor/enforced/<profile>`), the
/// unit is ordered after the one loader of the enforced profiles
/// (`hardening:apparmor/loaded_before/<unit>`), and `AppArmor` refused
/// nothing in the boot (`hardening:apparmor/nothing_denied`) -- at a start
/// whose device vault is refused as at one that opens it.
///
/// # Panics
///
/// Where a claim of them did not hold, naming the start and the claim.
fn under_their_enforced_profiles(start: &str, said: &Said) {
    let mut claims = vec!["hardening:apparmor/nothing_denied".to_owned()];
    for unit in ENFORCED {
        claims.push(format!(
            "hardening:apparmor/enforced/{}",
            unit.trim_end_matches(".service")
        ));
        claims.push(format!("hardening:apparmor/loaded_before/{unit}"));
    }
    let unheld: Vec<&String> = claims
        .iter()
        .filter(|claim| {
            !reported(said)
                .iter()
                .any(|line| line.starts_with(&format!("TESTD ok {claim} ")))
        })
        .collect();
    assert!(
        unheld.is_empty(),
        "the start {start} did not hold {unheld:?}:\n{}",
        tail(said)
    );
}

/// That the machine reached through `port` as root by `root`'s key lists
/// each profile of [`ENFORCED`] in enforce mode
/// (`/sys/kernel/security/apparmor/profiles`), that systemd ran each unit
/// under it (`AppArmorProfile=`) after the one loader of the enforced
/// profiles ended well, and that the boot's journal holds no refusal of
/// `AppArmor`'s.
///
/// # Panics
///
/// Where any of that is not so, naming what was found.
fn listed_enforced(port: u16, root: &Path) {
    let loader = atomos_config::expectations::profiles_loader_unit();
    for unit in ENFORCED {
        let profile = unit.trim_end_matches(".service");
        let listed = as_root(
            port,
            root,
            &format!(
                "grep -F '{profile} (' /sys/kernel/security/apparmor/profiles; \
                 systemctl show --value --property=AppArmorProfile {unit}; \
                 systemctl show --value --property=Result {loader}"
            ),
        );
        assert_eq!(
            listed.lines().collect::<Vec<_>>(),
            [format!("{profile} (enforce)").as_str(), profile, "success"],
            "{unit} did not run under its profile, enforced:\n{listed}"
        );
    }
    let denied = as_root(
        port,
        root,
        "journalctl --boot --no-pager --output=cat | grep -F 'apparmor=\"DENIED\"' || true",
    );
    assert!(
        denied.trim().is_empty(),
        "AppArmor refused something in the boot:\n{denied}"
    );
}

/// The stage the pool's record holds the device vault's entry in, on the
/// machine reached through `port` as root by `root`'s key: `planned`,
/// `made`, or nothing where it holds none.
fn stage(port: u16, root: &Path) -> String {
    let record = as_root(port, root, "zfs get -H -o value atomos:made data");
    record
        .split_whitespace()
        .find_map(|word| word.strip_prefix(&format!("{ENTRY}=")))
        .unwrap_or_default()
        .to_owned()
}

/// The fingerprint of the SSH host key the machine reached through `port`
/// as root by `root`'s key serves: the key the keyring gave the host key
/// agent, as `ssh-keygen -l` reads it.
fn host_key_fingerprint(port: u16, root: &Path) -> String {
    let said = as_root(
        port,
        root,
        &format!(
            "ssh-keygen -l -f /run/credentials/{}.service/ssh_host_ed25519_key",
            atomos_config::expectations::SSH_HOST_KEY_AGENT
        ),
    );
    said.split_whitespace()
        .find(|word| word.starts_with("SHA256:"))
        .unwrap_or_else(|| panic!("no fingerprint read of the host key:\n{said}"))
        .to_owned()
}

/// That the start of the pooled machine reached through `port`, which said
/// `said`, holds the SSH server -- never started, skipped by its condition
/// on the device vault open, never failed, and nothing answering at its
/// port but the hypervisor's forward, which ends the connection -- while
/// the keyring started, and that no unit failed but the instances of the
/// claims [`DEVICE_VAULT_REFUSED`] declares; `Ok`, or what is not so. The
/// predicate the breaker -- the old making restored in the keyring -- must
/// not pass.
fn held_without_its_device_vault(said: &Said, port: u16, root: &Path) -> Result<(), String> {
    let mut wrong = Vec::new();
    if said.contains("Started ssh.service") {
        wrong.push("the SSH server started".to_owned());
    }
    if !said.contains("Started atomos-keyring.service") {
        wrong.push("the keyring did not start".to_owned());
    }
    let condition = format!(
        "ConditionPathIsDirectory={}",
        atomos_config::schema::vault::KEPT
    );
    if !said
        .lines()
        .any(|line| line.contains("ssh.service") && line.contains(&condition))
    {
        wrong.push("the SSH server was not skipped by its condition".to_owned());
    }
    if said
        .lines()
        .any(|line| line.contains("Dependency failed for") && line.contains("ssh"))
    {
        wrong.push("the SSH server failed with what it needs, not skipped".to_owned());
    }
    if logged_in_as("root", port, root, "true").0 {
        wrong.push("root logged in over SSH".to_owned());
    }
    // The hypervisor accepts at the forwarded port and ends what the
    // machine does not answer: no SSH server's greeting.
    let greeted = std::net::TcpStream::connect(("127.0.0.1", port))
        .ok()
        .and_then(|stream| {
            let mut stream =
                atomos_cryptography::tls::Uninterrupted::new(stream, Timeout::Start.duration());
            let mut greeting = Vec::new();
            std::io::Read::read_to_end(&mut stream, &mut greeting)
                .map(|_| greeting)
                .ok()
        })
        .unwrap_or_default();
    if greeted.starts_with(b"SSH-") {
        wrong.push(format!(
            "an SSH server greeted at its port: {}",
            String::from_utf8_lossy(&greeted)
        ));
    }
    if wrong.is_empty() {
        nothing_failed_to_start_but(said, &DEVICE_VAULT_REFUSED);
        Ok(())
    } else {
        Err(format!("{}:\n{}", wrong.join("; "), tail(said)))
    }
}

/// That the boot's assessment (`boot-complete.target`, which requires the
/// SSH server as a check, Q-383) passes where the server is skipped by its
/// condition on the device vault open, and is held back where the server
/// fails for a cause of its own, on the machine reached through `port` as
/// root by `root`'s key, its device vault open. The skip asked for the
/// moment: the keyring's directory of the device vault open put aside, as
/// a refused device vault leaves it not there -- the test images start no
/// version on trial, so their boots never ask the target themselves. The
/// failure: the server's start refused by a drop-in laid for the moment --
/// the breaker of the skip: only that condition lets the assessment pass
/// without it. The server started again after each.
fn a_server_that_fails_holds_the_assessment(port: u16, root: &Path) {
    let kept = atomos_config::schema::vault::KEPT;
    let skipped = as_root(
        port,
        root,
        &format!(
            "mv {kept} {kept}.aside && systemctl stop ssh.service boot-complete.target && \
             if systemctl start boot-complete.target; then echo 'ASSESSED PASSED'; \
             else echo 'ASSESSED HELD'; fi; systemctl is-active ssh.service; \
             mv {kept}.aside {kept} && systemctl start ssh.service && echo 'SERVED'"
        ),
    );
    assert!(
        skipped.contains("ASSESSED PASSED")
            && skipped.lines().any(|line| line == "inactive")
            && skipped.contains("SERVED"),
        "the boot's assessment was not reached with the server skipped by its condition:\n{skipped}"
    );
    let said = as_root(
        port,
        root,
        "mkdir -p /run/systemd/system/ssh.service.d && \
         printf '[Service]\\nExecStartPre=/bin/false\\n' \
         > /run/systemd/system/ssh.service.d/zz-refused.conf && systemctl daemon-reload && \
         systemctl stop ssh.service boot-complete.target && \
         if systemctl start boot-complete.target; then echo 'ASSESSED PASSED'; \
         else echo 'ASSESSED HELD'; fi; \
         rm /run/systemd/system/ssh.service.d/zz-refused.conf && systemctl daemon-reload && \
         systemctl reset-failed ssh.service; systemctl start ssh.service && echo 'SERVED'",
    );
    assert!(
        said.contains("ASSESSED HELD") && !said.contains("ASSESSED PASSED"),
        "the boot's assessment passed without a server that failed:\n{said}"
    );
    assert!(
        said.contains("SERVED"),
        "the server did not start again:\n{said}"
    );
}

/// The start of the pooled machine built in `at`, its passphrase `own`,
/// after an administrator gave its device vault up: the device vault made
/// anew opens, nothing makes another, every claim holds, its two units
/// under their enforced profiles, and root, by
/// `root`, logs in to an SSH server serving the host key `forfeited`.
///
/// # Panics
///
/// Where any of that is not so, naming what was found.
fn opened_after_the_act(at: &Path, own: &str, root: &Path, forfeited: &str) {
    let (mut machine, port) = started_again(at, "after-the-act", own, &[]);
    let (_, said) = summary_of_the_start("after-the-act", &machine, &[]);
    assert!(
        !said.contains("[keyring-device-vault-made]"),
        "the start after the act made a device vault:\n{}",
        tail(&said)
    );
    root_logs_in(&machine, port, root);
    assert_eq!(
        host_key_fingerprint(port, root),
        forfeited,
        "the start after the act opened another device vault than the one it made"
    );
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("the machine did not power off: {why}"));
    drop(machine);
}

/// The act that gives up the lost device vault `file` of the pooled machine
/// built in `at`, run on the machine reached through `ports` -- its SSH
/// server's and its receiver's -- as an administrator runs it: rehearsed
/// first, it says what is lost, by name, and changes nothing; confirmed by
/// another machine's name, it is refused; confirmed by the machine's, the
/// keyring records the act -- who, by which key, which device vault, when
/// -- before it makes the device vault anew, keeps the signed request
/// beside it, and the SSH server it held starts, root's key logging in.
/// The breaker: the act again, on the device vault now there, is refused
/// and the file is the one made. The host key's fingerprint the SSH server
/// serves now, another than `before`, the one the device vault lost kept.
///
/// Verifies: REQ-VAULT-348, REQ-VAULT-349, REQ-VAULT-350, REQ-VAULT-358.
/// Technique: scenario, the act as an administrator meets it on a running
/// machine. Oracle: decision 0033 as amended 2026-12-28 -- told, named,
/// recorded, made, started, in that order --, the kept request read back
/// signed by the administrator's key for this machine, and the file's
/// SHA-256 the same after the act refused.
///
/// # Panics
///
/// Where any of that is not so, naming what was found.
fn forfeited_through(
    at: &Path,
    (machine, port, receiver): (&Machine, u16, u16),
    root: &Path,
    (file, before): (&str, &str),
) -> String {
    let rehearsed = forfeiting(at, receiver, &["-n"]);
    assert!(
        rehearsed.0
            && rehearsed.1.contains(&format!(
                "pooled's device vault at {file} is lost: its file is not there"
            ))
            && rehearsed
                .1
                .contains("ssh_host_ed25519_key: made anew by sshd-keygen.service")
            && rehearsed.1.contains("rehearsed: nothing was given up"),
        "the rehearsal did not say what is lost:\n{}",
        rehearsed.1
    );
    let other = forfeiting(at, receiver, &["--yes=another"]);
    assert!(
        !other.0
            && other
                .1
                .contains("--yes=another names another machine than pooled"),
        "the act confirmed by another machine's name was not refused:\n{}",
        other.1
    );
    let given = forfeiting(at, receiver, &["--yes=pooled"]);
    assert!(
        given.0
            && given
                .1
                .contains("Device vault given up and made anew, empty"),
        "the act did not give the device vault up:\n{}",
        given.1
    );
    root_logs_in(machine, port, root);
    let directory = atomos_config::schema::vault::DEVICE_VAULT_MOUNT;
    let kept = as_root(port, root, &format!("cat {directory}/forfeit-*"));
    let signed = atomos_vault::given_up::Signed::read(&kept)
        .unwrap_or_else(|why| panic!("the kept request does not read ({why}):\n{kept}"));
    let key = atomos_vault::administrator::PrivateKey::read(
        &std::fs::read_to_string(ADMINISTRATOR_KEY).expect("the administrator's key"),
        &atomos_secret::SecretBox::new(Box::from(PASSPHRASE)),
    )
    .and_then(|key| key.public())
    .expect("the administrator's key opens");
    assert!(
        signed.forfeit.machine == "pooled" && *signed.signer() == key,
        "the kept request is not the administrator's for this machine:\n{kept}"
    );
    let journal = as_root(port, root, "journalctl -b -o cat -u atomos-keyring.service");
    let recorded = format!(
        "[keyring-device-vault-given-up] tester gives up the device vault {} at {file} on the \
         pool data, refused at this start as lost, by a request signed with the key {} at ",
        signed.forfeit.vault,
        key.fingerprint()
    );
    let anew = format!(
        "[keyring-device-vault-made] the device vault at {file} is made anew, empty, in place of \
         the one an administrator gave up"
    );
    let (at_record, at_made) = (journal.find(&recorded), journal.find(&anew));
    assert!(
        matches!((at_record, at_made), (Some(record), Some(made)) if record < made),
        "the act was not recorded ({recorded}) before the device vault was made anew ({anew}):\n\
         {journal}"
    );
    let made = digest_of(&as_root(port, root, &format!("sha256sum {file}")), file);
    let again = forfeiting(at, receiver, &["--yes=pooled"]);
    assert!(
        !again.0
            && again.1.contains(&format!(
                "pooled refused, or did not finish, giving up its device vault: the device vault \
                 at {file} is open"
            )),
        "the act on a device vault that is there was not refused:\n{}",
        again.1
    );
    assert_eq!(
        digest_of(&as_root(port, root, &format!("sha256sum {file}")), file),
        made,
        "the act refused changed the device vault"
    );
    let now = host_key_fingerprint(port, root);
    assert_ne!(
        now, before,
        "the device vault given up kept the host key it lost"
    );
    now
}

/// `atomos machine forfeit pooled` of the project in `at`, its receiver
/// reached at `receiver` of the loopback, with `more` -- run as
/// [`ADMINISTRATOR_KEY`]'s administrator, its passphrase typed: whether it
/// ended well, and what it said.
fn forfeiting(at: &Path, receiver: u16, more: &[&str]) -> (bool, String) {
    let receiver = receiver.to_string();
    let out = crate::common::atomos()
        .env("ATOMOS_ADMIN_KEY", ADMINISTRATOR_KEY)
        .args(
            [
                "machine".as_ref(),
                "forfeit".as_ref(),
                "pooled".as_ref(),
                "-p".as_ref(),
                at.as_os_str(),
                "--at".as_ref(),
                "127.0.0.1".as_ref(),
                "--port".as_ref(),
                receiver.as_ref(),
            ]
            .into_iter()
            .chain(more.iter().map(std::ffi::OsStr::new)),
        )
        .stdin(format!("{PASSPHRASE}\n"))
        .timeout(Timeout::Start)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

/// The digest `sha256sum` printed in `said` of `file`.
fn digest_of(said: &str, file: &str) -> String {
    said.lines()
        .find_map(|line| line.strip_suffix(file)?.split_whitespace().next())
        .unwrap_or_else(|| panic!("no digest of {file} in:\n{said}"))
        .to_owned()
}

/// [`with_the_receiver_forwarded`](super::slots::with_the_receiver_forwarded),
/// a second port of the loopback forwarded to the machine's SSH server beside
/// it: the machine, the receiver's port and the SSH server's. Both ports are
/// drawn and proven held by QEMU, the receiver's inside the SSH port's start,
/// each started again on the next candidate where QEMU does not hold it
/// (CONTRIBUTING.md section 5d rule 37), as `restored`'s machine is.
fn with_the_receiver_and_ssh_forwarded(boot: impl Fn(Network) -> Machine) -> (Machine, u16, u16) {
    let ((machine, receiver), ssh) = listening::started(
        Transport::Tcp,
        |ssh| {
            listening::started(
                Transport::Tcp,
                |receiver| {
                    Ok(boot(Network::User {
                        forwards: vec![
                            Forward {
                                host: receiver,
                                guest: RECEIVE_PORT,
                            },
                            Forward {
                                host: ssh,
                                guest: super::kept::SSHD,
                            },
                        ],
                        address: None,
                    }))
                },
                Machine::pid,
            )
            .map_err(|error| std::io::Error::other(atomos_error::said(&error)))
        },
        |(machine, _)| machine.pid(),
    )
    .expect("QEMU forwards ports of its own to the machine's receiver and its sshd");
    (machine, receiver, ssh)
}

/// [`pooled_started_as`], its receiver reached as well (decision 0098): the
/// machine, the port its SSH is reached at, and the port its receiver is.
fn pooled_received_as(
    at: &Path,
    workspace: &Path,
    own: &str,
    started: (Option<&machine::Moment>, &[machine::Credential]),
) -> (Machine, u16, u16) {
    let (machine, receiver, ssh) = with_the_receiver_and_ssh_forwarded(|network| {
        started_on_the_network(at, workspace, own, (ORDINARY, started, &[]), network)
    });
    (machine, ssh, receiver)
}
