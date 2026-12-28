// SPDX-License-Identifier: Apache-2.0

//! The backup destroys nothing by a clock it cannot trust (the coordinator's
//! ruling of 2026-12-27 on coretech-r22, roadmap M10.54; decision 0207), on
//! real OpenZFS: the backup's project, each of its machines booted alone
//! with root reaching it over SSH -- `files`, whose snapshot unit thins its
//! own pool, and `keeper`, the hub, whose thinning thins what it received.
//! `keeper`'s vault is opened by the hypervisor here, not by a passphrase
//! typed at its console as in the project: how it is opened is none of the
//! thinning's, which takes no key.
//!
//! Technique: fault injection of the clock -- the wall clock set ahead
//! inside a boot after the time service trusted it, by more than its
//! steering moves it (a jump) and by ten years; and a start with the
//! real-time clock ten years ahead and no time source at all, the
//! hypervisor hidden (`bench`). Each snapshot's date (`atomos:backup-taken`
//! on `files`, `atomos:backup-received` on `keeper`, where the test lays a
//! part of its own below the received backups, as the claim
//! `backup:thinned` does) is set by the test, older or newer than the
//! machine keeps, so that each case asks the thinning to destroy what a
//! clock taken as it stands would destroy. Oracles: the snapshots and
//! bookmarks left (`zfs list`), the thinning unit's own journal -- why it
//! destroyed nothing, said by `atomos-time` -- and what the time service
//! says over its interface (`jumped yes`). Controls:
//! a trusted clock with no jump thins as the keep period says, and a start
//! after the jump, with a trusted time, thins the date the jump kept back,
//! with nobody asked -- a boot judges anew.
//!
//! What would break it: a thinning that takes the clock as it stands --
//! `date -u +%s` in place of `atomos-time trusted` -- destroys every
//! snapshot but the newest in the ten-year cases, and in the jump the one
//! the test dated past keeping, which only the refusal of a jumped time
//! keeps.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use atomos_config::schema::backup::{RECEIVED, RECEIVED_AT, SETTINGS, THIN_UNIT, mark_unit};
use atomos_qemu::machine::{self, Moment};
use atomos_testkit::followed::Followed;
use atomos_testkit::qemu::{
    Answered, Machine, asked, bench, booted_from, card, credential, described, enclosing, workspace,
};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::reported_at;
use crate::acceptance::building::{
    built_answering, enrolled_firmware, setup_credential, signing_keys, started_from,
};
use crate::acceptance::kept::{vault_secret, with_ssh_forwarded_to};
use crate::acceptance::pooled::{as_root, line_followed_as};
use crate::acceptance::projects::BACKED_UP;
use crate::acceptance::vaulted::{PASSPHRASE, admitted};
use crate::acceptance::vm::root_logs_in;
use crate::clocked::as_the_clock_starts;

/// The unit that snapshots and thins the pool `data`.
const SNAPSHOT_UNIT: &str = "atomos-backup-snapshot-data.service";

/// The dataset whose snapshots the cases date.
const SRV: &str = "data/srv";

/// How long the machine keeps its own snapshots, in seconds.
const KEPT: u64 = atomos_config::schema::backup::LOCAL_KEEP_DAYS * 86_400;

/// Ten years, in seconds: the clock's run ahead in the cases that set it so.
const DECADE: u64 = 3652 * 86_400;

/// How far the wall clock is set ahead inside a boot for the jump: past the
/// time service's own steering over any time since its last trusted moment
/// a test waits (`atomos_time::trust::steered_at_most` of an hour is under
/// 3 s), and short of `STALE_AFTER`, 2048 s, so that the synchronisation
/// the time service said last is not stale by it.
const JUMP: u64 = 300;

/// What `atomos-time trusted` says where no time is trusted, as
/// `atomos_time::program::NO_TRUSTED_TIME` says it: the oracle's own copy.
const NO_TRUSTED_TIME: &str = "no time is trusted";

/// And where the clock jumped, as `atomos_time::program::CLOCK_JUMPED` says.
const CLOCK_JUMPED: &str = "the clock jumped ahead in this boot";

/// The time service's interface followed by systemd's own Varlink client:
/// `de.ts13.atomos.Time`'s `Watch` at its socket, as
/// `atomos_time_interface::{SOCKET, WATCH}` name them -- the synchronisation
/// at once and again at each change, one line each.
const WATCHED: &str = "varlinkctl --json=short call --more /run/atomos-time/de.ts13.atomos.Time \
                       de.ts13.atomos.Time.Watch '{}'";

/// The hub's pool, which holds what it received.
const HOLDING: &str = "backups";

/// The name below [`RECEIVED`] the hub's cases lay what the thinning is
/// asked to destroy under: a machine's part of their own, named as no
/// machine can be -- a machine's is of `a-z`, `0-9` and `-` alone -- as the
/// claim `backup:thinned` lays its own.
const TOP: &str = "atomos_untrusted";

/// The pool and dataset of that part, below [`TOP`], as a pull lays a
/// machine's: generations of one dataset.
const PART: &str = "pool/data";

/// What a machine is given, beside the backup's fixture: root reaching it
/// over SSH by the key its build makes, acknowledged as the pooled
/// machine's is.
const ROOT_OVER_SSH: &str = "ssh:
  reachable_from: [lab]
  users:
    - user: root
      keys: [generate]
";

/// Its acknowledgement of root over SSH, an entry of the machine's
/// `acknowledge` list -- the one list there is, the hub's naming its own
/// already.
const ROOT_OVER_SSH_ACKNOWLEDGED: &str = "  - warning: root-over-ssh
    digest: 55bf6b7c763b7eb610c54aa1f81614a597785c394e4dbb68ba987549b244823f
    because: the test logs in as root with the key its build made
";

/// One of the project's machines as a case starts it: its name, its
/// address on `lab`'s last byte -- where QEMU's network stands beside it --
/// and its memory in MiB.
struct Member {
    /// Its name in the project.
    name: &'static str,
    /// The last byte of its address on `lab` as its configuration names it.
    written: u8,
    /// The last byte of its address on `lab` as the cases give it: QEMU's
    /// network takes `.2` and `.3` for its own, the hub's in the project.
    address: u8,
    /// Its memory, in MiB: the hub runs the project's plane besides.
    memory: u64,
}

/// The machine the hub pulls.
const FILES: Member = Member {
    name: "files",
    written: 20,
    address: 20,
    memory: 2048,
};

/// The hub.
const KEEPER: Member = Member {
    name: "keeper",
    written: 2,
    address: 4,
    memory: 4096,
};

/// `member`'s address on `lab`.
fn on_the_lab(member: &Member) -> machine::StaticAddress {
    machine::StaticAddress::new(std::net::Ipv4Addr::new(10, 9, 0, member.address), 24)
        .expect("an address QEMU's network can stand beside")
}

/// The backup's project copied into `at`, `member` given root over SSH --
/// its vault opened by the hypervisor -- its vault made, and `member`
/// built: its own passphrase.
fn member_built(at: &Path, member: &Member) -> String {
    std::fs::create_dir_all(at).expect("a directory for the project");
    for file in [
        atomos_config::project::FILE,
        "keeper.atomos.yaml",
        "files.atomos.yaml",
    ] {
        atomos_testkit::mode::copied(Path::new(BACKED_UP).join(file), at.join(file))
            .expect("the fixture");
    }
    let configuration = at.join(format!("{}.atomos.yaml", member.name));
    let fixture = std::fs::read_to_string(&configuration)
        .expect("the fixture")
        .replace("unlock: passphrase", "unlock: hypervisor")
        .replace(
            &format!("address: 10.9.0.{}\n", member.written),
            &format!("address: 10.9.0.{}\n", member.address),
        );
    let given = if fixture.contains("\nacknowledge:\n") {
        fixture.replacen(
            "\nacknowledge:\n",
            &format!("\nacknowledge:\n{ROOT_OVER_SSH_ACKNOWLEDGED}"),
            1,
        ) + "\n"
            + ROOT_OVER_SSH
    } else {
        format!("{fixture}\n{ROOT_OVER_SSH}\nacknowledge:\n{ROOT_OVER_SSH_ACKNOWLEDGED}")
    };
    std::fs::write(&configuration, given).expect("written");
    admitted(at.as_os_str());
    signing_keys(&at.join("keys"));
    built_answering(
        at,
        &configuration.display().to_string(),
        (true, None),
        &[PASSPHRASE],
    );
    vault_secret(at, &format!("machines/{}/passphrase", member.name))
}

/// `member`, built in `at`, started from its disk with what QEMU keeps of
/// this start in `name` below `at`: its real-time clock at `clock` where one
/// is given, and the hypervisor hidden where `hidden` -- no clock of the
/// hypervisor's to set it by, and no network that reaches a server. Once
/// its daemon summed its boot up and root logs in: the machine, its SSH
/// port, root's key and what its daemon answered on its own line.
fn member_started(
    (at, member): (&Path, &Member),
    name: &str,
    own: &str,
    (clock, hidden): (Option<&Moment>, bool),
) -> (Machine, u16, PathBuf, Answered) {
    let workspace = at.join(name);
    std::fs::create_dir_all(&workspace).expect("a directory for the machine");
    let (machine, port) = with_ssh_forwarded_to(Some(on_the_lab(member)), |network| {
        Machine::start(
            &enrolled_firmware(&at.join("keys"), at),
            &workspace,
            &machine::Machine {
                memory: machine::mebibytes(member.memory),
                clock: clock.cloned(),
                identity: if hidden {
                    bench(&workspace)
                } else {
                    described(&workspace).identity
                },
                disks: vec![booted_from(&started_from(at))],
                cards: vec![card("52:54:00:00:04:06", Some(0x10), network)],
                // Beside its passphrase, the image's key the stand-in for
                // atomos Setup installs its vault with at the first start
                // (D-20261224-0120).
                credentials: vec![credential("atomos.vault", own), setup_credential(at, own)],
                ports: vec![asked(&workspace)],
                directory: enclosing(&[at, &workspace]),
                ..described(&workspace)
            },
        )
    });
    let answered = reported_at(&machine, 0, Timeout::Boot);
    let root = at.join("keys/ssh-root");
    root_logs_in(&machine, port, &root);
    (machine, port, root, answered)
}

/// The time the time service trusts on the machine behind `port`, in
/// seconds since 1970, once it trusts one: its interface followed
/// ([`WATCHED`]) until it says the clock synchronised with a trusted moment
/// of this boot -- within a boot's patience, as the hypervisor's clock or a
/// server sets it -- then asked as the backup's programs ask it.
fn trusted_now(port: u16, root: &Path) -> u64 {
    line_followed_as(
        ("root", port, root),
        WATCHED,
        (
            "a synchronised clock with a trusted moment",
            Timeout::Boot.duration(),
        ),
        |said| said.contains(r#""standing":"synchronised""#) && said.contains(r#""trusted":"#),
    );
    let asked = as_root(
        port,
        root,
        "/usr/lib/atomos/atomos-time trusted 2>/dev/null || /usr/lib/atomos/atomos-time status; \
         exit 0",
    );
    asked
        .lines()
        .next()
        .and_then(|line| line.trim().parse().ok())
        .unwrap_or_else(|| panic!("no time was trusted, the time service said one:\n{asked}"))
}

/// `unit` started once on the machine behind `port`, to its
/// end: what its run said -- the unit's lines of the boot's journal past
/// those it held before the start, once they hold one of `awaited`
/// ([`said_once_it_holds`]), at once where nothing is awaited. Read by the
/// unit, never by its invocation: journald names no invocation for a line
/// whose writer ended before it read the line's sender, as `atomos-time
/// trusted`'s word does (seen on 2026-12-27: the unit's `_SYSTEMD_UNIT`, its
/// own process, no `_SYSTEMD_INVOCATION_ID`).
fn unit_ran(port: u16, root: &Path, unit: &str, awaited: &[&str]) -> String {
    let before = lines_of_the_unit(port, root, unit);
    as_root(port, root, &format!("systemctl start {unit}"));
    said_once_it_holds((port, root, unit), before, awaited)
}

/// How many lines of the boot's journal `unit`'s processes said so far.
fn lines_of_the_unit(port: u16, root: &Path, unit: &str) -> usize {
    let counted = as_root(port, root, &format!("{} | wc -l", of_the_unit(unit)));
    counted
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("no count of {unit}'s lines: {counted}"))
}

/// The snapshot unit of `files`'s pool run once: [`unit_ran`]. It and the
/// unit it starts first, which marks the pool's moment markers, are let
/// start afresh (`systemctl reset-failed` resets a unit's start limit
/// too): the daemon's claims start the snapshot unit as the machine
/// starts, those that fetch from the hub, which no case starts, again and
/// again while the machine settles, and systemd's start limit -- five
/// starts within ten seconds -- would refuse this run by its dependency
/// (seen on 2026-12-27, the start with the clock ten years ahead: "Start
/// request repeated too quickly" of the marking) or of the snapshot unit
/// itself (seen on 2026-12-28, the same start: `Result=start-limit-hit`,
/// 5.6 s after the claims' last start).
fn snapshotted(port: u16, root: &Path, awaited: &[&str]) -> String {
    as_root(
        port,
        root,
        &format!(
            "systemctl reset-failed {} {SNAPSHOT_UNIT}",
            mark_unit("data")
        ),
    );
    unit_ran(port, root, SNAPSHOT_UNIT, awaited)
}

/// What reads the lines of the boot's journal `unit`'s processes said.
fn of_the_unit(unit: &str) -> String {
    format!("journalctl --boot --quiet --no-pager --output=cat _SYSTEMD_UNIT={unit}")
}

/// What `unit` said in the boot on the machine behind `port`, past its
/// first `before` lines: once one of them holds one of `awaited` -- its
/// journal followed as `journalctl --follow` says each line, as journald
/// reads a program's stream after the program has gone on, within
/// [`Timeout::Answer`] -- at once where nothing is awaited. Where none came,
/// what tells why follows [`NONE_AWAITED`]: `unit`'s state, the boot's
/// journal entries of the backup's units and the time service with the
/// fields journald gave them, and what `atomos-time trusted` answers now.
fn said_once_it_holds(
    (port, root, unit): (u16, &Path, &str),
    before: usize,
    awaited: &[&str],
) -> String {
    let read = format!("{} | tail -n +{}", of_the_unit(unit), before + 1);
    if awaited.is_empty() {
        return as_root(port, root, &read);
    }
    let within = Timeout::Answer.duration();
    let mut seen = 0;
    let came = followed_as_root(
        port,
        root,
        &format!("{} --lines=all --follow", of_the_unit(unit)),
        within,
    )
    .until(Instant::now() + within, |line| {
        seen += 1;
        seen > before && awaited.iter().any(|one| line.contains(one))
    })
    .is_some();
    let said = as_root(port, root, &read);
    if came {
        return said;
    }
    let why = as_root(
        port,
        root,
        &format!(
            "systemctl show --property=InvocationID --property=Result --property=ExecMainStatus \
             {unit}; journalctl --boot --no-pager --lines=600 --output=json \
             --output-fields=MESSAGE,PRIORITY,_PID,_SYSTEMD_INVOCATION_ID,_SYSTEMD_UNIT,\
             SYSLOG_IDENTIFIER,_TRANSPORT | grep -E 'backup|atomos-time' | tail -n 40; \
             /usr/lib/atomos/atomos-time trusted; echo \"atomos-time trusted ended $?\""
        ),
    );
    format!("{said}\n{NONE_AWAITED}\n{why}")
}

/// `command` run by root on the machine behind `port` with `root`'s key
/// over one SSH session, followed as it says each line: ended on the
/// machine at `within` by coreutils' `timeout`, as sshd signals no command
/// of a session without a terminal as the session goes. SSH's options are
/// [`line_followed_as`]'s; a follower to whom no line is an answer too.
fn followed_as_root(port: u16, root: &Path, command: &str, within: Duration) -> Followed {
    let mut ssh = atomos_testkit::run::command("ssh");
    ssh.args(["-q", "-i"]).arg(root).args([
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=10",
        "-p",
        &port.to_string(),
        "root@127.0.0.1",
        &format!("exec timeout {} {command}", within.as_secs().max(1)),
    ]);
    Followed::started(&format!("root's `{command}` over SSH"), ssh)
}

/// What a run said, of `said` as [`said_once_it_holds`] read it: never the
/// lines that tell why none of what was awaited came, which hold older
/// runs' lines too.
fn run_of(said: &str) -> &str {
    said.split_once(NONE_AWAITED).map_or(said, |(run, _)| run)
}

/// The line that parts what a run said from what tells why none of what was
/// awaited came.
const NONE_AWAITED: &str = "--- none of what was awaited within 30 s";

/// The snapshots and bookmarks of the pool `data`, by name.
fn snapshots_and_bookmarks(port: u16, root: &Path) -> Vec<String> {
    as_root(
        port,
        root,
        "zfs list -H -o name -t snapshot,bookmark -s createtxg -r data",
    )
    .lines()
    .map(str::to_owned)
    .collect()
}

/// The snapshots of [`SRV`], oldest first.
fn snapshots_of_srv(port: u16, root: &Path) -> Vec<String> {
    as_root(
        port,
        root,
        &format!("zfs list -H -o name -t snapshot -s createtxg -d 1 {SRV}"),
    )
    .lines()
    .map(str::to_owned)
    .collect()
}

/// `snapshot` dated `seconds` since 1970, as the time it was taken at.
fn dated(port: u16, root: &Path, snapshot: &str, seconds: u64) {
    as_root(
        port,
        root,
        &format!("zfs set atomos:backup-taken={seconds} {snapshot}"),
    );
}

/// The wall clock of the machine behind `port` set to `seconds`.
fn clock_set(port: u16, root: &Path, seconds: u64) {
    as_root(port, root, &format!("date --utc --set=@{seconds}"));
}

/// That the time service of the machine behind `port` says its clock
/// jumped in this boot: its interface followed ([`WATCHED`]) until it says
/// so, within [`Timeout::Answer`] -- the synchroniser publishes it at the
/// round that finds it -- and `atomos-time status` printing it.
fn jumped_in_this_boot(port: u16, root: &Path) {
    line_followed_as(
        ("root", port, root),
        WATCHED,
        ("the clock jumped in this boot", Timeout::Answer.duration()),
        |said| said.contains(r#""jumped":true"#),
    );
    let status = as_root(port, root, "/usr/lib/atomos/atomos-time status");
    assert!(status.lines().any(|line| line == "jumped yes"), "{status}");
}

/// How long the hub behind `port` keeps what it received, in seconds: the
/// project's `backup.keep`, as the settings its thinning reads say it.
fn kept_on_the_hub(port: u16, root: &Path) -> u64 {
    let said = as_root(port, root, &format!("sed -n 's/^keep=//p' {SETTINGS}"));
    said.trim().parse::<u64>().map_or_else(
        |_| panic!("{SETTINGS} names no keep in days: {said}"),
        |days| days * 86_400,
    )
}

/// The hub's own part below [`RECEIVED`] the cases lay.
fn hub_part() -> String {
    format!("{HOLDING}/{RECEIVED}/{TOP}/{PART}")
}

/// The dataset right under [`RECEIVED`] the cases' part is below: what is
/// listed, and taken away whole before the part is laid anew.
fn top() -> String {
    format!("{HOLDING}/{RECEIVED}/{TOP}")
}

/// What the hub behind `port` holds of the cases' part, every dataset and
/// snapshot, by name.
fn held_of_the_part(port: u16, root: &Path) -> Vec<String> {
    let top = top();
    as_root(
        port,
        root,
        &format!("zfs list -H -o name -t all -s createtxg -r {top} 2>/dev/null || true"),
    )
    .lines()
    .map(str::to_owned)
    .collect()
}

/// The cases' part laid anew on the hub behind `port`, as a pull leaves
/// what it received: an earlier generation, `atomos-1`, its one snapshot
/// received at `old`; and the current one, `atomos-2`, a snapshot received
/// at `old` and its newest at `new`. Where `old` is past keeping, a
/// thinning destroys the earlier generation whole and the current one's
/// older snapshot, and keeps its newest however old: what a pull goes on
/// from. Its names: the earlier generation, the older and the newest
/// snapshot of the current one.
fn part_laid(port: u16, root: &Path, (old, new): (u64, u64)) -> (String, String, String) {
    let below = hub_part();
    let top = top();
    let (earlier, current) = (format!("{below}/atomos-1"), format!("{below}/atomos-2"));
    let (older, newest) = (format!("{current}@atomos-2"), format!("{current}@atomos-3"));
    as_root(
        port,
        root,
        &format!(
            "{{ zfs destroy -r {top} 2>/dev/null || true; }} && zfs create -u -p {earlier} && \
             zfs create -u {current} && zfs snapshot {earlier}@atomos-1 && zfs snapshot {older} \
             && zfs snapshot {newest} && zfs set {RECEIVED_AT}={old} {earlier}@atomos-1 {older} \
             && zfs set {RECEIVED_AT}={new} {newest}"
        ),
    );
    (earlier, older, newest)
}

/// That the run `said` destroyed nothing, and said why: the time service's
/// word that no time is trusted or the clock jumped -- and that every
/// snapshot and bookmark `before` is there `after`.
///
/// What was destroyed is held first, so that a run which destroys fails on
/// what it destroyed, never only on a line it did not say.
fn destroyed_nothing(said: &str, before: &[String], after: &[String], case: &str) {
    let run = run_of(said);
    for one in before {
        assert!(after.contains(one), "{case}: {one} is gone:\n{said}");
    }
    assert!(
        !run.contains("is past keeping, and destroyed"),
        "{case}:\n{said}"
    );
    assert!(
        run.contains(NO_TRUSTED_TIME) || run.contains(CLOCK_JUMPED),
        "{case}: the run said no reason it destroyed nothing:\n{said}"
    );
}

#[test]
fn a_backup_destroys_nothing_by_a_clock_it_cannot_trust_and_thins_by_one_it_trusts() {
    let at = workspace();
    let project = at.join("backed-up");
    let own = member_built(&project, &FILES);

    // The first start: the hypervisor's clock sets the machine's, and the
    // time service trusts it.
    let (mut machine, port, root, _) =
        member_started((&project, &FILES), "first", &own, (None, false));
    let now = trusted_now(port, &root);
    for _ in 0..3 {
        snapshotted(port, &root, &[]);
        // A snapshot's name is its second: the next is another's.
        as_root(port, &root, "sleep 1");
    }
    let taken = snapshots_of_srv(port, &root);
    assert!(taken.len() >= 3, "{taken:?}");
    let (oldest, middle) = (taken[0].clone(), taken[1].clone());

    // Control: a trusted clock, no jump -- what is past keeping by its date
    // is destroyed, what is not stays, every bookmark stays.
    dated(port, &root, &oldest, now - KEPT - 86_400);
    dated(port, &root, &middle, now - 86_400);
    let before = snapshots_and_bookmarks(port, &root);
    let destroyed = format!("{oldest} is past keeping, and destroyed");
    let said = snapshotted(port, &root, &[&destroyed]);
    let after = snapshots_and_bookmarks(port, &root);
    assert!(run_of(&said).contains(&destroyed), "{said}");
    assert!(
        !after.contains(&oldest) && after.contains(&middle),
        "{after:?}"
    );
    for bookmark in before.iter().filter(|one| one.contains('#')) {
        assert!(after.contains(bookmark), "{bookmark}: {after:?}");
    }

    // (c) A jump inside the boot: the wall clock set five minutes ahead
    // after the time was trusted -- further than steering moves it, short
    // of a stale record. The middle snapshot dated past keeping by the
    // trusted time: this run and every later run of the boot destroy
    // nothing, and the record says the boot jumped.
    let now = trusted_now(port, &root);
    dated(port, &root, &middle, now - KEPT - 86_400);
    clock_set(port, &root, now + JUMP);
    let before = snapshots_and_bookmarks(port, &root);
    let said = snapshotted(port, &root, &[CLOCK_JUMPED, NO_TRUSTED_TIME]);
    destroyed_nothing(
        &said,
        &before,
        &snapshots_and_bookmarks(port, &root),
        "the jump, at once",
    );
    jumped_in_this_boot(port, &root);
    let before = snapshots_and_bookmarks(port, &root);
    let said = snapshotted(port, &root, &[CLOCK_JUMPED, NO_TRUSTED_TIME]);
    destroyed_nothing(
        &said,
        &before,
        &snapshots_and_bookmarks(port, &root),
        "the jump, later",
    );
    machine
        .power_off(Timeout::Boot)
        .unwrap_or_else(|why| panic!("{why}"));

    // Control: the next start, with a trusted time -- a boot judges anew,
    // nobody asked -- thins the middle snapshot, past keeping by its date.
    // Then (a): the clock set ten years ahead after it was trusted, the
    // snapshot before the newest dated past keeping: nothing destroyed.
    let (mut machine, port, root, _) =
        member_started((&project, &FILES), "again", &own, (None, false));
    let now = trusted_now(port, &root);
    snapshotted(port, &root, &[]);
    // Its timer may have run it as the machine started: the boot's runs.
    let destroyed = format!("{middle} is past keeping, and destroyed");
    let said = said_once_it_holds((port, &root, SNAPSHOT_UNIT), 0, &[&destroyed]);
    assert!(
        run_of(&said).contains(&destroyed)
            && !snapshots_and_bookmarks(port, &root).contains(&middle),
        "{said}"
    );
    as_root(port, &root, "sleep 1");
    snapshotted(port, &root, &[]);
    let taken = snapshots_of_srv(port, &root);
    let second_newest = taken[taken.len() - 2].clone();
    dated(port, &root, &second_newest, now - KEPT - 86_400);
    clock_set(port, &root, now + DECADE);
    let before = snapshots_and_bookmarks(port, &root);
    let said = snapshotted(port, &root, &[NO_TRUSTED_TIME, CLOCK_JUMPED]);
    destroyed_nothing(
        &said,
        &before,
        &snapshots_and_bookmarks(port, &root),
        "ten years ahead",
    );
    machine
        .power_off(Timeout::Boot)
        .unwrap_or_else(|why| panic!("{why}"));

    // (b) A start with the real-time clock ten years ahead and no time
    // source: nothing is trusted, nothing destroyed, said.
    let ahead = as_the_clock_starts(SystemTime::now() + Duration::from_secs(DECADE));
    let (machine, port, root, _) =
        member_started((&project, &FILES), "ahead", &own, (Some(&ahead), true));
    let before = snapshots_and_bookmarks(port, &root);
    assert!(before.contains(&second_newest), "{before:?}");
    let said = snapshotted(port, &root, &[NO_TRUSTED_TIME]);
    destroyed_nothing(
        &said,
        &before,
        &snapshots_and_bookmarks(port, &root),
        "ten years ahead, no time source",
    );
    assert!(run_of(&said).contains(NO_TRUSTED_TIME), "{said}");
    drop(machine);
}

#[test]
fn a_hub_thins_nothing_by_a_clock_it_cannot_trust_and_thins_by_one_it_trusts() {
    let at = workspace();
    let project = at.join("backed-up");
    let own = member_built(&project, &KEEPER);

    // (c) A jump inside the hub's boot: the wall clock set five minutes
    // ahead after the time was trusted. What it received laid past keeping
    // by the trusted time: the thinning destroys nothing, says why, and the
    // record says the boot jumped.
    let (mut machine, port, root, _) =
        member_started((&project, &KEEPER), "first", &own, (None, false));
    let now = trusted_now(port, &root);
    let keep = kept_on_the_hub(port, &root);
    let (earlier, older, newest) = part_laid(port, &root, (now - keep - 86_400, now));
    clock_set(port, &root, now + JUMP);
    let before = held_of_the_part(port, &root);
    assert!(before.contains(&older), "{before:?}");
    let said = unit_ran(port, &root, THIN_UNIT, &[CLOCK_JUMPED, NO_TRUSTED_TIME]);
    destroyed_nothing(
        &said,
        &before,
        &held_of_the_part(port, &root),
        "the hub, the jump",
    );
    jumped_in_this_boot(port, &root);
    machine
        .power_off(Timeout::Boot)
        .unwrap_or_else(|why| panic!("{why}"));

    // Control: the next start, with a trusted time -- a boot judges anew --
    // thins what the jump held back: the earlier generation whole and the
    // current one's older snapshot, never its newest.
    let (machine, port, root, _) =
        member_started((&project, &KEEPER), "again", &own, (None, false));
    let now = trusted_now(port, &root);
    unit_ran(port, &root, THIN_UNIT, &[]);
    // Its timer may have run it as the machine started: the boot's runs.
    let destroyed = format!("{older} is past keeping, and destroyed");
    let said = said_once_it_holds((port, &root, THIN_UNIT), 0, &[&destroyed]);
    let left = held_of_the_part(port, &root);
    assert!(run_of(&said).contains(&destroyed), "{said}");
    assert!(
        !left.contains(&earlier) && !left.contains(&older) && left.contains(&newest),
        "{left:?}\n{said}"
    );

    // (a) The hub's clock set ten years ahead after it was trusted, what it
    // received laid past keeping anew: nothing destroyed, said.
    let (_, older, _) = part_laid(port, &root, (now - keep - 86_400, now));
    clock_set(port, &root, now + DECADE);
    let before = held_of_the_part(port, &root);
    assert!(before.contains(&older), "{before:?}");
    let said = unit_ran(port, &root, THIN_UNIT, &[NO_TRUSTED_TIME, CLOCK_JUMPED]);
    destroyed_nothing(
        &said,
        &before,
        &held_of_the_part(port, &root),
        "the hub, ten years ahead",
    );
    drop(machine);
}
