// SPDX-License-Identifier: Apache-2.0

//! A pool's failure states on a running machine (decision 0054, Q-296,
//! Q-265, Q-230): a mirror of two disks started with one of them absent,
//! then with it back, and then filled.
//!
//! The machine installed on a mirror of two disks
//! (`data/machines/mirrored`), its vault opened by a passphrase typed on its
//! own serial line -- where the keyring's agent of that line asks, its
//! console being its screen (decision 0031) -- is started three times from
//! one boot disk and the same two members:
//!
//! 1. **whole** -- its first start creates the mirror on both, and every
//!    claim holds;
//! 2. **absent** -- the second member left out: the import waits for it,
//!    imports the pool without it, never forced, and says so at the
//!    journal's error level; the health check fails, the pool's health,
//!    the missing disk and OpenZFS's status said at the error level; exactly
//!    the claims of a pool's health and disks fail, each for OpenZFS's
//!    reason; the trim trims the disk ZFS can write to and says the other,
//!    left to the health check, at the warning level; every other claim
//!    holds;
//! 3. **back** -- the member put back: ZFS resilvers it, both disks are
//!    online and no data is lost -- the import may read the returned disk's
//!    stale blocks and count checksum errors on it, each corrected from the
//!    other, which OpenZFS says until the operator clears them, as its
//!    action says, and only then: the counts are evidence, which atomos
//!    never clears by itself. Then the health check passes, and every
//!    claim, asked again, holds; then every place it writes to is filled --
//!    the pool's room watch started while the pool is full, failing with
//!    its warning of nine tenths or more (Q-296), and again once the pool is
//!    emptied and settled, passing below them -- and every claim holds
//!    again once it is emptied.
//!
//! What each start said, and `zpool status -v`, `zpool events -v` and the
//! units' journals, are kept in its workspace (`evidence.txt`) as each is
//! read, before anything is asserted of it.

use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_catalogue::status::Verdict;
use atomos_journal::message::pools::{POOL_FULL, POOL_ROOM_READ};
use atomos_qemu::machine;
use atomos_testkit::qemu::{Machine, Said, asked, card, failing, plain};
use atomos_testkit::timeout::Timeout;

use super::booted::{
    beside_its_own, every_claim_it_makes_about_itself, pool_disks, pool_listed, tail,
};
use super::building::{
    Starting, around, built_answering, enrolled_firmware, output, setup_credential, signing_keys,
};
use super::kept::{machine_own, said_times, with_ssh_forwarded};
use super::pooled::held::held_off_its_pool;
use super::pooled::{RESTARTING, as_root, started_between};
use super::vaulted::{PASSPHRASE, admitted};
use super::vm::{changed_in_its_project, root_logs_in};

/// The machine's file, below the crate.
pub(crate) const CONFIGURATION: &str = "data/machines/mirrored/mirrored.atomos.yaml";

/// The pool, as the machine names it.
pub(crate) const POOL: &str = "data";

/// The claims a pool started with a member of its mirror absent fails, each
/// with why, as OpenZFS specifies it: a pool that is not healthy is said by
/// its health check, and a member it could not open at the import is named
/// by its GUID, never by a device's path.
pub(crate) const ABSENT: &[(&str, &str)] = &[
    (
        "storage:device_errors/data",
        "zpool status -x says what a pool that is not healthy is, and a mirror with a member \
         absent is DEGRADED",
    ),
    (
        "storage:disks/data",
        "a member the import did not find is listed by its GUID, not by a device's path",
    ),
];

/// What starts each line of measurement 0203 the run prints: a full pool's
/// room as `zpool list` and as its root dataset say it.
pub(crate) const MEASURED: &str = "MEASURED 0203";

/// What a start said, and what it left to read: the console in its words
/// beside its daemon's transcript, and what root read on the machine.
pub(crate) struct Start {
    pub(crate) machine: Machine,
    pub(crate) port: u16,
    pub(crate) root: PathBuf,
    pub(crate) said: Said,
    /// What its console said, in its colours, beside its daemon's
    /// transcript: a start that holds the SSH server is read there alone.
    pub(crate) console: Said,
    workspace: PathBuf,
}

impl Start {
    /// Whether the unit `unit`, started now alone between `before` and
    /// `after` (`started_between`), failed, and what it said at the
    /// journal's error level -- kept in the start's evidence under `title`.
    pub(crate) fn started_between(
        &self,
        title: &str,
        scripts: (&str, &str),
        unit: &str,
    ) -> (bool, String) {
        let (failed, said) = started_between(self.port, &self.root, scripts, unit);
        self.kept(title, &said);
        (failed, said)
    }

    /// What `script` says, run by root on the machine -- kept in the
    /// start's evidence under `title`.
    pub(crate) fn read(&self, title: &str, script: &str) -> String {
        let said = as_root(self.port, &self.root, script);
        self.kept(title, &said);
        said
    }

    /// `text` added to the start's evidence under `title`.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's log or fixture appended: no state of a machine (§5d rule 52)"
    )]
    pub(crate) fn kept(&self, title: &str, text: &str) {
        use std::io::Write as _;
        let mut evidence = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.workspace.join("evidence.txt"))
            .expect("the evidence, writable");
        writeln!(evidence, "===== {title}\n{text}").expect("the evidence, written");
    }

    /// Everything the pool and its units say of themselves now, kept.
    pub(crate) fn evidence(&self, when: &str) {
        self.read(
            &format!("the pool {when}"),
            &format!(
                "zpool status -v {POOL}; zpool list -H -v -P -o name,health {POOL}; zpool events -v; \
                 journalctl --boot --no-pager --output=verbose --unit=atomos-pool-import-{POOL}.service \
                 --unit=atomos-device-errors-{POOL}.service --unit=atomos-pool-room-{POOL}.service \
                 --unit=zfs-zed.service"
            ),
        );
    }
}

/// The memory the mirrored machine is started with ([`stopped_once_it_says`],
/// [`started`]), in mebibytes: what a test of it declares its machine at
/// (`atomos_testkit::qemu::Machines`).
pub(crate) const MEMORY: std::num::NonZeroU64 = machine::mebibytes(2048);

/// The machine in `at` started from `disk` with `members` beside it, each
/// saying it writes `physical` bytes whole ([`beside_its_own`]), in a
/// workspace of its own called `name`, and stopped -- Ctrl-Alt-Del at its
/// console, the reboot it asks for -- once its console says `said`: what
/// the console said to the reboot, which is done; the machine then let go.
/// The stop comes among the boot's units, which Debian's systemd 257 may
/// take for none of its children and then kill right after `SIGTERM` where
/// each runs alone in its unit (roadmap M24.79): the caller judges both.
///
/// # Panics
///
/// Where its console never says `said`, or the reboot is not done.
pub(crate) fn stopped_once_it_says(
    (at, disk, (vault, own), physical): (&Path, &Path, (&str, &str), u32),
    members: &[PathBuf],
    name: &str,
    said: &str,
) -> String {
    let workspace = at.join(name);
    std::fs::create_dir_all(&workspace).expect("a directory for the start");
    let (machine, _) = with_ssh_forwarded(|network| {
        Machine::start(
            &enrolled_firmware(&at.join("keys"), at),
            &workspace,
            &machine::Machine {
                memory: MEMORY,
                disks: beside_its_own(disk, (members, physical)),
                cards: vec![card("52:54:00:00:04:07", Some(0x10), network)],
                // The image's key, which the stand-in for atomos Setup
                // installs its vault with where this start is the disk's
                // first (D-20261224-0120).
                credentials: vec![setup_credential(at, vault, own)],
                ports: vec![asked(&workspace)],
                // An installation's, whose console is its screen.
                ..atomos_testkit::qemu::described_with_a_harness_line(&workspace)
            },
        )
    });
    let heard = plain(&machine.until(&[said], Timeout::Boot.duration()));
    assert!(
        heard.contains(said),
        "{name}: its console never said {said:?}:\n{}",
        tail(&heard)
    );
    machine
        .press_together(&["ctrl", "alt", "delete"])
        .unwrap_or_else(|why| panic!("{name}: Ctrl-Alt-Del: {why}"));
    let console = plain(&machine.until(&[RESTARTING], Timeout::Boot.duration()));
    let Some((stopped, _)) = console.split_once(RESTARTING) else {
        panic!("{name}: the reboot asked was not done:\n{}", tail(&console));
    };
    stopped.to_owned()
}

/// The machine in `at` started from `disk` with `members` beside it, each
/// saying it writes `physical` bytes whole ([`beside_its_own`]), in a
/// workspace of its own called `name`, `failing` handed to its daemon:
/// typed its own passphrase, `own`, on its own serial line once the agent
/// there asks; every claim answered once; root logged in.
pub(crate) fn started(
    machine: (&Path, &Path, (&str, &str), u32),
    members: &[PathBuf],
    name: &str,
    failing_here: &[&str],
) -> Start {
    let start = booted(machine, members, name, failing_here);
    root_logs_in(&start.machine, start.port, &start.root);
    start
}

/// [`started`] where no pool is imported: its device vault refused as not
/// open and the SSH server held ([`held_off_its_pool`],
/// D-20261225-0413-3), so that the start is read at its console alone.
pub(crate) fn started_off_its_pool(
    machine: (&Path, &Path, (&str, &str), u32),
    members: &[PathBuf],
    name: &str,
    failing_here: &[&str],
) -> Start {
    let start = booted(machine, members, name, failing_here);
    if let Err(why) = held_off_its_pool(&start.console, start.port, &start.root) {
        panic!("{name}: the start without its pool kept a device vault or SSH: {why}");
    }
    start
}

/// [`started`] to its first summary, what it said kept: root not yet
/// logged in.
fn booted(
    (at, disk, (vault, own), physical): (&Path, &Path, (&str, &str), u32),
    members: &[PathBuf],
    name: &str,
    failing_here: &[&str],
) -> Start {
    let workspace = at.join(name);
    std::fs::create_dir_all(&workspace).expect("a directory for the start");
    let (machine, port) = with_ssh_forwarded(|network| {
        Machine::start(
            &enrolled_firmware(&at.join("keys"), at),
            &workspace,
            &machine::Machine {
                memory: MEMORY,
                disks: beside_its_own(disk, (members, physical)),
                cards: vec![card("52:54:00:00:04:07", Some(0x10), network)],
                // Nothing that opens its vault, which it asks for: the
                // image's key alone, which the stand-in for atomos Setup
                // installs its vault with at the disk's first start
                // (D-20261224-0120).
                credentials: std::iter::once(setup_credential(at, vault, own))
                    .chain(failing(failing_here))
                    .collect(),
                ports: vec![asked(&workspace)],
                // An installation's, whose console is its screen.
                ..atomos_testkit::qemu::described_with_a_harness_line(&workspace)
            },
        )
    });
    // Typed once the serial line's password agent reads: it lets go of
    // what was typed before it began. Its console is its screen, so the
    // keyring's agent of the serial line asks there (decision 0031), as on
    // the machine that ships.
    let asking = "Starting password query on /dev/ttyS0";
    let said = said_times(&machine, asking, 1, Timeout::Boot.duration());
    assert!(
        said.contains(asking),
        "{name}: it did not ask for its passphrase:\n{}",
        tail(&said)
    );
    typed_once_read(&machine, own);
    let console = machine.until(&["TESTD summary"], Timeout::Boot.duration());
    let start = Start {
        machine,
        port,
        root: at.join("keys/ssh-root"),
        said: console.plain(),
        console,
        workspace,
    };
    start.kept("the console, to the daemon's first summary", &start.said);
    start
}

/// Types `line` on `machine`'s own serial line, where a password agent
/// asked: a second after its question, as the agent asks before it reads
/// the line, and no line says it reads -- what is typed before it does is
/// let go of.
pub(crate) fn typed_once_read(machine: &Machine, line: &str) {
    #[expect(
        clippy::disallowed_methods,
        reason = "the agent asks before it reads the console, and no line says it reads: what it asked for is typed a second after the question"
    )]
    std::thread::sleep(Duration::from_secs(1));
    machine.type_line(line);
}

/// The machine installed on a mirror of two disks, built in `at`: its boot
/// disk laid around its UKI, its pool's two members, its vault as its
/// compartment of the project's vault holds it, and its own passphrase,
/// which its vault opens by.
pub(crate) struct MirrorLaid {
    pub(crate) disk: PathBuf,
    pub(crate) members: Vec<PathBuf>,
    pub(crate) vault: String,
    pub(crate) own: String,
}

/// The machine of `data/machines/mirrored` built in `at`.
///
/// # Panics
///
/// Where it is not built.
pub(crate) fn mirror_laid(at: &Path) -> MirrorLaid {
    let configuration = changed_in_its_project(at, CONFIGURATION, |fixture| fixture);
    admitted(at.as_os_str());
    signing_keys(&at.join("keys"));
    let uki = built_answering(
        at,
        &configuration.display().to_string(),
        (true, None),
        &[PASSPHRASE],
    );
    let (vault, own) = machine_own(at, "mirrored");
    let members = pool_disks(at, POOL, 2);
    let disk = at.join("mirrored.qcow2");
    around(
        &disk,
        &uki,
        pool_listed(POOL, 2).as_bytes(),
        Starting::Built(&output(at, "efi")),
    );
    MirrorLaid {
        disk,
        members,
        vault,
        own,
    }
}

/// The machine built in `at` on a mirror of two disks, and started
/// whole, with its second disk absent, and with it back, as the module says.
///
/// # Panics
///
/// Where any of that is not so, naming what was found.
pub(crate) fn a_mirror_absent_a_member_and_back(at: &Path) {
    let MirrorLaid {
        disk,
        members,
        vault,
        own,
    } = mirror_laid(at);
    let machine = (
        at,
        disk.as_path(),
        (vault.as_str(), own.as_str()),
        machine::BLOCK,
    );

    let mut whole = started(machine, &members, "whole", &[]);
    whole.evidence("created");
    assert!(
        whole
            .said
            .contains(&format!("creating the pool {POOL} on mirror ")),
        "the pool was not created on its two disks:\n{}",
        tail(&whole.said)
    );
    every_claim_it_makes_about_itself(&whole.said, &[], 20);
    off(&mut whole);

    let absent_ids: Vec<&str> = ABSENT.iter().map(|(id, _)| *id).collect();
    let mut absent = started(machine, &members[..1], "absent", &absent_ids);
    absent.evidence("started without its second disk");
    degraded(&absent);
    every_claim_it_makes_about_itself(&absent.said, ABSENT, 20);
    off(&mut absent);

    let mut back = started(machine, &members, "back", &[]);
    healed(&back);
    super::connection::ended_before_its_claims(&back.machine, back.port);
    let healthy = back.machine.ask_again(Timeout::Scenario.duration());
    back.kept("every claim asked again once it was resilvered", &healthy);
    every_claim_it_makes_about_itself(&healthy, &[], 20);
    filled_by_hand(&back);
    let cursor = back.read(
        "the journal's cursor before the places are filled",
        "journalctl --quiet --show-cursor --lines=1 --output=cat | sed -n 's/^-- cursor: //p'",
    );
    let filled = back.machine.filled(Timeout::Scenario.duration());
    back.kept("the places filled", &filled);
    back.evidence("filled and emptied");
    for place in ["upper", &format!("pool {POOL} at /srv")] {
        assert!(
            filled
                .lines()
                .any(|line| line.contains(&format!("TESTD full {place} ")) && !line.contains('\t')),
            "{place} was not filled and seen full:\n{filled}"
        );
    }
    watched_full_and_again(&back, &filled, cursor.trim());
    filled_through_its_own(&mut back);
    super::connection::ended_before_its_claims(&back.machine, back.port);
    let again = back.machine.ask_again(Timeout::Scenario.duration());
    back.kept("every claim asked again after it was emptied", &again);
    every_claim_it_makes_about_itself(&again, &[], 20);
    off(&mut back);
}

/// The pool of `start` filled once more by the daemon with no dataset of
/// the configuration's mounted -- `srv`, a legacy mount of its own unit,
/// `srv.mount`, unmounted for it and started again after: through a dataset of the daemon's own, `data/atomos-full`, which
/// is gone again once the pool was full.
fn filled_through_its_own(start: &mut Start) {
    let unmounted = start.read(
        "the configuration's dataset unmounted",
        "umount /srv && echo UNMOUNTED",
    );
    assert!(unmounted.contains("UNMOUNTED"), "{unmounted}");
    let filled = start.machine.filled(Timeout::Scenario.duration());
    start.kept("the pool filled through the daemon's own dataset", &filled);
    let made = format!("TESTD full pool {POOL} through {POOL}/atomos-full ");
    assert!(
        filled
            .lines()
            .any(|line| line.contains(&made) && !line.contains('\t')),
        "the pool was not filled and seen full through a dataset of the daemon's:\n{filled}"
    );
    stepped(&filled);
    let after = start.read(
        "the daemon's own dataset destroyed, and the configuration's mounted again",
        &format!("zfs list {POOL}/atomos-full 2>&1; systemctl start srv.mount && echo MOUNTED"),
    );
    assert!(
        after.contains(&format!(
            "cannot open '{POOL}/atomos-full': dataset does not exist"
        )),
        "the daemon's own dataset is still there:\n{after}"
    );
    assert!(after.contains("MOUNTED"), "{after}");
}

/// What the daemon said, in `filled`, of the pool's room watch as it
/// filled the pool: each step, in its order, held -- watched full, emptied
/// and settled, watched again (docs/boot/testd.md, `full`) -- before the
/// pool's own line.
fn stepped(filled: &str) {
    // Each line once, where the daemon said it first: the console may carry
    // a line twice, as the daemon said it and as the journal gives it back,
    // which is after the daemon said it.
    let mut said: Vec<&str> = Vec::new();
    for after in filled.lines().filter_map(|line| {
        line.split_once("TESTD full ")
            .map(|(_, after)| after.trim_end())
    }) {
        if !said.contains(&after) {
            said.push(after);
        }
    }
    let steps: Vec<&str> = said
        .iter()
        .copied()
        .filter(|after| {
            ["watched ", "emptied ", "again "]
                .iter()
                .any(|step| after.starts_with(step))
        })
        .collect();
    assert_eq!(
        steps,
        [
            format!("watched {POOL}"),
            format!("emptied {POOL}"),
            format!("again {POOL}")
        ],
        "the pool's room watch was not run full and again once it was emptied:\n{filled}"
    );
    let at = |wanted: &dyn Fn(&str) -> bool| said.iter().position(|after| wanted(after));
    let again = at(&|after| after == format!("again {POOL}"));
    let pool = at(&|after| after.starts_with(&format!("pool {POOL} ")));
    assert!(
        matches!((again, pool), (Some(again), Some(pool)) if again < pool),
        "the pool's steps were not said before its own line:\n{filled}"
    );
}

/// What the daemon said of the pool's room watch as it filled the places
/// of `start`, `filled` ([`stepped`]) -- and what the watch's own unit said
/// in the journal after `cursor`, taken before the fill: exactly one line
/// at the warning level, the pool nine tenths full or more (Q-296), as the
/// watch failed on the full pool; and exactly one at the info level, below
/// nine tenths, as it passed once the pool was emptied. And the watch's
/// unit bounded by its own limit, 30 s, and stopped within 5 s past it --
/// of which its last run took a part.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn watched_full_and_again(start: &Start, filled: &str, cursor: &str) {
    stepped(filled);
    let said = |priority: &str| -> Vec<u64> {
        let read = start.read(
            &format!("the room watch's lines at the {priority} level since the fill"),
            &format!(
                "journalctl --no-pager --quiet --output=cat --priority={priority}..{priority} \
                 _SYSTEMD_UNIT=atomos-pool-room-{POOL}.service --after-cursor='{cursor}'"
            ),
        );
        read.lines()
            .map(|line| {
                full_share(line)
                    .unwrap_or_else(|| panic!("not the watch's line of the pool's room:\n{read}"))
            })
            .collect()
    };
    // The watch's own limit (atomos-modules' `LOOK_LIMIT`), and how long its
    // last run, on the emptied pool, took of it: printed for the record of
    // the limit's derivation.
    let limit = start.read(
        "the room watch's limit and its last run's start and end",
        &format!(
            "systemctl show --property=TimeoutStartUSec,TimeoutStopUSec,\
             ExecMainStartTimestampMonotonic,ExecMainExitTimestampMonotonic \
             atomos-pool-room-{POOL}.service"
        ),
    );
    let at = |name: &str| -> u64 {
        limit
            .lines()
            .find_map(|line| {
                line.strip_prefix(name)?
                    .strip_prefix('=')?
                    .trim()
                    .parse()
                    .ok()
            })
            .unwrap_or_else(|| panic!("systemd said no {name}:\n{limit}"))
    };
    for bound in ["TimeoutStartUSec=30s", "TimeoutStopUSec=5s"] {
        assert!(
            limit.lines().any(|line| line.trim() == bound),
            "{bound}: {limit}"
        );
    }
    let took =
        at("ExecMainExitTimestampMonotonic").saturating_sub(at("ExecMainStartTimestampMonotonic"));
    println!("the room watch's last run took {took} microseconds of its 30 s");
    assert!(took < 30_000_000, "{limit}");
    let (warned, passed) = (said("warning"), said("info"));
    assert!(
        matches!(warned[..], [full] if full >= 90),
        "the watch did not warn once, of nine tenths or more, on the full pool: {warned:?}"
    );
    assert!(
        matches!(passed[..], [emptied] if emptied < 90),
        "the watch did not pass once, below nine tenths, on the emptied pool: {passed:?}"
    );
}

/// How full the pool's room watch said the pool is, in per cent, read by
/// the form of its two messages as the journal holds them, each its name
/// first (atomos-pools-model's `upkeep::watched`): below the share it warns
/// from, `[pool-room-read] the pool data is 42 % full` and nothing after;
/// at it or above, `[pool-full] the pool data is 95 % full: ` and what to
/// do (c6ab9ce66e4). `None` of every other line, and of one that goes on
/// otherwise.
fn full_share(line: &str) -> Option<u64> {
    let said = |message: &str| {
        line.strip_prefix(&format!("[{message}] the pool {POOL} is "))?
            .split_once(" % full")
    };
    let share = match (said(POOL_FULL.id), said(POOL_ROOM_READ.id)) {
        (Some((share, advice)), _)
            if advice
                .strip_prefix(": ")
                .is_some_and(|advice| !advice.is_empty()) =>
        {
            share
        }
        (_, Some((share, ""))) => share,
        _ => return None,
    };
    share.parse().ok()
}

/// The pool of `start` filled by hand until a write is refused, and
/// emptied: what both measures of a pool's room say of it full, printed for
/// the record (measurement 0203) -- `zpool list`'s share of its blocks
/// written, and the share of what its datasets may fill, which the room
/// watch reads (M19.49) and which a full pool reaches nine tenths of where
/// the former does not -- and what the catalogue's check of a pool's room,
/// which `atomos status` is to call, judges of the room as root reads it
/// and the watch reckons it, before, full and emptied; the room watch
/// failing on the pool full, saying how full, and passing once it is
/// emptied (REQ-OBSERVE-389, REQ-STORAGE-207).
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn filled_by_hand(start: &Start) {
    // The room as the watch reckons it (M19.83): the root's
    // `available`, and each dataset's `used`, the unwritten part of its
    // `refreservation`, its `reservation` and its `refreservation`, each on
    // a line of its own ([`watched_room`]).
    let room = format!(
        "{{ zfs get -Hp -o value available {POOL} | sed 's/^/AVAILABLE /'; \
         zfs list -Hp -r -t filesystem,volume -o name,used,usedbyrefreservation,reservation,\
         refreservation {POOL} | sed 's/^/HELD /'; }}"
    );
    // The room watch started now, by hand, as `when`: whether it failed,
    // and what it said, each on a line of its own.
    let watch = |when: &str| {
        format!(
            "cursor=$(journalctl --show-cursor -n 0 -q | sed -n 's/^-- cursor: //p'); \
             if systemctl start --job-mode=ignore-requirements atomos-pool-room-{POOL}.service; \
             then echo '{when} WATCH PASSED'; else echo '{when} WATCH FAILED'; fi; \
             journalctl --sync; journalctl --after-cursor=\"$cursor\" \
             -u atomos-pool-room-{POOL}.service -o cat --no-pager -q | sed 's/^/{when} WATCH SAID /'"
        )
    };
    let measured = start.read(
        "the pool's room, filled by hand: zpool list's capacity, its root dataset's room and \
         the room watch; and emptied",
        &format!(
            "{room} | sed 's/^/BEFORE ROOM /'; \
             f=/srv/.atomos-measured; dd if=/dev/urandom of=$f bs=1M 2>/dev/null; sync; \
             zpool list -Hp -o size,allocated,free,capacity {POOL}; \
             zfs get -Hp -o name,property,value used,available,reservation,refreservation \
             {POOL} {POOL}/atomos-journal {POOL}/atomos-keyring | sed 's/^/FULL /'; \
             {room} | sed 's/^/FULL ROOM /'; {}; \
             rm -f $f; sync; zpool wait -t free {POOL}; {room} | sed 's/^/AFTER ROOM /'; {}",
            watch("FULL"),
            watch("AFTER")
        ),
    );
    // The room as the watch reckons it, on the lines `prefix` begins.
    let room = |prefix: &str| watched_room(&measured, prefix);
    // How full the watch started as `when` said the pool was, in per cent,
    // by its line ([`full_share`]).
    let said_full = |when: &str| -> u64 {
        let prefix = format!("{when} WATCH SAID ");
        measured
            .lines()
            .find_map(|line| full_share(line.strip_prefix(&prefix)?))
            .unwrap_or_else(|| panic!("the watch {when} said not how full:\n{measured}"))
    };
    for line in measured.lines() {
        println!("{MEASURED} {line}");
    }
    let judged = |prefix: &str| {
        atomos_catalogue::runtime::evaluate::pool_room(POOL, Some(room(prefix))).verdict
    };
    for (when, prefix, verdict) in [
        ("before it was filled", "BEFORE ", Verdict::Fine),
        ("full", "FULL ", Verdict::Fault),
        ("emptied", "AFTER ", Verdict::Fine),
    ] {
        assert_eq!(
            judged(prefix),
            verdict,
            "the pool {when}, its room {:?}:\n{measured}",
            room(prefix)
        );
    }
    assert!(
        measured.lines().any(|line| line == "FULL WATCH FAILED") && said_full("FULL") >= 90,
        "the room watch did not fail on the pool full, saying it nine tenths full:\n{measured}"
    );
    assert!(
        measured.lines().any(|line| line == "AFTER WATCH PASSED") && said_full("AFTER") < 90,
        "the room watch did not pass on the pool emptied:\n{measured}"
    );
}

/// The room of the pool as its watch reckons it (M19.83), read of
/// `measured` on the lines `prefix` begins -- `BEFORE `, `FULL ` or
/// `AFTER ` -- as `(held, promised, available)`, the way
/// `atomos_zfs_model::state::Filled::of` reckons it: what the reservations
/// keep unwritten, each dataset's `usedbyrefreservation` and its
/// `reservation` beyond its `used`, the headroom's left out; what the
/// datasets hold, the root dataset's `used` less the headroom's
/// `refreservation` and less that, so that what no dataset lists -- a
/// receive's hidden clone, what a destroy still frees, the pool's own
/// metadata -- counts held; and the root dataset's `available`.
fn watched_room(measured: &str, prefix: &str) -> (u64, u64, u64) {
    let lines = |what: &str| {
        let at = format!("{prefix}ROOM {what} ");
        measured
            .lines()
            .filter_map(move |line| line.strip_prefix(&at).map(str::to_owned))
            .collect::<Vec<_>>()
    };
    let available = lines("AVAILABLE")
        .first()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or_else(|| panic!("zfs said no available of {POOL}:\n{measured}"));
    let headroom = format!("{POOL}/atomos-headroom");
    let bytes = |value: &str| value.parse::<u64>().expect("bytes");
    let (mut whole, mut kept, mut promised) = (None, 0, 0);
    for line in lines("HELD") {
        let [name, used, refreserved, reservation, refreservation] =
            line.split('\t').collect::<Vec<_>>()[..]
        else {
            panic!("zfs listed {line:?}:\n{measured}");
        };
        if name == POOL {
            whole = Some(bytes(used));
        }
        if name == headroom {
            kept = bytes(refreservation);
        } else {
            promised += bytes(refreserved) + bytes(reservation).saturating_sub(bytes(used));
        }
    }
    let beside = whole
        .unwrap_or_else(|| panic!("zfs listed no {POOL}:\n{measured}"))
        .saturating_sub(kept);
    let promised = promised.min(beside);
    (beside - promised, promised, available)
}

/// The machine of `start` powered off, as an operator would.
pub(crate) fn off(start: &mut Start) {
    start
        .machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
}

/// What `start` said and does with its second disk absent: the import's
/// own line at the error level, and the health check failing with the
/// pool's health and OpenZFS's status said at it, while `zpool status -x`
/// says the pool is degraded.
fn degraded(start: &Start) {
    let imported = start.read(
        "the import's lines at the error level",
        &format!(
            "journalctl --boot --no-pager --output=cat --priority=err..err \
             _SYSTEMD_UNIT=atomos-pool-import-{POOL}.service"
        ),
    );
    assert!(
        imported.contains(&format!(
            "the pool {POOL} is imported DEGRADED: a disk of it is missing or failing"
        )),
        "the import did not say at the error level that the pool is degraded:\n{imported}"
    );
    // Each claim of ABSENT failing for the reason OpenZFS gives, not for
    // another: the daemon's own line of it, and what was so when it asked.
    because_of_the_absent_member(start);
    // The check run once more, by hand, and `zpool status -x` right after:
    // the same state. Its lines read after the cursor taken before it, until
    // OpenZFS's status is among them -- journald reads a unit's stream after
    // the unit has ended.
    let checked = start.read(
        "the health check run, its lines at the error level, and zpool status -x",
        &format!(
            "unit=atomos-device-errors-{POOL}.service; \
             cursor=$(journalctl --quiet --show-cursor --lines=1 --output=cat | \
             sed -n 's/^-- cursor: //p'); \
             if systemctl start \"$unit\"; then echo 'RAN passed'; else echo 'RAN failed'; fi; \
             for i in $(seq 80); do \
               said=$(journalctl --quiet --no-pager --output=cat --priority=err..err \
               _SYSTEMD_UNIT=\"$unit\" --after-cursor=\"$cursor\"); \
               printf '%s\\n' \"$said\" | grep -q 'ZFS says ' && break; \
               sleep 0.25; done; \
             printf '%s\\n' \"$said\" | sed 's/^/LOGGED /'; \
             zpool status -x {POOL} | sed 's/^/STATUS /'"
        ),
    );
    assert!(
        checked.contains("RAN failed"),
        "the health check passed on a degraded pool:\n{checked}"
    );
    let with = |prefix: &str| -> Vec<&str> {
        checked
            .lines()
            .filter_map(|line| line.strip_prefix(prefix))
            .map(str::trim)
            .collect()
    };
    // The check's own lines, as atomos-pools says each, by its message's
    // name before its text (decision 0256).
    let (logged, status) = (with("LOGGED [pool-unhealthy] "), with("STATUS "));
    assert!(
        status.contains(&"state: DEGRADED"),
        "zpool does not say the pool is degraded:\n{checked}"
    );
    // The pool's health, and OpenZFS's status with the message of its
    // knowledge base, at the error level.
    assert!(
        logged.contains(&format!("the pool {POOL} is DEGRADED").as_str()),
        "the health check did not say the pool is degraded at the error level:\n{checked}"
    );
    assert!(
        logged
            .iter()
            .any(|line| line.starts_with("ZFS says ZPOOL_STATUS_")
                && line.contains(" explained as ZFS-")),
        "the health check did not say OpenZFS's status at the error level:\n{checked}"
    );
}

/// That the daemon of `start` failed each claim of [`ABSENT`] for the reason
/// OpenZFS gives, not for another: `storage:disks/data` as it counts the
/// disks listed by their paths (`-ge 2`, exit status 1, its command saying
/// nothing) while ZFS lists one disk by its path, online, and the other by
/// its GUID, unavailable -- not as `zpool list` refused, which says why; and
/// `storage:device_errors/data` as the health check's unit failed on a pool
/// it says is DEGRADED, at the error level -- not as it failed otherwise.
/// The daemon says each failed command whole, with what it complained of.
/// And that the trim held, saying the member it cannot write at the warning
/// level.
fn because_of_the_absent_member(start: &Start) {
    let failed = |id: &str| -> &str {
        start
            .said
            .transcript()
            .lines()
            .find_map(|line| {
                line.strip_prefix("TESTD failed ")
                    .and_then(|after| after.strip_prefix(id))
                    .filter(|rest| rest.starts_with(' '))
            })
            .unwrap_or_else(|| {
                panic!(
                    "the daemon did not fail {id}:\n{}",
                    tail(start.said.transcript())
                )
            })
    };
    let disks = failed(&format!("storage:disks/{POOL}"));
    assert!(
        disks.contains(&format!(
            "exited with exit status: 1; the command: sh -c test \"$(zpool list -H -v -P -o \
             name '{POOL}' | grep -c '^[[:space:]]*/dev/')\" -ge 2\t"
        )),
        "storage:disks/{POOL} failed otherwise than by its count of disks: {disks}"
    );
    // Each failed by its own run, as systemd's job model says it -- never
    // by systemd's start limit, which the daemon's asks again while the
    // machine settled once met (roadmap M19.47).
    let ran_and_failed = |service: &str| {
        format!(
            "{service} did not end well: its job ended failed, its result exit-code, its main \
             process's status 1"
        )
    };
    let errors = failed(&format!("storage:device_errors/{POOL}"));
    assert!(
        errors.contains(&ran_and_failed(&format!(
            "atomos-device-errors-{POOL}.service"
        ))),
        "storage:device_errors/{POOL} failed otherwise than by its check: {errors}"
    );
    // The trim, which the daemon ran for its claim, held: the disk ZFS can
    // write to trimmed, the absent one said at the warning level and left
    // to the health check -- never the whole trim refused for it.
    assert!(
        !start
            .said
            .transcript()
            .lines()
            .any(|line| line.starts_with(&format!("TESTD failed storage:trims/{POOL} "))),
        "the trim failed for a member it cannot write:\n{}",
        tail(start.said.transcript())
    );
    let left = start.read(
        "the trim's lines at the warning level so far",
        &format!(
            "journalctl --boot --no-pager --quiet --output=cat --priority=warning..warning \
             _SYSTEMD_UNIT=atomos-trim-{POOL}.service"
        ),
    );
    assert!(
        left.contains(&format!(
            "of the pool {POOL} is UNAVAIL and cannot be written to: left to the health check"
        )),
        "the trim did not say the member it cannot write:\n{left}"
    );
    let asked = start.read(
        "what ZFS lists of the pool's disks, and the check's lines at the error level so far",
        &format!(
            "zpool list -H -v -P -o name,health {POOL} | sed 's/^/LISTED /'; \
             journalctl --boot --no-pager --quiet --output=cat --priority=err..err \
             _SYSTEMD_UNIT=atomos-device-errors-{POOL}.service | sed 's/^/ASKED /'"
        ),
    );
    // The leaves: one disk by its path, online; one by its GUID, gone.
    let leaves: Vec<(bool, &str)> = asked
        .lines()
        .filter_map(|line| line.strip_prefix("LISTED "))
        .filter_map(|line| line.trim().split_once('\t'))
        .filter_map(|(name, health)| {
            if name.starts_with("/dev/") {
                Some((true, health))
            } else if !name.is_empty() && name.bytes().all(|byte| byte.is_ascii_digit()) {
                Some((false, health))
            } else {
                None
            }
        })
        .collect();
    assert_eq!(leaves, [(true, "ONLINE"), (false, "UNAVAIL")], "{asked}");
    assert!(
        asked
            .lines()
            .filter_map(|line| line.strip_prefix("ASKED [pool-unhealthy] "))
            .any(|line| line.trim() == format!("the pool {POOL} is DEGRADED")),
        "the check the daemon ran did not say the pool is DEGRADED:\n{asked}"
    );
}

/// What `start` says with its second disk back: resilvered, both its disks
/// online and no data lost -- any error counted on the disk that was absent,
/// which the import read stale and ZFS corrected from the other. Where
/// OpenZFS counted errors, the health check is red as the daemon asked it,
/// and stays so until the operator clears them (`zpool clear`, the action
/// OpenZFS names): the counts are evidence, which atomos never clears by
/// itself (the coordinator, 2026-12-22, on M19.46). Where it counted none,
/// nothing is cleared. Either way the health check then passes with
/// OpenZFS's word for it -- started by the operator at once, as the daemon
/// started it once in its round however often it asked the claim again
/// (roadmap M19.47), far from systemd's start limit.
fn healed(start: &Start) {
    let resilvered = start.read(
        "the member back, resilvered: the events, the pool, its health",
        &format!(
            "zpool wait -t resilver {POOL} && \
             zpool events | grep -c resilver_finish | sed 's/^/RESILVERS /'; \
             zpool status {POOL} | sed 's/^/BEFORE /'; \
             zpool status -x {POOL} | sed 's/^/HEALTH /'"
        ),
    );
    start.evidence("with its second disk back");
    assert!(
        resilvered.lines().any(|line| line
            .strip_prefix("RESILVERS ")
            .and_then(|count| count.parse::<u32>().ok())
            .is_some_and(|count| count > 0)),
        "zpool events says no resilver ended:\n{resilvered}"
    );
    let with = |prefix: &str| -> Vec<&str> {
        resilvered
            .lines()
            .filter_map(|line| line.strip_prefix(prefix))
            .collect()
    };
    let before: Vec<&str> = with("BEFORE ").into_iter().map(str::trim).collect();
    // Both disks online, by their paths, no data lost; whatever error
    // counts there are, the absent disk's alone.
    let device = |name: &str| {
        before
            .iter()
            .find_map(|line| {
                let mut words = line.split_whitespace();
                (words.next() == Some(name)).then(|| words.collect::<Vec<_>>())
            })
            .unwrap_or_else(|| panic!("{name} is not in the pool:\n{resilvered}"))
    };
    assert!(before.contains(&"state: ONLINE"), "{resilvered}");
    assert!(
        before.contains(&"errors: No known data errors"),
        "{resilvered}"
    );
    assert_eq!(device("vdb1"), ["ONLINE", "0", "0", "0"], "{resilvered}");
    let returned = device("vdc1");
    assert_eq!(returned.first(), Some(&"ONLINE"), "{resilvered}");
    let counted = returned
        .get(1..4)
        .is_some_and(|counts| counts != ["0", "0", "0"]);
    let healthy = format!("pool '{POOL}' is healthy");
    let health = with("HEALTH ");
    let clear = if counted {
        // Counted: OpenZFS says so, the daemon found the check red, and the
        // operator clears them.
        assert_ne!(health, [healthy.as_str()], "{resilvered}");
        assert!(
            health.iter().any(|line| line.contains("zpool clear")),
            "OpenZFS names no clear of the errors it counted:\n{resilvered}"
        );
        assert!(
            start.said.transcript().lines().any(
                |line| line.starts_with(&format!("TESTD failed storage:device_errors/{POOL} "))
            ),
            "the daemon did not find the health check red:\n{}",
            tail(start.said.transcript())
        );
        format!("zpool clear {POOL}; ")
    } else {
        // None counted: healthy as it came back, and nothing cleared.
        assert_eq!(health, [healthy.as_str()], "{resilvered}");
        String::new()
    };
    let checked = start.read(
        if counted {
            "the errors cleared by the operator, and the health check"
        } else {
            "the health check, nothing cleared"
        },
        &format!(
            "{clear}if systemctl start atomos-device-errors-{POOL}.service; \
             then echo 'RAN passed'; else echo 'RAN failed'; fi; \
             zpool status -x {POOL} | sed 's/^/STATUS /'"
        ),
    );
    assert!(
        checked.contains("RAN passed"),
        "the health check failed on a healed pool:\n{checked}"
    );
    let status: Vec<&str> = checked
        .lines()
        .filter_map(|line| line.strip_prefix("STATUS "))
        .collect();
    assert_eq!(status, [healthy.as_str()]);
}

#[cfg(test)]
mod tests {
    use super::{POOL, full_share, watched_room};

    /// Verifies: REQ-OBSERVE-389. Technique: decision-table (each message
    /// of the watch, with and without what goes after the share; another
    /// message, another pool). Oracle: the form atomos-pools-model's
    /// `upkeep::watched` writes its two messages in.
    ///
    /// The share is read by the message's form, not by where the line
    /// ends: the warning goes on with what to do, the passing line ends at
    /// the share, and a line of neither form is none.
    #[test]
    fn the_watch_s_share_is_read_by_its_message_s_form_not_its_line_s_end() {
        let advice = "deleting a file frees nothing a snapshot holds: destroy the oldest \
                      snapshots its backup already sent";
        for (line, share) in [
            (
                format!("[pool-full] the pool {POOL} is 95 % full: {advice}"),
                Some(95),
            ),
            (
                format!("[pool-room-read] the pool {POOL} is 42 % full"),
                Some(42),
            ),
            (format!("[pool-full] the pool {POOL} is 95 % full"), None),
            (
                format!("[pool-room-read] the pool {POOL} is 42 % full: {advice}"),
                None,
            ),
            (format!("[pool-healthy] the pool {POOL} is 42 % full"), None),
            (
                format!("[pool-full] the pool other is 95 % full: {advice}"),
                None,
            ),
        ] {
            assert_eq!(full_share(&line), share, "{line}");
        }
    }

    /// Verifies: REQ-STORAGE-207 and REQ-OBSERVE-389 (M19.83), the room
    /// the mirror's test judges the watch by. Technique: equivalence
    /// partitioning of what a pool's root counts -- the headroom's
    /// reservation, a dataset's unwritten `refreservation`, a `reservation`
    /// beyond what its dataset takes, and what no dataset lists. Oracle:
    /// `atomos_zfs_model::state::Filled::of`'s reckoning, worked by hand.
    ///
    /// What no dataset lists -- here 650 bytes of a receive's hidden
    /// clone -- is held, as the watch counts it; a reservation's unwritten
    /// part is neither held nor left; the headroom is in nothing.
    #[test]
    fn the_watch_s_room_holds_what_no_dataset_lists_and_no_reservation_s_unwritten_part() {
        let measured = [
            "FULL ROOM AVAILABLE 100".to_owned(),
            format!("FULL ROOM HELD {POOL}\t1000\t0\t0\t0"),
            format!("FULL ROOM HELD {POOL}/atomos-headroom\t50\t50\t0\t50"),
            format!("FULL ROOM HELD {POOL}/kept\t200\t150\t0\t200"),
            format!("FULL ROOM HELD {POOL}/below\t10\t0\t100\t0"),
            "BEFORE ROOM AVAILABLE 7".to_owned(),
        ]
        .join("\n");
        // 1000 less the headroom's 50 is 950; the reservations keep 150
        // and 90 of it unwritten; the other 710, the 650 no dataset lists
        // among them, is held. Another prefix's lines are not read.
        assert_eq!(watched_room(&measured, "FULL "), (710, 240, 100));
    }
}
