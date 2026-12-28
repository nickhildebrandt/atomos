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
//!    journal's error level; the health check fails with OpenZFS's own
//!    reason, at the error level; exactly the claims of a pool's health,
//!    disks and trim fail, each for OpenZFS's reason, and every other holds;
//! 3. **back** -- the member put back: ZFS resilvers it, both disks are
//!    online and no data is lost -- the import may read the returned disk's
//!    stale blocks and count checksum errors on it, each corrected from the
//!    other, which OpenZFS says until the operator clears them, as its
//!    action says, and only then: the counts are evidence, which atomos
//!    never clears by itself. Then the health check passes, and every
//!    claim, asked again, holds; then every place it writes to is filled,
//!    and every claim holds again once it is emptied.
//!
//! What each start said, and `zpool status -v`, `zpool events -v` and the
//! units' journals, are kept in its workspace (`evidence.txt`) as each is
//! read, before anything is asserted of it. And what OpenZFS printed --
//! `zpool status -x` of the pool healthy and degraded, and `zpool import` of
//! pools seen whole and with a member missing -- is written, last, into the
//! directory `ATOMOS_ZPOOL_RECORDINGS` names, where it names one:
//! atomos-modules' `tests/fixtures/zpool`, whose `make-fixtures.sh` runs this
//! scenario so, and whose host tests of the scripts run against them
//! ([`recordings`]).

use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_qemu::machine;
use atomos_testkit::qemu::{Machine, asked, card, failing, plain};
use atomos_testkit::timeout::Timeout;

use super::booted::{
    beside_its_own, every_claim_it_makes_about_itself, pool_disks, pool_listed, tail,
};
use super::building::{Starting, around, built_answering, enrolled_firmware, output, signing_keys};
use super::kept::{said_times, vault_secret, with_ssh_forwarded};
use super::pooled::as_root;
use super::vaulted::{PASSPHRASE, admitted};
use super::vm::{changed_in_its_project, root_logs_in};

/// The machine's file, below the crate.
const CONFIGURATION: &str = "data/machines/mirrored/mirrored.atomos.yaml";

/// The pool, as the machine names it.
const POOL: &str = "data";

/// The claims a pool started with a member of its mirror absent fails, each
/// with why, as OpenZFS specifies it: `zpool status -x` speaks of every pool
/// that is not healthy, a member it could not open at the import is named
/// by its GUID, never by a device's path, and `zpool trim` refuses a whole
/// pool for a member it cannot write.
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
    (
        "storage:trims/data",
        "zpool trim refuses the whole pool for a member listed by its GUID (`invalid device`); \
         trimming the disks it can write is the storage library's in Rust",
    ),
];

/// What starts each line of measurement 0203 the run prints: a full pool's
/// room as `zpool list` and as its root dataset say it.
pub(crate) const MEASURED: &str = "MEASURED 0203";

/// The variable that names the directory the texts OpenZFS printed are
/// written into, where it is set ([`recordings`]).
const RECORDINGS: &str = "ATOMOS_ZPOOL_RECORDINGS";

/// What a start said, and what it left to read: the console, and what root
/// read on the machine.
pub(crate) struct Start {
    pub(crate) machine: Machine,
    pub(crate) port: u16,
    pub(crate) root: PathBuf,
    pub(crate) said: String,
    workspace: PathBuf,
}

impl Start {
    /// What `script` says, run by root on the machine -- kept in the
    /// start's evidence under `title`.
    fn read(&self, title: &str, script: &str) -> String {
        let said = as_root(self.port, &self.root, script);
        self.kept(title, &said);
        said
    }

    /// `text` added to the start's evidence under `title`.
    fn kept(&self, title: &str, text: &str) {
        use std::io::Write as _;
        let mut evidence = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.workspace.join("evidence.txt"))
            .expect("the evidence, writable");
        writeln!(evidence, "===== {title}\n{text}").expect("the evidence, written");
    }

    /// Everything the pool and its units say of themselves now, kept.
    fn evidence(&self, when: &str) {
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

/// The machine in `at` started from `disk` with `members` beside it,
/// in a workspace of its own called `name`, `failing` handed to its daemon:
/// typed its own passphrase, `own`, on its own serial line once the agent
/// there asks; every claim answered once; root logged in.
pub(crate) fn started(
    (at, disk, own): (&Path, &Path, &str),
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
                memory: machine::mebibytes(2048),
                disks: beside_its_own(disk, members),
                cards: vec![card("52:54:00:00:04:07", Some(0x10), network)],
                credentials: failing(failing_here).into_iter().collect(),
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
    let said = plain(&machine.until(&["TESTD summary"], Timeout::Boot.duration()));
    let root = at.join("keys/ssh-root");
    root_logs_in(&machine, port, &root);
    let start = Start {
        machine,
        port,
        root,
        said,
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
/// disk laid around its UKI, its pool's two members, and its own
/// passphrase, which its vault opens by.
pub(crate) struct MirrorLaid {
    pub(crate) disk: PathBuf,
    pub(crate) members: Vec<PathBuf>,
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
    let own = vault_secret(at, "passphrase_mirrored");
    let members = pool_disks(at, POOL, 2);
    let disk = at.join("mirrored.qcow2");
    around(
        &disk,
        &uki,
        pool_listed(POOL, 2).as_bytes(),
        Starting::Built(&output(at, "efi")),
    );
    MirrorLaid { disk, members, own }
}

/// The machine built in `at` on a mirror of two disks, and started
/// whole, with its second disk absent, and with it back, as the module says.
///
/// # Panics
///
/// Where any of that is not so, naming what was found.
pub(crate) fn a_mirror_absent_a_member_and_back(at: &Path) {
    let MirrorLaid { disk, members, own } = mirror_laid(at);
    let machine = (at, disk.as_path(), own.as_str());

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
    let mut recorded = vec![(
        "zpool-import.txt",
        whole.read("zpool import of pools on files", LISTINGS),
    )];
    off(&mut whole);

    let absent_ids: Vec<&str> = ABSENT.iter().map(|(id, _)| *id).collect();
    let mut absent = started(machine, &members[..1], "absent", &absent_ids);
    absent.evidence("started without its second disk");
    recorded.push(("zpool-status-x-degraded.txt", degraded(&absent)));
    every_claim_it_makes_about_itself(&absent.said, ABSENT, 20);
    off(&mut absent);

    let mut back = started(machine, &members, "back", &[]);
    recorded.push(("zpool-status-x-healthy.txt", healed(&back)));
    let healthy = plain(&back.machine.ask_again(Timeout::Scenario.duration()));
    back.kept("every claim asked again once it was resilvered", &healthy);
    every_claim_it_makes_about_itself(&healthy, &[], 20);
    filled_by_hand(&back);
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
    filled_through_its_own(&mut back);
    let again = plain(&back.machine.ask_again(Timeout::Scenario.duration()));
    back.kept("every claim asked again after it was emptied", &again);
    every_claim_it_makes_about_itself(&again, &[], 20);
    off(&mut back);

    // Last, once every assertion of the run held.
    recordings(&recorded);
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

/// The pool of `start` filled by hand until a write is refused, and
/// emptied: what both measures of a pool's room say of it full, printed for
/// the record (measurement 0203) -- `zpool list`'s share of its blocks
/// written, which the room watch reads, and the share of what its datasets
/// may fill, which a full pool reaches nine tenths of where the former does
/// not: what the storage library's watch in Rust is to read.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn filled_by_hand(start: &Start) {
    let measured = start.read(
        "the pool filled by hand: zpool list's capacity, and its root dataset's room",
        &format!(
            "f=/srv/.atomos-measured; dd if=/dev/urandom of=$f bs=1M 2>/dev/null; sync; \
             zpool list -Hp -o size,allocated,free,capacity {POOL}; \
             zfs get -Hp -o name,property,value used,available,reservation,refreservation \
             {POOL} {POOL}/atomos-journal {POOL}/atomos-keyring; rm -f $f; sync"
        ),
    );
    let room = |property: &str| -> u64 {
        measured
            .lines()
            .find_map(|line| match line.split('\t').collect::<Vec<_>>()[..] {
                [POOL, named, value] if named == property => value.parse().ok(),
                _ => None,
            })
            .unwrap_or_else(|| panic!("zfs said no {property} of {POOL}:\n{measured}"))
    };
    for line in measured.lines() {
        println!("{MEASURED} {line}");
    }
    let (used, available) = (room("used"), room("available"));
    assert!(
        used * 100 / (used + available) >= 90,
        "the pool full is not nine tenths full of the room its datasets may fill:\n{measured}"
    );
}

/// The machine of `start` powered off, as an operator would.
fn off(start: &mut Start) {
    start
        .machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
}

/// What `start` said and does with its second disk absent: the import's
/// own line at the error level, and the health check failing with
/// `zpool status -x`'s every line at it. What `zpool status -x` printed.
fn degraded(start: &Start) -> String {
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
    // there are as many as OpenZFS printed -- journald reads a unit's stream
    // after the unit has ended.
    let checked = start.read(
        "the health check run, its lines at the error level, and zpool status -x",
        &format!(
            "unit=atomos-device-errors-{POOL}.service; \
             cursor=$(journalctl --quiet --show-cursor --lines=1 --output=cat | \
             sed -n 's/^-- cursor: //p'); \
             if systemctl start \"$unit\"; then echo 'RAN passed'; else echo 'RAN failed'; fi; \
             status=$(zpool status -x {POOL}); \
             want=$(printf '%s\\n' \"$status\" | grep -c .); \
             for i in $(seq 80); do \
               said=$(journalctl --quiet --no-pager --output=cat --priority=err..err \
               _SYSTEMD_UNIT=\"$unit\" --after-cursor=\"$cursor\"); \
               [ \"$(printf '%s\\n' \"$said\" | grep -c .)\" -ge \"$want\" ] && break; \
               sleep 0.25; done; \
             printf '%s\\n' \"$said\" | sed 's/^/LOGGED /'; \
             printf '%s\\n' \"$status\" | sed 's/^/STATUS /'"
        ),
    );
    assert!(
        checked.contains("RAN failed"),
        "the health check passed on a degraded pool:\n{checked}"
    );
    let with = |prefix: &str| -> Vec<String> {
        checked
            .lines()
            .filter_map(|line| line.strip_prefix(prefix))
            .map(str::to_owned)
            .collect()
    };
    let (logged, status) = (with("LOGGED "), with("STATUS "));
    assert!(
        status.iter().any(|line| line.trim() == "state: DEGRADED"),
        "zpool does not say the pool is degraded:\n{checked}"
    );
    // Every line OpenZFS said of the pool -- the blank ones aside, which
    // the journal does not keep -- at the error level, in its order.
    let said: Vec<&String> = status.iter().filter(|line| !line.is_empty()).collect();
    let kept: Vec<&String> = logged.iter().filter(|line| !line.is_empty()).collect();
    assert_eq!(
        kept, said,
        "the health check did not say zpool's own reason at the error level"
    );
    status.join("\n")
}

/// That the daemon of `start` failed each claim of [`ABSENT`] for the reason
/// OpenZFS gives, not for another: `storage:disks/data` as it counts the
/// disks listed by their paths (`-ge 2`, exit status 1) while ZFS lists one
/// disk by its path, online, and the other by its GUID, unavailable -- not
/// as `zpool list` refused; `storage:device_errors/data` as the health
/// check failed on a pool OpenZFS says is DEGRADED, every line of which the
/// check's run for the daemon said at the error level -- not as it failed
/// otherwise; and `storage:trims/data` as its trim failed with OpenZFS's
/// `invalid device` for the member it lists by its GUID.
fn because_of_the_absent_member(start: &Start) {
    let failed = |id: &str| -> &str {
        start
            .said
            .lines()
            .find_map(|line| {
                line.split_once("TESTD failed ")
                    .and_then(|(_, after)| after.strip_prefix(id))
                    .filter(|rest| rest.starts_with(' '))
            })
            .unwrap_or_else(|| panic!("the daemon did not fail {id}:\n{}", tail(&start.said)))
    };
    let disks = failed(&format!("storage:disks/{POOL}"));
    assert!(
        disks.contains("grep -c '^[[:space:]]*/dev/')\" -ge 2 exited with exit status: 1"),
        "storage:disks/{POOL} failed otherwise than by its count of disks: {disks}"
    );
    let errors = failed(&format!("storage:device_errors/{POOL}"));
    assert!(
        errors.contains(&format!(
            "systemctl start 'atomos-device-errors-{POOL}.service' exited"
        )),
        "storage:device_errors/{POOL} failed otherwise than by its check: {errors}"
    );
    // The trim, as OpenZFS refuses it: the whole pool, for the member it
    // lists by its GUID and cannot write.
    let trims = failed(&format!("storage:trims/{POOL}"));
    assert!(
        trims.contains(&format!(
            "systemctl start 'atomos-trim-{POOL}.service' exited"
        )),
        "storage:trims/{POOL} failed otherwise than by its trim: {trims}"
    );
    let refused = start.read(
        "the trim's lines at the error level so far",
        &format!(
            "journalctl --boot --no-pager --quiet --output=cat --priority=err..err \
             _SYSTEMD_UNIT=atomos-trim-{POOL}.service"
        ),
    );
    assert!(
        refused.contains("invalid device"),
        "the trim did not fail as OpenZFS refuses a member it cannot write:\n{refused}"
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
            .filter_map(|line| line.strip_prefix("ASKED "))
            .any(|line| line.trim() == "state: DEGRADED"),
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
/// OpenZFS's word for it. What `zpool status -x` printed then.
///
/// Where errors were counted the check's unit is cleared of its failures as
/// well (`systemctl reset-failed`): the daemon, asking the claim of it while
/// they were, started it more often in ten seconds than systemd starts a
/// unit (`StartLimitBurst=`), which refuses the next start until the ten
/// seconds are past (the scenario's sixth run). A workaround, reported, that
/// roadmap M19.47 ends: the daemon spacing its asks by the unit's limit.
fn healed(start: &Start) -> String {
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
            start
                .said
                .contains(&format!("TESTD failed storage:device_errors/{POOL} ")),
            "the daemon did not find the health check red:\n{}",
            tail(&start.said)
        );
        format!("zpool clear {POOL}; systemctl reset-failed atomos-device-errors-{POOL}.service; ")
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
    status.join("\n")
}

/// A pool on files of the machine's memory, a mirror of two, and a pool of
/// one beside it, each exported: `zpool import` of all three files, and of
/// the two left once the mirror's second is gone -- the listing the import
/// unit reads, of a pool seen whole and seen with a member missing. Both
/// destroyed after, and their files gone.
const LISTINGS: &str = "d=$(mktemp -d /run/atomos-listing.XXXXXX) && \
    trap 'zpool destroy -f atomos-listing 2>/dev/null; zpool destroy -f atomos-other 2>/dev/null; \
    rm -rf \"$d\"' EXIT && \
    truncate -s 128M \"$d/one\" \"$d/two\" \"$d/three\" && \
    zpool create -o cachefile=none -m none atomos-listing mirror \"$d/one\" \"$d/two\" && \
    zpool create -o cachefile=none -m none atomos-other \"$d/three\" && \
    zpool export atomos-listing && zpool export atomos-other && \
    echo '== seen whole' && zpool import -d \"$d/one\" -d \"$d/two\" -d \"$d/three\" && \
    rm \"$d/two\" && \
    echo '== seen with a member missing' && zpool import -d \"$d/one\" -d \"$d/three\" && \
    zpool import -o cachefile=none -d \"$d/one\" atomos-listing && \
    zpool import -o cachefile=none -d \"$d/three\" atomos-other";

/// Each of `recorded`, what OpenZFS printed in this run, written as its
/// name says into the directory [`RECORDINGS`] names, where it names one
/// (`make-fixtures.sh` of atomos-modules' `tests/fixtures/zpool`): the
/// texts the host tests of the scripts run against, all of one run.
fn recordings(recorded: &[(&str, String)]) {
    let Some(directory) = std::env::var_os(RECORDINGS) else {
        return;
    };
    for (name, text) in recorded {
        let path = Path::new(&directory).join(name);
        std::fs::write(&path, format!("{}\n", text.trim_end()))
            .unwrap_or_else(|why| panic!("{}: {why}", path.display()));
    }
}
