// SPDX-License-Identifier: Apache-2.0

//! A RAIDZ's lives on a running machine (decision 0054, Q-509, roadmap
//! M0.358): the mirror's machine (`data/machines/mirrored`) given four disks,
//! which the table lays out as one RAIDZ2, started from one boot disk and
//! the same four members:
//!
//! 0. **short** -- its first start with its fourth disk absent, stopped --
//!    Ctrl-Alt-Del, which its test image alone lays back (every image masks
//!    it, D-20261229-2358-3; the power button is not heard before logind
//!    runs) -- once the creation says it waits for it: the creation
//!    refuses nothing and ends one of two ways, each checked -- with
//!    nothing written, said at the info level, where systemd waits for it;
//!    or killed by systemd's `SIGKILL` right after its `SIGTERM`, where
//!    Debian's 257 took it for none of its children (roadmap M24.79), as a
//!    power lost cuts it --; started again so, the creation finds nothing
//!    written, says that it waits for the disk, and refuses the pool, said
//!    at the journal's error level -- read at the console: the device
//!    vault's dataset not mounted, it is refused as not open and the SSH
//!    server held (D-20261225-0413-3);
//! 1. **whole** -- the pool created on all four as one RAIDZ2, as `zpool
//!    list` lists it, of blocks of the 8 KiB each disk says it writes whole
//!    (`ashift` 13), and every claim holds, its alignment's among them;
//! 2. **absent** -- two disks left out, the most it survives: imported
//!    without them, never forced, said at the error level, exactly the
//!    claims of a pool's health and disks failing; then, the pool let go
//!    while it runs, the import asked again with its wait refused by the
//!    kernel fails at once, saying so;
//! 3. **gone** -- every disk left out: the import waits for them and refuses
//!    the pool once it has not been seen for a minute, said at the error
//!    level and read at the console, the SSH server held as in **short**;
//! 4. **back** -- every disk back: ZFS resilvers the two, every disk online,
//!    the health check passes once the operator cleared what OpenZFS
//!    counted, and every claim holds.
//!
//! What each start said, and `zpool status -v`, `zpool events -v` and the
//! units' journals, are kept in its workspace (`evidence.txt`) as each is
//! read, before anything is asserted of it.

use std::path::Path;

use atomos_testkit::qemu::plain;
use atomos_testkit::timeout::Timeout;

use super::booted::{every_claim_it_makes_about_itself, pool_disks, pool_listed, tail};
use super::building::{Starting, around, built_answering, fitted_for_a_test, output, signing_keys};
use super::ctrl_alt_del::{CHORD_LAID_BACK, the_chord_laid_back};
use super::kept::machine_own;
use super::mirrored::{
    ABSENT, CONFIGURATION, POOL, Start, off, started, started_off_its_pool, stopped_once_it_says,
};
use super::pooled::held::its_pool_let_go;
use super::pooled::{AT_ERROR_LEVEL, refusing};
use super::stop_ends::UnitStop;
use super::vaulted::{PASSPHRASE, admitted};
use super::vm::changed_in_its_project;

/// How many disks the pool has: one RAIDZ2 by the table.
const MEMBERS: u32 = 4;

/// What each member says it writes whole: 8 KiB, an SSD's page, over
/// sectors of 512 bytes -- so that the pool is made of blocks of 8 KiB
/// (`ashift` 13), not the 4 KiB every pool has at the least.
const PHYSICAL: u32 = 8 << 10;

/// The pool's leaves as `zpool list -v` lists them, each line prefixed
/// `LISTED `, by a script read on the machine.
const LEAVES: &str = "zpool list -H -v -P -o name,health data | sed 's/^/LISTED /'";

/// The leaves of what [`LEAVES`] printed: each by its path and its health,
/// or by its GUID -- a member the import did not find -- and its health.
fn leaves(listed: &str) -> Vec<(bool, &str)> {
    listed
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
        .collect()
}

/// Whether `start`'s console said a line holding `text` at the journal's
/// error level ([`AT_ERROR_LEVEL`]): a start that holds the SSH server is
/// read there alone.
fn said_at_the_error_level(start: &Start, text: &str) -> bool {
    start
        .console
        .lines()
        .any(|line| line.contains(AT_ERROR_LEVEL) && plain(line).contains(text))
}

/// What the unit `unit` of `start` said at the journal's level `level` at
/// this boot.
fn journal_of(start: &Start, unit: &str, level: &str) -> String {
    start.read(
        &format!("{unit}'s lines at the level {level}"),
        &format!(
            "journalctl --boot --no-pager --quiet --output=cat --priority={level}..{level} \
             _SYSTEMD_UNIT={unit}"
        ),
    )
}

/// What the creation says as it waits for the fourth disk: naming the
/// disk to put in.
fn waits() -> String {
    format!(
        "the pool {POOL} waits for its member {MEMBERS}, which is on no disk this machine has \
         yet: put in the disk marked {POOL}:{MEMBERS}"
    )
}

/// The machine `machine` started with `members`, its fourth disk absent,
/// and stopped -- Ctrl-Alt-Del -- once the creation says it waits for the
/// disk ([`stopped_once_it_says`]): to the reboot, the creation refused
/// nothing and ended one of its two ways. Where systemd waits for it, it
/// takes the stop and says it ended with nothing written. Where Debian's
/// systemd 257 took the creation, the first process of a PID namespace of
/// its own, for none of its children (`Supervising process ... which is
/// not our child`), it sends `SIGKILL` right after `SIGTERM` to a program
/// alone in its unit (roadmap M24.79): the creation is killed where it
/// waits, as a power lost cuts it, and says nothing -- systemd's console
/// names the kill and then the unit's end ([`UnitStop::ended`]). Either way
/// the next start finds nothing written ([`short_of_a_disk`]) and the
/// start with every disk creates the pool ([`created_whole`]).
fn stopped_while_it_waits(
    machine: (&Path, &Path, (&str, &str), u32),
    members: &[std::path::PathBuf],
) {
    let stopped = stopped_once_it_says(
        machine,
        members,
        "stopped",
        &format!("[pool-create-waiting] {}", waits()),
    );
    let stopped = stopped.as_str();
    // Said, or killed and gone: either end, each checked whole.
    UnitStop::of(
        &format!("atomos-pool-create-{POOL}.service"),
        "atomos-pools",
        stopped,
    )
    .ended(Some(&format!(
        "[pool-create-stopped] the pool {POOL} is not created yet: the unit was stopped \
         while a member was waited for, nothing is written, and the next start creates it"
    )));
    assert!(
        !stopped.contains(&format!(
            " of the pool {POOL} is on no disk this machine has"
        )),
        "the creation stopped while it waits refused the pool:\n{}",
        tail(stopped)
    );
}

/// The creation of `start`, whose fourth disk is absent: said to wait for
/// it, naming the disk to put in, and refused once it waited, at the error
/// level -- read at the console, as the start holds the SSH server.
fn short_of_a_disk(start: &Start) {
    assert!(
        start.said.contains(&waits()),
        "the creation did not say the member it waits for:\n{}",
        tail(&start.said)
    );
    assert!(
        said_at_the_error_level(
            start,
            &format!(" of the pool {POOL} is on no disk this machine has")
        ),
        "the creation did not refuse the pool its fourth disk is missing from:\n{}",
        tail(&start.said)
    );
}

/// The creation of `start`, every disk there: one RAIDZ2 of the four, as
/// `zpool list` lists it, of blocks of the 8 KiB each disk says it writes
/// whole, which the claim of its alignment holds it to.
fn created_whole(start: &Start) {
    start.evidence("created");
    assert!(
        start
            .said
            .contains(&format!("creating the pool {POOL} on raidz2 ")),
        "the pool was not created as one RAIDZ2 of its disks:\n{}",
        tail(&start.said)
    );
    let laid = start.read("the pool's layout as zpool lists it", LEAVES);
    assert!(
        laid.lines().any(|line| line
            .strip_prefix("LISTED ")
            .is_some_and(|listed| listed.trim_start().starts_with("raidz2-0\t"))),
        "zpool lists no RAIDZ2:\n{laid}"
    );
    assert_eq!(leaves(&laid), [(true, "ONLINE"); 4], "{laid}");
    // Of blocks of its disks' 8 KiB, which the claim of its alignment
    // holds it to.
    let shift = start.read(
        "the RAIDZ's block shift",
        &format!("zpool get -H -p -o value ashift {POOL} raidz2-0 | sed 's/^/ASHIFT /'"),
    );
    assert!(shift.contains("ASHIFT 13\n"), "{shift}");
    assert!(
        start
            .said
            .transcript()
            .lines()
            .any(|line| line.starts_with(&format!("TESTD ok storage:aligned/{POOL} "))),
        "the claim of the pool's alignment did not hold:\n{}",
        tail(&start.said)
    );
}

/// The machine of four disks built in `at`, its boot disk laid out around
/// its test image -- made with the chord laid back, which its first start
/// is stopped by ([`stopped_while_it_waits`]) -- beside its four members:
/// the boot disk, the members, and its vault and its own passphrase.
///
/// # Panics
///
/// Where it is not built.
fn its_disk_laid(
    at: &Path,
) -> (
    std::path::PathBuf,
    Vec<std::path::PathBuf>,
    (String, String),
) {
    let configuration = changed_in_its_project(at, CONFIGURATION, |fixture| {
        fixture.replace("    disks: 2\n", &format!("    disks: {MEMBERS}\n"))
    });
    admitted(at.as_os_str());
    signing_keys(&at.join("keys"));
    built_answering(
        at,
        &configuration.display().to_string(),
        (true, None),
        &[PASSPHRASE],
    );
    let uki = fitted_for_a_test(
        at,
        &configuration,
        &std::fs::read(output(at, "efi")).expect("the UKI the build wrote"),
        &the_chord_laid_back(),
    );
    let (vault, own) = machine_own(at, "mirrored");
    let members = pool_disks(at, POOL, MEMBERS);
    let disk = at.join("raidz.qcow2");
    around(
        &disk,
        &uki,
        pool_listed(POOL, MEMBERS).as_bytes(),
        Starting::Built(&output(at, "efi")),
    );
    (disk, members, (vault, own))
}

/// The machine built in `at` on one RAIDZ2 of four disks, started as the
/// module says.
///
/// # Panics
///
/// Where any of that is not so, naming what was found.
pub(crate) fn a_raidz_short_absent_gone_and_back(at: &Path) {
    let (disk, members, (vault, own)) = its_disk_laid(at);
    let machine = (at, disk.as_path(), (vault.as_str(), own.as_str()), PHYSICAL);

    stopped_while_it_waits(machine, &members[..3]);

    let mut short = started_off_its_pool(machine, &members[..3], "short", &[]);
    short_of_a_disk(&short);
    off(&mut short);

    let mut whole = started(machine, &members, "whole", &[]);
    created_whole(&whole);
    every_claim_it_makes_about_itself(&whole.said, &[CHORD_LAID_BACK], 20);
    off(&mut whole);

    let absent_ids: Vec<&str> = ABSENT.iter().map(|(id, _)| *id).collect();
    let mut absent = started(machine, &members[..2], "absent", &absent_ids);
    absent.evidence("started without two disks");
    let import = format!("atomos-pool-import-{POOL}.service");
    let imported = journal_of(&absent, &import, "err");
    assert!(
        imported.contains(&format!(
            "the pool {POOL} is imported DEGRADED: a disk of it is missing or failing"
        )),
        "the import did not say at the error level that the pool is degraded:\n{imported}"
    );
    let listed = absent.read("the pool's leaves, two absent", LEAVES);
    assert_eq!(
        leaves(&listed),
        [
            (true, "ONLINE"),
            (true, "ONLINE"),
            (false, "UNAVAIL"),
            (false, "UNAVAIL")
        ],
        "{listed}"
    );
    let excused: Vec<(&str, &str)> = ABSENT.iter().copied().chain([CHORD_LAID_BACK]).collect();
    every_claim_it_makes_about_itself(&absent.said, &excused, 20);
    // The pool let go while the machine runs, as at a start without it: the
    // import asked again, its wait for the disks not there refused by the
    // kernel as it asks (`ppoll`, `ENOMEM`), fails at once, said so.
    its_pool_let_go(absent.port, &absent.root);
    let (lay, take) = refusing(&import, "ppoll", "ENOMEM");
    let (failed, unwatched) = absent.started_between(
        "the import whose wait the kernel refuses",
        (&lay, &take),
        &import,
    );
    assert!(
        failed
            && unwatched.lines().any(|line| {
                line.contains("the watch over the disks in /dev failed (")
                    && line.contains("Cannot allocate memory")
            }),
        "the import's wait refused was not said:\n{unwatched}"
    );
    off(&mut absent);

    let mut gone = started_off_its_pool(machine, &[], "gone", &[]);
    assert!(
        said_at_the_error_level(
            &gone,
            "is on no disk this machine has: nothing kept on it is mounted, and it is never \
             created again"
        ) && gone.said.contains(&format!("the pool {POOL}, ")),
        "the pool none of whose disks is there was not refused:\n{}",
        tail(&gone.said)
    );
    off(&mut gone);

    let mut back = started(machine, &members, "back", &[]);
    let resilvered = back.read(
        "every disk back, resilvered, cleared by the operator, and the health check",
        &format!(
            "zpool wait -t resilver {POOL} && zpool clear {POOL} && \
             systemctl reset-failed atomos-device-errors-{POOL}.service; \
             if systemctl start atomos-device-errors-{POOL}.service; then echo 'RAN passed'; \
             else echo 'RAN failed'; fi; zpool status -x {POOL} | sed 's/^/STATUS /'; {LEAVES}"
        ),
    );
    back.evidence("with every disk back");
    assert!(
        resilvered.contains("RAN passed")
            && resilvered.contains(&format!("STATUS pool '{POOL}' is healthy")),
        "the pool back whole is not healthy:\n{resilvered}"
    );
    assert_eq!(leaves(&resilvered), [(true, "ONLINE"); 4], "{resilvered}");
    let healthy = back.machine.ask_again(Timeout::Scenario.duration());
    back.kept("every claim asked again once it was resilvered", &healthy);
    every_claim_it_makes_about_itself(&healthy, &[CHORD_LAID_BACK], 20);
    off(&mut back);
}
