// SPDX-License-Identifier: Apache-2.0

//! A pool's failure states on a running machine (decision 0054, Q-296,
//! Q-265, Q-230): a mirror of two disks started with one of them absent,
//! then with it back, and then filled.
//!
//! The machine installed on a mirror of two disks
//! (`data/machines/mirrored`), its vault opened by a passphrase typed at its
//! console, is started three times from one boot disk and the same two
//! members:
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
//!    claim, asked again, holds; then every place it writes to is filled,
//!    and every claim holds again once it is emptied.
//!
//! What each start said, and `zpool status -v`, `zpool events -v` and the
//! units' journals, are kept in its workspace (`evidence.txt`) as each is
//! read, before anything is asserted of it.

use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_qemu::machine;
use atomos_testkit::qemu::{Machine, asked, card, failing, plain};
use atomos_testkit::timeout::Timeout;

use super::booted::{
    beside_its_own, every_claim_it_makes_about_itself, pool_disks, pool_listed, reported_at, tail,
};
use super::building::{
    Starting, around, built_answering, enrolled_firmware, output, setup_credential, signing_keys,
};
use super::kept::{vault_secret, with_ssh_forwarded};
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

/// What a start said, and what it left to read: the console, what its
/// daemon answered on its own line, and what root read on the machine --
/// of this scenario's starts, and of the self-test scenario's on the same
/// machine ([`super::self_tested`]).
pub(crate) struct Start {
    /// The machine, running.
    pub(crate) machine: Machine,
    /// The host's port its SSH is forwarded from.
    pub(crate) port: u16,
    /// Root's key.
    pub(crate) root: PathBuf,
    /// What its console said, to the daemon's first summary.
    pub(crate) said: String,
    /// What its daemon answered on its own line, to its first summary.
    pub(crate) answered: atomos_testkit::qemu::Answered,
    /// Its workspace, where its evidence is kept.
    pub(crate) workspace: PathBuf,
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

/// The machine in `at` started from `disk` with `members` beside it, each
/// saying it writes `physical` bytes whole ([`beside_its_own`]), in a
/// workspace of its own called `name`, and stopped -- Ctrl-Alt-Del at its
/// console, the reboot it asks for -- once its console says `said`: what
/// the console said to the reboot, which is done; the machine then let go.
/// The stop comes among the boot's units, which Debian's systemd 257 waits
/// for as its own children (roadmap M24.79).
///
/// # Panics
///
/// Where its console never says `said`, or the reboot is not done.
pub(crate) fn stopped_once_it_says(
    (at, disk, own, physical): (&Path, &Path, &str, u32),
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
                memory: machine::mebibytes(2048),
                disks: beside_its_own(disk, (members, physical)),
                cards: vec![card("52:54:00:00:04:07", Some(0x10), network)],
                // The image's key, which the stand-in for atomos Setup
                // installs its vault with where this start is the disk's
                // first (D-20261224-0120).
                credentials: vec![setup_credential(at, own)],
                ports: vec![asked(&workspace)],
                ..atomos_testkit::qemu::described(&workspace)
            },
        )
    });
    let heard = plain(&machine.until(&[said], Timeout::Boot));
    assert!(
        heard.contains(said),
        "{name}: its console never said {said:?}:\n{}",
        tail(&heard)
    );
    machine
        .press_together(&["ctrl", "alt", "delete"])
        .unwrap_or_else(|why| panic!("{name}: Ctrl-Alt-Del: {why}"));
    let console = plain(&machine.until(&[RESTARTING], Timeout::Boot));
    let Some((stopped, _)) = console.split_once(RESTARTING) else {
        panic!("{name}: the reboot asked was not done:\n{}", tail(&console));
    };
    stopped.to_owned()
}

/// The disks of a virtual machine started from `disk` with `members`
/// beside it, each of `physical` bytes a block, for [`started`].
pub(crate) fn virtually_on(
    disk: &Path,
    (members, physical): (&[PathBuf], u32),
) -> (Vec<machine::Disk>, machine::Identity) {
    (
        beside_its_own(disk, (members, physical)),
        machine::Identity::Virtual,
    )
}

/// The machine in `at` started with `disks` -- the one it starts from
/// first -- as `identity`, in a workspace of its own called `name`,
/// `failing_here` handed to its daemon: typed its own passphrase, `own`, at
/// its console once it asks; every claim answered once; root logged in.
pub(crate) fn started(
    (at, own): (&Path, &str),
    (disks, identity): (Vec<machine::Disk>, machine::Identity),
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
                identity: identity.clone(),
                disks: disks.clone(),
                cards: vec![card("52:54:00:00:04:07", Some(0x10), network)],
                // Nothing that opens its vault, which it asks for: the
                // image's key alone, which the stand-in for atomos Setup
                // installs its vault with at the disk's first start
                // (D-20261224-0120).
                credentials: std::iter::once(setup_credential(at, own))
                    .chain(failing(failing_here))
                    .collect(),
                ports: vec![asked(&workspace)],
                ..atomos_testkit::qemu::described(&workspace)
            },
        )
    });
    // Typed once the console's password agent reads: it lets go of what
    // was typed before it began.
    let asking = "Starting password query on /dev/ttyS0";
    if let Err(unheard) = machine.try_until_said(asking, 1, Timeout::Boot) {
        panic!(
            "{name}: it did not ask for its passphrase: {}",
            unheard.told(&format!("{asking:?}"))
        );
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "the agent asks before it reads the console, and no line says it reads: the passphrase is typed a second after the question"
    )]
    std::thread::sleep(Duration::from_secs(1));
    machine.type_line(own);
    let answered = reported_at(&machine, 0, Timeout::Boot);
    let said = plain(&machine.said());
    let root = at.join("keys/ssh-root");
    root_logs_in(&machine, port, &root);
    let start = Start {
        machine,
        port,
        root,
        said,
        answered,
        workspace,
    };
    start.kept("the console, to the daemon's first summary", &start.said);
    start.kept(
        "the daemon's answers, to its first summary",
        &start.answered,
    );
    start
}

/// The machine built in `at` on a mirror of two disks, and started
/// whole, with its second disk absent, and with it back, as the module says.
///
/// # Panics
///
/// Where any of that is not so, naming what was found.
pub(crate) fn a_mirror_absent_a_member_and_back(at: &Path) {
    let configuration = changed_in_its_project(at, CONFIGURATION, |fixture| fixture);
    admitted(at.as_os_str());
    signing_keys(&at.join("keys"));
    let uki = built_answering(
        at,
        &configuration.display().to_string(),
        (true, None),
        &[PASSPHRASE],
    );
    let own = vault_secret(at, "machines/mirrored/passphrase");
    let members = pool_disks(at, POOL, 2);
    let disk = at.join("mirrored.qcow2");
    around(
        &disk,
        &uki,
        pool_listed(POOL, 2).as_bytes(),
        Starting::Built(&output(at, "efi")),
    );
    let machine = (at, own.as_str());
    let virtual_with = |members: &[PathBuf]| virtually_on(&disk, (members, machine::BLOCK));

    let mut whole = started(machine, virtual_with(&members), "whole", &[]);
    whole.evidence("created");
    assert!(
        whole
            .said
            .contains(&format!("creating the pool {POOL} on mirror ")),
        "the pool was not created on its two disks:\n{}",
        tail(&whole.said)
    );
    every_claim_it_makes_about_itself(&whole.answered, &[], 20);
    off(&mut whole);

    let absent_ids: Vec<&str> = ABSENT.iter().map(|(id, _)| *id).collect();
    let mut absent = started(machine, virtual_with(&members[..1]), "absent", &absent_ids);
    absent.evidence("started without its second disk");
    degraded(&absent);
    every_claim_it_makes_about_itself(&absent.answered, ABSENT, 20);
    off(&mut absent);

    let mut back = started(machine, virtual_with(&members), "back", &[]);
    healed(&back);
    let healthy = back.machine.ask_again(Timeout::Scenario);
    back.kept("every claim asked again once it was resilvered", &healthy);
    every_claim_it_makes_about_itself(&healthy, &[], 20);
    filled_by_hand(&back);
    let filled = back.machine.filled(Timeout::Scenario);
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
    let again = back.machine.ask_again(Timeout::Scenario);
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
    let filled = start.machine.filled(Timeout::Scenario);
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
pub(crate) fn off(start: &mut Start) {
    start
        .machine
        .power_off(Timeout::Boot)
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
    // The check's own lines, as atomos-pools says each.
    let (logged, status) = (with("LOGGED atomos-pools: "), with("STATUS "));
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
            .answered
            .lines()
            .find_map(|line| {
                line.strip_prefix("TESTD failed ")
                    .and_then(|after| after.strip_prefix(id))
                    .filter(|rest| rest.starts_with(' '))
            })
            .unwrap_or_else(|| panic!("the daemon did not fail {id}:\n{}", tail(&start.answered)))
    };
    let disks = failed(&format!("storage:disks/{POOL}"));
    assert!(
        disks.contains(&format!(
            "sh -c test \"$(zpool list -H -v -P -o name '{POOL}' | grep -c \
             '^[[:space:]]*/dev/')\" -ge 2 exited with exit status: 1: \ttook="
        )),
        "storage:disks/{POOL} failed otherwise than by its count of disks: {disks}"
    );
    let errors = failed(&format!("storage:device_errors/{POOL}"));
    assert!(
        errors.contains(&format!(
            "sh -c zpool list -H -o name '{POOL}' >/dev/null 2>&1 && systemctl start \
             'atomos-device-errors-{POOL}.service' exited with exit status: 1: Job for \
             atomos-device-errors-{POOL}.service failed because the control process exited \
             with error code."
        )),
        "storage:device_errors/{POOL} failed otherwise than by its check: {errors}"
    );
    // The trim, which the daemon ran for its claim, held: the disk ZFS can
    // write to trimmed, the absent one said at the warning level and left
    // to the health check -- never the whole trim refused for it.
    assert!(
        !start
            .answered
            .contains(&format!("TESTD failed storage:trims/{POOL} ")),
        "the trim failed for a member it cannot write:\n{}",
        tail(&start.answered)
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
            .filter_map(|line| line.strip_prefix("ASKED atomos-pools: "))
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
/// OpenZFS's word for it.
///
/// Where errors were counted the check's unit is cleared of its failures as
/// well (`systemctl reset-failed`): the daemon, asking the claim of it while
/// they were, started it more often in ten seconds than systemd starts a
/// unit (`StartLimitBurst=`), which refuses the next start until the ten
/// seconds are past (the scenario's sixth run). A workaround, reported, that
/// roadmap M19.47 ends: the daemon spacing its asks by the unit's limit.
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
            start
                .answered
                .contains(&format!("TESTD failed storage:device_errors/{POOL} ")),
            "the daemon did not find the health check red:\n{}",
            tail(&start.answered)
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
}
