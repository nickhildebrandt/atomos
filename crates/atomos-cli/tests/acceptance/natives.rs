// SPDX-License-Identifier: Apache-2.0

//! A project's own services on a booted machine (M3.22): each opens the
//! devices its words grant and no other, by the two locks the build sets
//! -- the device policy of its unit and the group of the file -- as the
//! running kernel holds them (Q-193); `audio` plays and does not listen;
//! the TPM is no service's, while atomos's own unit opens it; a
//! service writes nothing but its runtime directory and what it keeps; and
//! what it keeps, a dataset of its own on the pool, outlives an update the
//! atomos way (decisions 0094, 0098). And a program its project brings
//! itself, a tunnel, holds what it is granted and nothing more, reads the
//! key it is handed from the vault, and makes its node key where the image
//! keeps it (the owner's F2, D-26, D-30; roadmap M3.193).

use std::path::Path;

use atomos_testkit::qemu::plain;
use atomos_testkit::timeout::Timeout;

use super::booted::{every_claim_it_makes_about_itself, tail};
use super::building::after_sealing;
use super::pooled::{as_root, started_on_its_pool_as};
use super::said::held;
use super::slots::{
    Started, Update, held_with_the_updater, of_the_start, until_said, updated_on_a_pool,
    writes_said,
};
use super::slotted::{KEEPING, KEPT};
use crate::common::fixtures::{POOLED_SERVING, POOLED_TUNNELLED, TUNNEL_SECRET};

/// The probes of [`crate::common::fixtures::NATIVE_SERVICES`], which run
/// once and end: each fails as the machine starts, its device file not yet
/// there or refused it, and is started again by the test.
const PROBES: [&str; 8] = [
    "chip-owned",
    "chip-unowned",
    "chip-unallowed",
    "listener",
    "player",
    "player-out",
    "tpm-unowned",
    "tpm-unallowed",
];

/// What root does once the machine is up: the sound card the kernel's
/// loopback driver makes, whose files udev gives their groups by atomos's
/// rule; and two files of the kernel's GPIO character devices, made as
/// udev makes a GPIO chip's -- the first the group `atomos-gpio`'s, `0660`,
/// as atomos's rule gives it; the second everybody's, so that the device
/// policy alone stands between a service and it. Debian's kernel builds no
/// GPIO simulator (`CONFIG_GPIO_SIM`, `CONFIG_GPIO_MOCKUP` not set) and QEMU
/// emulates no GPIO chip of a driver it carries, so no chip answers there:
/// an open both locks let through reaches the kernel's GPIO layer, which
/// says there is no such device (`ENXIO`), and one a lock refuses never
/// gets there. udev's rule for a real chip's file is proven here only by
/// the sound card's of the same rules file; on a simulated chip once
/// atomos's own kernel builds `gpio-sim` for tests (roadmap M24.16). And a
/// file of the TPM's resource manager's own number, everybody's, so that
/// the device policy alone stands between a service and the TPM. Then
/// each probe started again, once its file is there, and
/// what it said read from the journal written after it, its exit and its
/// reason, a line each; and how often its manager started it again by
/// itself since, which a start by hand counts from nought.
const PROBED: &str = "set -e
modprobe snd-aloop
udevadm settle
major=$(awk '$2 == \"gpiochip\" { print $1 }' /proc/devices)
test -n \"$major\"
mknod -m 0660 /dev/gpiochip0 c \"$major\" 0
chgrp atomos-gpio /dev/gpiochip0
mknod -m 0666 /dev/gpiochip1 c \"$major\" 1
mknod -m 0666 /dev/tpmrm-everybody c $(stat -c '0x%t 0x%T' /dev/tpmrm0)
stat -c 'file %n %G %a' /dev/gpiochip0 /dev/gpiochip1 /dev/snd/pcmC0D0c /dev/snd/pcmC0D0p \
  /dev/tpmrm0 /dev/tpmrm-everybody
stat -c 'number %n %t:%T' /dev/tpmrm0 /dev/tpmrm-everybody
for probe in chip-owned chip-unowned chip-unallowed listener player player-out tpm-unowned \
  tpm-unallowed; do
  unit=$probe.service
  cursor=$(journalctl -q -n 0 --show-cursor | sed -n 's/^-- cursor: //p')
  systemctl reset-failed $unit || true
  systemctl start $unit || true
  for i in $(seq 100); do
    state=$(systemctl show -p ActiveState --value $unit)
    test $state = inactive -o $state = failed && break
    sleep 0.1
  done
  said=$(journalctl -q -u $unit --after-cursor=\"$cursor\" -o cat | grep -m 1 'failed to open' || true)
  echo \"probe $probe $(systemctl show -p ExecMainStatus --value $unit) ${said:-opened}\"
  echo \"restarted $probe $(systemctl show -p NRestarts --value $unit)\"
done";

/// What root asks as `keeper`, in its unit's own view of the files -- its
/// mount namespace, where the unit's sandbox is -- of each place: whether
/// it may make a file there, and why not; and of the three places of its
/// own that are memory, whether what it made there is seen by the machine
/// outside its sandbox. And what it keeps: the dataset mounted there, and
/// whose it is.
const WRITTEN: &str = "pid=$(systemctl show -p MainPID --value keeper.service)
for place in /etc /usr /var /var/lib /var/lib/private /var/log /srv /opt /root /home /run \
  /var/lib/keeper /run/keeper /tmp /var/tmp /dev/shm; do
  if said=$(nsenter -t $pid -m -- setpriv --reuid=keeper --regid=keeper --init-groups -- \
    touch $place/written-by-keeper 2>&1); then
    echo \"wrote $place\"
  else
    echo \"refused $place: $said\"
  fi
done
for place in /tmp /var/tmp /dev/shm; do
  test -e $place/written-by-keeper && echo \"seen outside $place\" || echo \"unseen outside $place\"
done
echo \"kept $(findmnt -n -o SOURCE,FSTYPE /var/lib/keeper) $(stat -c '%U %G %a' /var/lib/keeper) $(stat -c '%U' /var/lib/keeper/written-by-keeper)\"";

/// What the machine reported of `probe`: its exit and its reason, as
/// [`PROBED`] says them.
fn probed<'a>(said: &'a str, probe: &str) -> &'a str {
    said.lines()
        .find_map(|line| line.strip_prefix(&format!("probe {probe} ")))
        .unwrap_or_else(|| panic!("no word of the probe {probe}:\n{said}"))
}

/// Requirement Q-193 with M3.22's devices, on a running kernel: the
/// pooled machine serving the project's own services
/// ([`crate::common::fixtures::pooled_serving`]), every claim it makes holding but the probes'
/// running and steady, which end by design; then each probe started again once its
/// file is there. Technique: a positive pair per lock, each with its
/// control -- the GPIO file of `atomos-gpio`'s, `0660`, opened past both
/// locks by `gpio` and refused by its group to `serial`; the file of
/// everybody's refused to `serial` by the device policy; a sound card's
/// capture read by `microphone` and refused to `audio` by its group, whose
/// playback `audio` writes. Oracle: the kernel's own answers to `open(2)`
/// -- `EACCES` where the file's mode refuses (`generic_permission`),
/// `EPERM` where the unit's device program refuses
/// (`devcgroup_inode_permission`), `ENXIO` from the GPIO layer once both
/// let it through -- and udev's own groups of the sound card's files.
///
/// And Q-193 as amended by the owner's answer of 2026-12-29
/// (D-20261229-2152-8): no service of the project's opens the TPM -- its
/// resource manager refused to a service by its group, and its number,
/// made everybody's, by the service's device policy -- while atomos's own
/// unit that reads the TPM, the velocity brake's clock unit, opens it on
/// the same start (`updates:anchor_indices`, which starts it and reads the
/// ledger's anchor through the resource manager). That unit holds the TPM
/// as the roles do but outside `TpmRole`; the roles themselves -- the
/// keyring and the early unit, each opening the vault's seal as
/// `TpmRole::VaultOpener` -- are proven on a machine whose TPM opens its
/// vault, which this one is not
/// (`early_sealed::an_encrypted_pool_its_tpm_opens_derives_one_early_key_at_every_start`).
/// Technique: a pair per lock, as above, with atomos's own unit its
/// control. Oracle: the kernel's answers to `open(2)`, and the machine's
/// daemon's report of the claim.
///
/// # Panics
///
/// Where any of that is not so, naming what was found.
pub(crate) fn opens_its_devices_alone_and_writes_its_own_places_alone(at: &Path) {
    let (machine, port, root, said) = started_on_its_pool_as(at, None, Some(&POOLED_SERVING));
    // A probe ends by design, so its manager starts it again until it
    // gives up: neither running nor steady (REQ-SERVICES-35).
    let running: Vec<(String, &str)> = PROBES
        .iter()
        .flat_map(|probe| {
            ["running", "steady"].map(|claim| {
                (
                    format!("services:{claim}/{probe}"),
                    "a probe that runs once, against a file the test makes after the boot or one it \
                     is refused",
                )
            })
        })
        .collect();
    let not_running: Vec<(&str, &str)> = running
        .iter()
        .map(|(claim, why)| (claim.as_str(), *why))
        .collect();
    every_claim_it_makes_about_itself(&said, &not_running, 20);

    let probes = as_root(port, &root, PROBED);
    // udev's groups, by atomos's rule: the capture the microphone's alone,
    // the playback the audio group's as Debian's rule gives it.
    for file in [
        "file /dev/gpiochip0 atomos-gpio 660",
        "file /dev/gpiochip1 root 666",
        "file /dev/snd/pcmC0D0c atomos-microphone 660",
        "file /dev/snd/pcmC0D0p audio 660",
    ] {
        assert!(probes.contains(file), "{file}:\n{probes}");
    }
    let refused = |probe: &str, why: &str| {
        let said = probed(&probes, probe);
        assert!(
            said.starts_with("1 ") && said.ends_with(why),
            "{probe}: {said}"
        );
    };
    // Past both locks, to the GPIO layer, which has no chip there.
    refused("chip-owned", "No such device or address");
    // Its group refuses it, the policy aside.
    refused("chip-unowned", "Permission denied");
    // The policy refuses it, everybody's as the file is.
    refused("chip-unallowed", "Operation not permitted");
    assert_eq!(probed(&probes, "listener"), "0 opened", "{probes}");
    // `audio` plays, and does not listen.
    refused("player", "Permission denied");
    assert_eq!(probed(&probes, "player-out"), "0 opened", "{probes}");
    // The TPM, atomos's own units' alone: the resource manager, the group
    // `tss`'s, and a file of its own number, everybody's.
    for file in [
        "file /dev/tpmrm0 tss 660",
        "file /dev/tpmrm-everybody root 666",
    ] {
        assert!(probes.contains(file), "{file}:\n{probes}");
    }
    let numbers: Vec<&str> = probes
        .lines()
        .filter_map(|line| line.strip_prefix("number "))
        .filter_map(|line| line.split_once(' ').map(|(_, number)| number))
        .collect();
    assert!(
        matches!(numbers.as_slice(), [manager, everybody_s] if manager == everybody_s),
        "one device:\n{probes}"
    );
    // Its group refuses it, the policy aside.
    refused("tpm-unowned", "Permission denied");
    // The policy refuses it, everybody's as the file is: no word grants it.
    refused("tpm-unallowed", "Operation not permitted");
    // And atomos's own unit opened it on the same start.
    held(&said, &["updates:anchor_indices"]);
    // Steady, once its file is there: a probe that opens it ends well and
    // is never started again by its manager; one a lock refuses is, by its
    // unit's restart rule, as it fails.
    for probe in ["listener", "player-out"] {
        assert!(
            probes
                .lines()
                .any(|line| line == format!("restarted {probe} 0")),
            "{probe} was started again by its manager:\n{probes}"
        );
    }

    // Requirement M3.22: a service writes nothing but its runtime
    // directory and what it keeps -- and the memory its sandbox gives it
    // alone, which nothing outside sees. Technique: partition over the
    // machine's places, its own and every other kind. Oracle: the unit's
    // mount namespace, as the kernel answers `open(2)` there for its
    // account.
    let written = as_root(port, &root, WRITTEN);
    let wrote: Vec<&str> = written
        .lines()
        .filter_map(|line| line.strip_prefix("wrote "))
        .collect();
    assert_eq!(
        wrote,
        [
            "/var/lib/keeper",
            "/run/keeper",
            "/tmp",
            "/var/tmp",
            "/dev/shm"
        ],
        "{written}"
    );
    for place in ["/tmp", "/var/tmp", "/dev/shm"] {
        assert!(
            written.contains(&format!("unseen outside {place}")),
            "{place}:\n{written}"
        );
    }
    // What it keeps, the dataset named by it on the pool, its account's
    // alone, and what it made there its own.
    assert!(
        written.contains("kept data/keeper zfs keeper keeper 700 keeper"),
        "{written}"
    );
    drop(machine);
}

/// Requirement M3.22 with decisions 0094 and 0098: a service's data
/// outlives an update the atomos way -- the version after, pushed,
/// written into the other slot and started, mounts the same dataset, and
/// finds what the version before made there. Technique: state transition
/// (the version before, the update, the version after). Oracle: the
/// project's own tests in the version after, `test -f` of the files the
/// service made in the version before ([`KEPT`]) -- in its state directory,
/// and at the path below `/etc` the image links there (D-26) -- and the
/// claims
/// of the dataset's root, its owner, and the service's running, as the machine's
/// daemon reports them after each start.
///
/// # Panics
///
/// Where any of that is not so, naming what was found.
pub(crate) fn keeps_what_it_wrote_through_an_update(at: &Path) {
    let update = updated_on_a_pool(at, Update::AsBuilt, [&KEEPING, &KEPT]);
    let Started { machine, port } = update.started(at);
    let line = |version: &str| format!("atomos-init: the version is {version}");
    let (before, started) = (line(&update.before), line(&update.after));
    let first = until_said(&machine, "TESTD summary", Timeout::Boot.duration());
    let kept = [
        "services:running/keeper",
        // The dataset's own root, as what is seen at its place: the
        // dataset, its account's.
        "storage:owned/var/lib/keeper",
    ];
    // Its daemon's transcript is of its one start so far.
    held_with_the_updater(&first, &kept);
    // Taken before the update that restarts it is pushed: what its daemon
    // says from here on is the update's start's.
    let from = machine.transcript().len();
    let publishing = update.publishing(port);
    // Again after atomos Setup's start, which its stand-in ended by starting
    // the machine again ([`after_sealing`]).
    let said = plain(&machine.waiting_for(
        &format!("{started:?} or {before:?} again"),
        Timeout::Scenario.duration(),
        |said| {
            let said = plain(said);
            said.contains(&started) || after_sealing(&said).matches(&before).count() > 1
        },
    ));
    assert!(
        said.contains(&started),
        "restarted into {} again, not {}:\n{}",
        update.before,
        update.after,
        tail(&said)
    );
    let said = machine
        .waiting_for(
            &format!("TESTD summary after {started:?}"),
            Timeout::Boot.duration(),
            |said| said.transcript()[from..].contains("TESTD summary"),
        )
        .plain();
    let booted = of_the_start(&said, &started, from);
    held_with_the_updater(
        &booted,
        &[
            kept.as_slice(),
            &[
                "tests:kept-through-the-update",
                "tests:made-through-the-update",
            ],
        ]
        .concat(),
    );
    assert_eq!(writes_said(&said), 1);
    let (published, publication) = publishing.ended(Timeout::Scenario);
    assert!(published, "{publication}");
    drop(machine);
}

/// What the version before an update lays over itself, so that its stop
/// loses `keeper`'s dataset as a failed disk would, the record of the pool
/// still holding it made: a unit `keeper` wants, ordered before it -- so
/// stopped after it, once nothing has the dataset open -- whose stop
/// destroys the dataset, unmounted by force.
const LOSES_THE_KEEPER_S_DATASET: &[(&str, &str)] = &[
    (
        "/etc/systemd/system/atomos-test-loses-keeper.service",
        "[Unit]\n\
         Description=The test's loss: the keeper's dataset destroyed as the machine stops\n\
         Requires=atomos-pool-import-data.service\n\
         After=atomos-pool-import-data.service\n\
         Before=keeper.service\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         RemainAfterExit=yes\n\
         ExecStart=/usr/bin/true\n\
         ExecStop=/usr/sbin/zfs destroy -r -f data/keeper\n",
    ),
    (
        "/etc/systemd/system/keeper.service.d/atomos-test-loses-keeper.conf",
        "[Unit]\nWants=atomos-test-loses-keeper.service\n",
    ),
];

/// Requirement REQ-ZFS-20, the coordinator's ruling 2 (a) of 2026-12-28:
/// a version on trial whose pool lost a dataset is kept -- a fault of the
/// data is no fault of the version, and the update does not fall back for
/// it -- and the loss is said all the same. The version before loses
/// `keeper`'s dataset as it stops for the update
/// ([`LOSES_THE_KEEPER_S_DATASET`]); the version after, pushed and started
/// on trial, holds the dataset's mount and so `keeper`, says the dataset
/// missing, passes the checks of its boot's assessment, and is marked
/// good, never started again. Technique: state transition (the version
/// before, its loss, the update on trial). Oracle: specification
/// (decision 0078, amended 2026-12-23: the version marked good once every
/// check passed; D-20261225-0413-3: a missing dataset said, its service
/// held, nothing made empty), read in the trial's boot as its console
/// carries the journal and in the publication's word.
///
/// # Panics
///
/// Where any of that is not so, naming what was found.
#[expect(
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
pub(crate) fn keeps_an_update_on_trial_whose_pool_lost_a_dataset(at: &Path) {
    let update = updated_on_a_pool(
        at,
        Update::BeforeLaying(LOSES_THE_KEEPER_S_DATASET),
        [&KEEPING, &KEEPING],
    );
    let Started { machine, port } = update.started(at);
    let line = |version: &str| format!("atomos-init: the version is {version}");
    let (before, started) = (line(&update.before), line(&update.after));
    let first = until_said(&machine, "TESTD summary", Timeout::Boot.duration());
    // The version before has its dataset, and its service runs on it.
    // Its daemon's transcript is of its one start so far.
    held_with_the_updater(
        &first,
        &["services:running/keeper", "storage:owned/var/lib/keeper"],
    );
    // Taken before the update that restarts it is pushed: what its daemon
    // says from here on is the update's start's.
    let from = machine.transcript().len();
    let publishing = update.publishing(port);
    // Again after atomos Setup's start, which its stand-in ended by starting
    // the machine again ([`after_sealing`]).
    let said = plain(&machine.waiting_for(
        &format!("{started:?} or {before:?} again"),
        Timeout::Scenario.duration(),
        |said| {
            let said = plain(said);
            said.contains(&started) || after_sealing(&said).matches(&before).count() > 1
        },
    ));
    assert!(
        said.contains(&started),
        "restarted into {} again, not {}:\n{}",
        update.before,
        update.after,
        tail(&said)
    );
    let said = machine
        .waiting_for(
            &format!("TESTD summary after {started:?}"),
            Timeout::Boot.duration(),
            |said| said.transcript()[from..].contains("TESTD summary"),
        )
        .plain();
    let booted = of_the_start(&said, &started, from);
    eprintln!("the trial's boot:\n{booted}");
    // Said: the dataset recorded made and not there, by the pool's unit
    // that says what it lost.
    let missing = atomos_pools_model::datasets::missing("data", "data/keeper");
    assert!(
        booted.contains(&missing),
        "the trial's boot did not say {missing:?}:\n{}",
        tail(&booted)
    );
    // Held, never made empty: the service that keeps its state there was
    // not started.
    assert!(
        !booted.contains("Started keeper.service"),
        "keeper started on a dataset made again:\n{}",
        tail(&booted)
    );
    // Kept: every check of the boot's assessment passed, the version
    // marked good, and no restart into the version before.
    held_with_the_updater(&booted, &["updates:blessed"]);
    assert!(
        !booted.contains("reboot: Restarting system"),
        "{}",
        tail(&booted)
    );
    let (published, publication) = publishing.ended(Timeout::Scenario);
    assert!(published, "{publication}");
    assert!(
        publication.contains(&format!("flipped runs {}, marked good", update.after)),
        "{publication}"
    );
    drop(machine);
}

/// What root reads of the tunnel once the machine is up: the capabilities
/// its process holds, as the kernel says them; what its program said on the
/// journal; its node key, where the image's link leads and what is there;
/// and the ceiling its unit says beside the score systemd gives the
/// running unit.
const TUNNELLED: &str = "pid=$(systemctl show -p MainPID --value tunnel.service)
grep '^Cap' /proc/$pid/status
journalctl -q -u tunnel.service -o cat | grep '^tunnel: '
echo \"node $(readlink /etc/tunnel/node.key) $(stat -c '%F' /var/lib/tunnel/etc/tunnel/node.key)\"
systemctl cat tunnel.service | grep '^X-AtomosExposure='
systemd-analyze security --no-pager tunnel.service | grep -o 'Overall exposure level for tunnel.service: [0-9.]*'";

/// The owner's F2 with D-26 and D-30, on a running kernel: the pooled
/// machine running a tunnel its project brings itself
/// ([`crate::common::fixtures::POOLED_TUNNELLED`]) -- a program the test
/// built, placed under `/opt` by `files`, granted `CAP_NET_ADMIN` and the
/// tunnel's device, its key a credential from the vault, its node key made
/// at its first start below `/etc` and kept. Every claim it makes about
/// itself holds -- the grants', the credential's, the kept path's and the
/// executable paths' among them. Technique: scenario, the program's own
/// first steps. Oracle: the kernel's own sets of the process's
/// capabilities (`/proc/<pid>/status`, proc(5)), `CAP_NET_ADMIN`'s bit 12
/// alone in each, the inheritable set among them as capabilities(7) keeps
/// an ambient capability; the program's word of what it read, compared by length
/// with the secret the test stored, and of the device it opened; and the
/// link the image laid, which leads into its state directory, to the file
/// the program made.
///
/// # Panics
///
/// Where any of that is not so, naming what was found.
pub(crate) fn tunnels_alone_with_its_grants(at: &Path) {
    let (machine, port, root, said) = started_on_its_pool_as(at, None, Some(&POOLED_TUNNELLED));
    every_claim_it_makes_about_itself(&said, &[], 20);
    let tunnelled = as_root(port, &root, TUNNELLED);
    // CAP_NET_ADMIN, the kernel's capability 12, alone, in every set:
    // held, ambient as a program that is not root holds one -- and so
    // inheritable too, as the kernel keeps every ambient capability
    // permitted and inheritable (capabilities(7)) -- and the bound of all
    // it may ever hold.
    for set in [
        "CapInh:\t0000000000001000",
        "CapPrm:\t0000000000001000",
        "CapEff:\t0000000000001000",
        "CapBnd:\t0000000000001000",
        "CapAmb:\t0000000000001000",
    ] {
        assert!(tunnelled.contains(set), "{set}:\n{tunnelled}");
    }
    for line in [
        format!(
            "tunnel: credential auth-key of {} bytes",
            TUNNEL_SECRET.1.len()
        ),
        "tunnel: opened /dev/net/tun".to_owned(),
        "tunnel: made /etc/tunnel/node.key".to_owned(),
        "node /var/lib/tunnel/etc/tunnel/node.key regular file".to_owned(),
    ] {
        assert!(tunnelled.contains(&line), "{line}:\n{tunnelled}");
    }
    // Scored at its ceiling, not under it (M3.242, M4.116): the unit builder
    // derived from its walls, grants among them, exactly what the running
    // machine's systemd scores, so that `services:confined/tunnel` -- held
    // above -- is red at one step more.
    let ceiling = tunnelled
        .lines()
        .find_map(|line| line.strip_prefix("X-AtomosExposure="))
        .unwrap_or_else(|| panic!("no ceiling:\n{tunnelled}"));
    let scored = format!("Overall exposure level for tunnel.service: {ceiling}");
    assert!(
        tunnelled.lines().any(|line| line == scored),
        "scored otherwise than {ceiling}:\n{tunnelled}"
    );
    drop(machine);
}
