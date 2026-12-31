// SPDX-License-Identifier: Apache-2.0

//! An encrypted first pool whose early key does not open (Q-499; decision
//! 0152 §7 as amended 2026-12-30; roadmap M7.34), stage 3: the kept
//! machine, its pool encrypted and its vault opened by its TPM, sealed by
//! the stand-in for atomos Setup and started once as it ships. Then it
//! starts where its seal does not open -- under another Secure Boot state,
//! under another TPM, on trial under another TPM -- and on a disk where
//! somebody put plain datasets under the names of encrypted ones (the
//! wall, attack-r20-2), or moved a dataset under another's encryption
//! root. Each start runs on: nothing of the pool mounted, the alarm said,
//! never halted; a version on trial falls back where the cause may be the
//! version's (decision 0067). And a cluster's member beside a share, the
//! same way sealed: beside another TPM, and with a plain `atomos-k3s`
//! planted, neither k3s nor the share's service starts on memory, each
//! skipped by the unit module's rule (the coordinator's ruling of
//! 2026-12-30 22:13, attack-r21).

use std::path::Path;

use atomos_journal::message::update::TRIAL_NO_TRY_LEFT;
use atomos_qemu::machine::{self, Forward, Network};
use atomos_qemu::tpm::Tpm;
use atomos_testkit::listening::{self, Transport};
use atomos_testkit::qemu::{Firmware, Machine, Said, booted_from, card, described, workspace};
use atomos_testkit::timeout::Timeout;

use super::{after_its_setup, installed_on, sealing_kept_image};
use crate::acceptance::booted::{claim_held, nothing_failed_to_start, tail};
use crate::acceptance::building::{
    PinnedDownload, built_answering, enrolled_firmware, fitted_for_a_test, its_raw_disk,
    on_what_it_needs, output, pinned_in_its_project, setup_credential, signing_keys,
    staged_unlock_key, started_from,
};
use crate::acceptance::kept::{machine_own, machine_vault, vault_secret};
use crate::acceptance::login::logged_in_as;
use crate::acceptance::sealed::another_db;
use crate::acceptance::slots::{on_the_esp, starting};
use crate::acceptance::vaulted::{
    PASSPHRASE, admitted, vaulted, vaulted_built, vaulted_card, vaulted_office,
};
use crate::acceptance::vm::changed_in_its_project;
use crate::common::administrator::{Acknowledged, acknowledging};
use crate::common::fixtures::{
    ON_A_POOL, SEALED_ACKNOWLEDGES, kept_encrypted, kept_on_a_pool, kept_unlocked_by,
};

/// What the kernel says where the machine halts, as the early unit made it
/// until decision 0152 §7 was amended on 2026-12-30.
const HALTED: &str = "reboot: System halted";

/// The alarm the early unit raises where it opens no early key.
const NOT_OPENED: &str = "[keyring-early-key-not-opened]";

/// What systemd says where the early key's act is skipped: the early unit
/// gave nothing.
const NOTHING_GIVEN: &str = "unmet condition check ConditionPathExists=/run/atomos-early/give";

/// What systemd says of each mount of the early key's datasets where the
/// act that loads it never started (its own runtime directory, made by
/// systemd as it starts it).
const NEVER_KEYED: &str =
    "unmet condition check ConditionPathExists=/run/atomos-pools/started/atomos-early-key";

/// The journal's flush onto the pool, skipped where its dataset is not
/// mounted: the journal stays in memory for the start.
const KEPT_IN_MEMORY: &str = "unmet condition check ConditionPathIsMountPoint=/var/log/journal";

/// The claims that hold only where the pool is mounted: the journal's
/// early dataset, the declared dataset owned, the operator's own test of
/// its mount.
const MOUNTED_ONLY: [&str; 3] = [
    "journal:dataset",
    "storage:owned/srv/home",
    "tests:home-mounted",
];

/// What PID 1 says once the machine is up.
const RUNS_ON: &str = "Reached target multi-user.target";

/// What systemd says as the early unit's failure starts the fallback
/// (decision 0067) -- at every failure: the fallback itself does nothing
/// where the version is not on trial.
const FALLS_BACK: &str = "atomos-early-unlock.service: Triggering OnFailure= dependencies.";

/// What the updater says where the fallback counts a try off a version on
/// trial and starts the machine again.
const STARTS_AGAIN: &str = "the version that runs is on trial, and its boot did not complete: the \
                            machine starts again, a try counted off";

/// The kept machine of `at`: its disk, the firmware its own keys enrolled,
/// and what it is handed at every start.
struct SealedDisk<'a> {
    at: &'a Path,
    own: Firmware,
    handed: Vec<machine::Credential>,
    /// Whether it starts on what its image says it needs
    /// ([`on_what_it_needs`]) -- a project's machine with a service --
    /// rather than on the kept machine's 2 GiB.
    measured: bool,
}

impl SealedDisk<'_> {
    /// Started in `firmware` beside the TPM named `tpm` -- "tpm", its own,
    /// or another -- its sshd forwarded to the port answered.
    fn start(&self, firmware: &Firmware, tpm: &str) -> (Machine, u16) {
        listening::started(
            Transport::Tcp,
            |port| {
                let described = machine::Machine {
                    memory: atomos_qemu::machine::mebibytes(2048),
                    disks: vec![booted_from(&started_from(self.at))],
                    cards: vec![card(
                        "52:54:00:00:06:01",
                        Some(0x10),
                        Network::User {
                            forwards: vec![Forward {
                                host: port,
                                guest: 22,
                            }],
                            address: None,
                        },
                    )],
                    credentials: self.handed.clone(),
                    tpm: Some(Tpm::named(self.at, tpm).expect("a name of the TPM's own")),
                    ..described(self.at)
                };
                let started = if self.measured {
                    on_what_it_needs(self.at, described)
                } else {
                    described
                };
                Ok(Machine::start(firmware, self.at, &started))
            },
            Machine::pid,
        )
        .expect("QEMU forwards a port to the machine's sshd")
    }

    /// Started as [`Self::start`] starts it, until its daemon sums up, and
    /// powered off: what it said.
    fn started(&self, firmware: &Firmware, tpm: &str) -> Said {
        self.started_until(firmware, tpm, &["TESTD summary"])
    }

    /// Started as [`Self::start`] starts it, until it has said each of
    /// `markers`, and powered off: what it said.
    fn started_until(&self, firmware: &Firmware, tpm: &str, markers: &[&str]) -> Said {
        let (mut machine, _) = self.start(firmware, tpm);
        let said = machine.until(markers, Timeout::Boot.duration()).plain();
        machine
            .power_off(Timeout::Boot.duration())
            .unwrap_or_else(|why| panic!("{why}"));
        said
    }
}

/// What a start whose early key stayed shut said: the alarm, nothing
/// given, each mount of the early datasets skipped, the journal kept in
/// memory, nothing mounted, up and never halted, and its daemon summed up.
fn ran_on_with_the_pool_shut(said: &Said, start: &str) {
    for line in [
        NOT_OPENED,
        NOTHING_GIVEN,
        NEVER_KEYED,
        KEPT_IN_MEMORY,
        RUNS_ON,
    ] {
        assert!(said.contains(line), "{start}: {line}:\n{}", tail(said));
    }
    for line in [HALTED, "Failed to start atomos-early-key.service"] {
        assert!(!said.contains(line), "{start}: {line}:\n{}", tail(said));
    }
    for claim in MOUNTED_ONLY {
        assert!(
            !claim_held(said, claim),
            "{start}: {claim} held, the pool shut:\n{}",
            tail(said)
        );
    }
    // What needs no secret and no dataset of the pool holds, as on every
    // start: the operator's own tests of the system. Its sshd does not:
    // SSH needs the vault (decision 0152 §7; read on the first run of this
    // test, 2026-12-30), and the router's test holds what it serves.
    for claim in ["tests:zfs-loaded", "tests:ada-known", "tests:systemd-ran"] {
        assert!(claim_held(said, claim), "{start}: {claim}:\n{}", tail(said));
    }
}

/// Verifies: M7.34, REQ-ZFS-22. Technique: scenario, decision table.
/// Oracle: observation (what systemd, the early unit and the pool's acts
/// say, and the claims the machine answers of itself).
///
/// One disk over the starts of the decision table of the early key's
/// causes (Q-499, attack-r20-1, attack-r20-2), each cause a start: sealed,
/// as it ships, under another Secure Boot state, beside another TPM,
/// moved under another encryption root, planted, on trial. The breakers,
/// each run on a saved tree (the block's fix round 1 report): the early
/// unit set back to halting fails the start beside another TPM (halted,
/// never summed up); an early unit whose failure does not fall back fails
/// the start on trial (no try counted off); a declared status said before
/// ready fails the start under another Secure Boot state (`protocol`,
/// attack-r20-1's probe on develop).
#[test]
fn an_early_key_that_does_not_open_leaves_the_machine_running_with_its_pool_shut() {
    let at = workspace();
    let image = sealing_kept_image(&at);
    installed_on(&at, &started_from(&at), &image);
    let kept = SealedDisk {
        at: &at,
        own: enrolled_firmware(&at.join("keys"), &at),
        handed: vec![staged_unlock_key(
            &at.join("setup.credential"),
            &machine_vault(&at, "kept"),
            &vault_secret(&at, "machines/kept/passphrase"),
        )],
        measured: false,
    };

    // Sealed by Setup's stand-in, and started as it ships: every claim held.
    let (mut machine, _) = kept.start(&kept.own, "tpm");
    let (sealed, first) = after_its_setup(&machine, Timeout::Boot.duration() * 2);
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
    nothing_failed_to_start(&first, &machine);
    drop(machine);
    let version = the_version(&sealed);
    let (mut machine, _) = kept.start(&kept.own, "tpm");
    let shipped = machine
        .until(&["TESTD summary"], Timeout::Boot.duration())
        .plain();
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
    nothing_failed_to_start(&shipped, &machine);
    drop(machine);
    for (said, start) in [(&first, "the first start"), (&shipped, "as it ships")] {
        for claim in MOUNTED_ONLY {
            assert!(claim_held(said, claim), "{start}: {claim}:\n{}", tail(said));
        }
    }

    measured_elsewhere(&kept);
    another_tpm(&kept);
    moved_under_another_root(&kept);
    planted_and_proven(&kept);
    on_trial_beside_another_tpm(&kept, &version);
}

/// The version the machine said it started, at its first start: what
/// follows atomos-init's words up to the comma after it
/// ("the version is 20261230t1543z, ...", read on this test's run of
/// 2026-12-30).
fn the_version(said: &str) -> String {
    let prefix = starting("");
    let at = said.find(&prefix).expect("the version said") + prefix.len();
    said[at..]
        .split(|letter: char| letter.is_whitespace() || letter == ',')
        .next()
        .filter(|version| !version.is_empty())
        .expect("a version")
        .to_owned()
}

/// Under another Secure Boot state, handed nothing (attack-r20-1 (c)):
/// the measured state alone shuts the seal, so the early unit says ready,
/// then ends with the status declared its success -- no unit fails, the
/// machine runs on with the pool shut, never halted, never `protocol`.
fn measured_elsewhere(kept: &SealedDisk<'_>) {
    let bare = SealedDisk {
        at: kept.at,
        own: another_db(kept.at, &kept.at.join("keys")),
        handed: Vec::new(),
        measured: kept.measured,
    };
    let said = bare.started(&bare.own, "tpm");
    ran_on_with_the_pool_shut(&said, "another Secure Boot state");
    for line in [
        "this machine's Secure Boot state is not the one the vault was sealed in",
        "Started atomos-early-unlock.service",
    ] {
        assert!(said.contains(line), "{line}:\n{}", tail(&said));
    }
    for line in [
        "Failed to start atomos-early-unlock.service",
        "atomos-early-unlock.service: Failed with result 'protocol'",
        "Dependency failed",
    ] {
        assert!(!said.contains(line), "{line}:\n{}", tail(&said));
    }
}

/// What the console says of the way back where the TPM opened nothing:
/// atomos Setup's recovery of the vault, the machine reached for its
/// repair at its console (Q-499's consequences, 2026-12-24).
const THE_WAY_BACK: &str = "recover it through atomos Setup, `atomos machine recover-vault`";

/// Beside another TPM -- a mainboard replaced, a disk moved: the seal is
/// not this TPM's, a cause that is no measured state, so the early unit
/// fails, said, like the vault's gate, its way back on the console; the
/// version runs uncounted, so nothing falls back, and the machine runs on
/// with the pool shut.
fn another_tpm(kept: &SealedDisk<'_>) {
    let said = kept.started(&kept.own, "another-tpm");
    ran_on_with_the_pool_shut(&said, "another TPM");
    for line in ["Failed to start atomos-early-unlock.service", THE_WAY_BACK] {
        assert!(said.contains(line), "{line}:\n{}", tail(&said));
    }
    // The fallback started, and did nothing: the version is not on trial.
    assert!(said.contains(FALLS_BACK), "{}", tail(&said));
    assert!(!said.contains(STARTS_AGAIN), "{}", tail(&said));
}

/// Root's steps on the running machine, its keys loaded (attack-r20-2's
/// `zfs change-key -i`): the journal's dataset, its own encryption root,
/// moved below `data/home` and given that dataset's key -- under another
/// encryption root, its own name gone -- and what ZFS says of it after.
const MOVED: &str = r#"
exec 2>&1
journalctl --relinquish-var; echo "relinquish=$?"
systemctl stop var-log-journal.mount; echo "stop=$?"
zfs unmount data/atomos-journal 2>/dev/null
zfs rename data/atomos-journal data/home/atomos-journal; echo "rename=$?"
zfs change-key -i data/home/atomos-journal; echo "inherit=$?"
zfs get -H -o name,property,value encryptionroot data/home/atomos-journal
sync
"#;

/// What root reads of the moved dataset once the machine started again:
/// where it is, its encryption root, and whether anything is at the
/// journal's name.
const READ_BACK: &str = r#"
exec 2>&1
zfs get -H -o name,property,value encryptionroot,encryption,keyformat data/home/atomos-journal
zfs list -H -o name data/atomos-journal; echo "listed=$?"
"#;

/// What the pool's unit says at each start once the journal's dataset is
/// gone from its name ([`moved_under_another_root`]).
const JOURNAL_LOST: &str =
    "the dataset data/atomos-journal of the pool data is recorded as given to it, and is not there";

/// The journal's dataset moved under another encryption root (attack-r20-2,
/// `zfs change-key -i`), then a start beside its own TPM: the dataset the
/// image names is not there -- said at its name as lost, held, its mount
/// held by its assertion and the journal in memory, nothing made in its
/// place -- and the rest runs, the vault open; read again by root, the
/// moved dataset is as it was left, nothing set back.
fn moved_under_another_root(kept: &SealedDisk<'_>) {
    let (mut machine, port) = kept.start(&kept.own, "tpm");
    let shipped = machine
        .until(&["TESTD summary"], Timeout::Boot.duration())
        .plain();
    nothing_failed_to_start(&shipped, &machine);
    let root = kept.at.join("keys/ssh-root");
    let (ran, said) = logged_in_as("root", port, &root, MOVED);
    assert!(ran, "{said}");
    for line in [
        "rename=0",
        "inherit=0",
        "data/home/atomos-journal\tencryptionroot\tdata/home",
    ] {
        assert!(said.contains(line), "{line}:\n{said}");
    }
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
    drop(machine);

    let (mut machine, port) = kept.start(&kept.own, "tpm");
    let again = machine
        .until(&["TESTD summary"], Timeout::Boot.duration())
        .plain();
    // The lost dataset's mount is held by its assertion, so the journal's
    // flush fails by it rather than by its own condition: in memory either
    // way.
    for line in [
        JOURNAL_LOST,
        "Assertion failed for var-log-journal.mount",
        "Dependency failed for systemd-journal-flush.service",
        RUNS_ON,
    ] {
        assert!(again.contains(line), "{line}:\n{}", tail(&again));
    }
    assert!(!again.contains(HALTED), "{}", tail(&again));
    assert!(!claim_held(&again, "journal:dataset"), "{}", tail(&again));
    for claim in ["storage:owned/srv/home", "tests:home-mounted"] {
        assert!(claim_held(&again, claim), "{claim}:\n{}", tail(&again));
    }
    let (ran, read) = logged_in_as("root", port, &root, READ_BACK);
    assert!(ran, "{read}");
    for line in [
        "data/home/atomos-journal\tencryptionroot\tdata/home",
        "data/home/atomos-journal\tkeyformat\traw",
        "listed=1",
    ] {
        assert!(read.contains(line), "{line}:\n{read}");
    }
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
}

/// Root's steps on the running machine, standing in for somebody with the
/// disk on a bench (attack-r3-4, attack-r20-2): a plain dataset made under
/// the journal's name -- free since its dataset was moved
/// ([`moved_under_another_root`]) -- its mount properties those of the
/// moved one; `data/home` moved aside, the moved journal with it, and a
/// plain one made in its place, its mount properties the same; each step's
/// status said; and what ZFS says of each after, the moved aside among
/// them. And what the machine's image says of who mounts what: the mount
/// generator OpenZFS ships, the list of its cache it reads, how many units
/// were generated from it, and whether OpenZFS's own services that import
/// and mount ran.
const PLANT: &str = r#"
exec 2>&1
plant() {
  ds=$1; unit=$2
  mp=$(zfs get -H -o value mountpoint "$ds"); cm=$(zfs get -H -o value canmount "$ds")
  systemctl stop "$unit"; echo "stop=$?"
  zfs unmount "$ds" 2>/dev/null
  zfs rename "$ds" "$ds-aside"; echo "rename=$?"
  zfs create -o encryption=off -o mountpoint="$mp" -o canmount="$cm" "$ds"; echo "create=$?"
}
mp=$(zfs get -H -o value mountpoint data/home/atomos-journal)
cm=$(zfs get -H -o value canmount data/home/atomos-journal)
zfs create -o encryption=off -o mountpoint="$mp" -o canmount="$cm" data/atomos-journal
echo "create=$?"
plant data/home srv-home.mount
zfs get -H -o name,property,value encryption,encryptionroot,keyformat data/home \
  data/home-aside data/atomos-journal data/home-aside/atomos-journal
test -x /usr/lib/systemd/system-generators/zfs-mount-generator; echo "generator=$?"
test -e /etc/zfs/zfs-list.cache; echo "cache=$?"
echo "generated=$(grep -l -s -e 'zfs-mount-generator' /run/systemd/generator/*.mount | wc -l)"
for unit in zfs-mount.service zfs-import-cache.service zfs-import-scan.service; do
  echo "$unit=$(systemctl show -P ActiveState "$unit")"
done
sync
"#;

/// The wall (attack-r20-2): plain datasets planted under `data/home` and
/// `data/atomos-journal`, then two starts -- under another Secure Boot
/// state, and under its own, where the early key is given -- each mounting
/// nothing of the pool, each planted name said, no key loaded where a
/// dataset is not as the image declares it, and nothing set back: the
/// planted journal still plain where the machine asks its own claim of it.
fn planted_and_proven(kept: &SealedDisk<'_>) {
    let (mut machine, port) = kept.start(&kept.own, "tpm");
    // As the move left it: the journal's name lost, said, and held.
    let moved = machine
        .until(&["TESTD summary"], Timeout::Boot.duration())
        .plain();
    assert!(moved.contains(JOURNAL_LOST), "{}", tail(&moved));
    let root = kept.at.join("keys/ssh-root");
    let (ran, said) = logged_in_as("root", port, &root, PLANT);
    assert!(ran, "{said}");
    assert_eq!(said.matches("create=0").count(), 2, "{said}");
    for line in [
        "data/home\tencryption\toff",
        "data/atomos-journal\tencryption\toff",
        "data/home-aside\tencryptionroot\tdata/home-aside",
        "data/home-aside/atomos-journal\tencryptionroot\tdata/home-aside",
    ] {
        assert!(said.contains(line), "{line}:\n{said}");
    }
    // Who mounts what (the review's unverified point, read on the image):
    // OpenZFS's mount generator is shipped, but reads no cache, so it
    // generates no mount; OpenZFS's own services that mount and import
    // never ran -- the image mounts the datasets it names alone.
    for line in [
        "generator=0",
        "cache=1",
        "generated=0",
        "zfs-mount.service=inactive",
        "zfs-import-cache.service=inactive",
        "zfs-import-scan.service=inactive",
    ] {
        assert!(said.contains(line), "{line}:\n{said}");
    }
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
    drop(machine);

    let refused = |said: &Said, start: &str| {
        for dataset in ["data/home", "data/atomos-journal"] {
            let line = format!(
                "the dataset {dataset} of the pool data is not as this image declares it: it is \
                 not encrypted"
            );
            assert!(said.contains(&line), "{start}: {line}:\n{}", tail(said));
        }
        for claim in MOUNTED_ONLY {
            assert!(
                !claim_held(said, claim),
                "{start}: {claim}:\n{}",
                tail(said)
            );
        }
        assert!(!said.contains(HALTED), "{start}:\n{}", tail(said));
    };
    let bare = another_db(kept.at, &kept.at.join("keys"));
    let shut = kept.started(&bare, "tpm");
    refused(&shut, "planted, another Secure Boot state");
    ran_on_with_the_pool_shut(&shut, "planted, another Secure Boot state");
    // Its own state: the early key given, and not loaded -- the act proves
    // the pool first and loads nothing into what it did not prove.
    let own = kept.started(&kept.own, "tpm");
    refused(&own, "planted, its own state");
    assert!(
        !own.contains("loading the key of data/atomos-journal"),
        "{}",
        tail(&own)
    );
    // Nothing set back: the early datasets' own claim, which reads ZFS's
    // properties of each, still finds the journal's plain.
    assert!(
        !claim_held(&own, "storage:early_encrypted/data"),
        "{}",
        tail(&own)
    );
}

/// The breaker of [`another_tpm`]: the version on trial beside another TPM
/// -- a cause that may be the version's. The early unit fails and its
/// failure starts the fallback, which counts a try off and starts the
/// machine again (decision 0067), three times, never blessing it.
fn on_trial_beside_another_tpm(kept: &SealedDisk<'_>, version: &str) {
    // Its system entry renamed with three tries, as the writer lays a
    // version it wrote (roadmap M8.32).
    let named = |count: &str| {
        format!(
            "::/{}/atomos_{version}{count}{}",
            atomos_image::entries::ENTRIES,
            atomos_image::entries::ENDING
        )
    };
    on_the_esp(
        &started_from(kept.at),
        &[("/usr/bin/mren", vec![named(""), named("+3")])],
    );
    // The updater's word once the last try's boot did not complete, as
    // [`crate::vault_sealed`] reads it; and the machine up after it, its
    // power button heard: the early unit fails before `sysinit.target`, so
    // the third start's fallback is said before anything that hears the
    // button is there (the run of 2026-12-30 pressed it then, and the
    // machine never stopped).
    let stays = format!(
        "[{}] the version that runs is on trial, its boot did not complete, and no version on \
         the ESP has a try left",
        TRIAL_NO_TRY_LEFT.name
    );
    let (mut machine, _) = kept.start(&kept.own, "another-tpm");
    let said = machine
        .waiting_for(
            &format!("a third start of the version on trial, {stays:?} and {RUNS_ON:?} after it"),
            Timeout::Scenario.duration() * 4,
            |said| {
                let said = atomos_testkit::qemu::plain(said);
                said.matches(FALLS_BACK).count() >= 3
                    && said.rfind(FALLS_BACK).is_some_and(|at| {
                        said[at..].contains(&stays) && said[at..].contains(RUNS_ON)
                    })
            },
        )
        .plain();
    for line in [FALLS_BACK, NOT_OPENED] {
        assert!(said.matches(line).count() >= 3, "{line}:\n{}", tail(&said));
    }
    assert!(said.matches(STARTS_AGAIN).count() >= 2, "{}", tail(&said));
    for line in ["Finished systemd-bless-boot.service", HALTED] {
        assert!(!said.contains(line), "{line}:\n{}", tail(&said));
    }
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
}

/// The vaulted router's fixture on a pool its services keep their state on
/// ([`kept_on_a_pool`]), encrypted, its vault opened by its TPM: Kea's
/// leases, the threat feeds' zones and the journal on the pool's early
/// datasets (Q-399).
fn an_encrypted_router(fixture: &str) -> String {
    kept_unlocked_by(&kept_encrypted(&kept_on_a_pool(fixture)), "tpm")
}

/// What the router serves its office with its early key shut, each by its
/// claim: DHCP by Kea and the ingress it brings, its resolver answering a
/// plain client on port 53 -- the machine's own, asking it as any client on
/// the office does -- and the firewall before the network.
const SERVES_ITS_OFFICE: [&str; 7] = [
    "hardening:running/atomos-kea@office.service",
    "networks:dhcp_range/office",
    "ingress:served/office",
    "hardening:running/unbound.service",
    "dns:resolves_through_itself",
    "firewall:before_the_network",
    "firewall:reverse_path/vpn",
];

/// Verifies: M7.34. Technique: scenario. Oracle: observation (the claims
/// the router answers of itself, and what systemd and the early unit say).
///
/// The office router of Q-499, its first pool encrypted and its vault
/// opened by its TPM, sealed by Setup's stand-in and started once as it
/// ships, then beside another TPM -- its mainboard replaced: the early unit
/// fails, said, never halting; the early datasets stay unmounted, so Kea's
/// leases, the feeds' zones and the journal are kept in memory for the
/// start; and the router serves its office: DHCP, DNS, the firewall. The
/// project machine's side of "answers DNS" (05-clientdns, not on this
/// block's base) is named for whichever block lands second. The breaker:
/// the early unit set back to halting halts this start, never summed up.
#[test]
fn a_router_whose_early_key_does_not_open_serves_its_office() {
    let at = workspace();
    let configuration = vaulted(&at, |fixture| an_encrypted_router(&fixture));
    // Served before it is acknowledged: what it raises is of the office
    // served by DHCP.
    crate::vault_opened::serving_its_office(&at);
    acknowledging(
        &at,
        "vaulted.atomos.yaml",
        &[ON_A_POOL, SEALED_ACKNOWLEDGES].concat(),
    );
    signing_keys(&at.join("keys"));
    let own = vaulted_built(&at, &configuration);
    its_raw_disk(&at);
    let firmware = enrolled_firmware(&at.join("keys"), &at);
    let start = |tpm: &str| {
        Machine::start(
            &firmware,
            &at,
            &on_what_it_needs(
                &at,
                machine::Machine {
                    memory: atomos_qemu::machine::mebibytes(2048),
                    disks: vec![booted_from(&started_from(&at))],
                    cards: vec![vaulted_card(), vaulted_office()],
                    credentials: vec![setup_credential(&at, &machine_vault(&at, "vaulted"), &own)],
                    tpm: Some(Tpm::named(&at, tpm).expect("a name of the TPM's own")),
                    ..described(&at)
                },
            ),
        )
    };
    // Sealed by Setup's stand-in, and the start after: its pool open.
    let mut machine = start("tpm");
    let (_, first) = after_its_setup(&machine, Timeout::Boot.duration() * 2);
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
    drop(machine);
    for claim in ["journal:dataset", "vault:opened_by/tpm"] {
        assert!(claim_held(&first, claim), "{claim}:\n{}", tail(&first));
    }

    // Beside another TPM. A router's daemon asks some 400 claims, many
    // of them its networks' -- a card unplugged and put back among them --
    // and reached its summary after the boot's patience on the first run
    // of this test (2026-12-30): twice that.
    let mut machine = start("another-tpm");
    let said = machine
        .until(&["TESTD summary"], Timeout::Boot.duration() * 2)
        .plain();
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
    for line in [
        NOT_OPENED,
        NOTHING_GIVEN,
        NEVER_KEYED,
        KEPT_IN_MEMORY,
        RUNS_ON,
        "Failed to start atomos-early-unlock.service",
    ] {
        assert!(said.contains(line), "{line}:\n{}", tail(&said));
    }
    assert!(!said.contains(HALTED), "{}", tail(&said));
    assert!(!claim_held(&said, "journal:dataset"), "{}", tail(&said));
    for claim in SERVES_ITS_OFFICE {
        assert!(claim_held(&said, claim), "{claim}:\n{}", tail(&said));
    }
}

/// The member of a cluster of one: its file below the crate.
const MEMBER: &str = "data/machines/member/member.atomos.yaml";

/// The member's acknowledgement of having no backup, the one of its list,
/// which its fixture writes by the digest of its facts as the fixture has
/// them: taken out with its list, as the share changes them, and
/// acknowledged again ([`MEMBER_ACKNOWLEDGES`]).
const MEMBER_S_OWN: &str = "acknowledge:\n  - warning: data-without-backup\n    because: a \
                            test's member, whose disk is thrown away with the test\n    digest: \
                            7701a109d2b17fe8f3d867184b9e62dd971e22ec0a9e5b20b9a9cf5f0a55309e\n";

/// What the member beside a share raises, and why its test builds it
/// anyway, beside [`SEALED_ACKNOWLEDGES`].
const MEMBER_ACKNOWLEDGES: &[Acknowledged] = &[
    Acknowledged {
        warning: "data-without-backup",
        because: "a test's member, whose disk is thrown away with the test",
    },
    Acknowledged {
        warning: "root-over-ssh",
        because: "the test plants a dataset as root, with the key its build made",
    },
    Acknowledged {
        warning: "application-without-tests",
        because: "the reader stands for a share, whose start alone the test asks",
    },
    Acknowledged {
        warning: "pool-without-integrity",
        because: "the hypervisor keeps the virtual disk on redundant storage",
    },
];

/// The member fixture's line that keeps it awake, which a service of the
/// project's makes a consequence not to be written (Q-518).
const SLEEPS_NEVER: &str = "sleep: never  # the cluster's one member works through the night\n";

/// The member, its vault opened by its TPM, beside a share: a dataset of
/// its encrypted pool at `/srv/share`, and a service of the project's that
/// reads it -- what a share is to the machine, a service that cannot run
/// without a person's or a service's data -- reached as root over SSH, for
/// the plant.
fn member_beside_a_share(fixture: &str) -> String {
    let edited = fixture
        .replacen("unlock: hypervisor", "unlock: tpm", 1)
        .replacen(MEMBER_S_OWN, "", 1)
        // A machine that runs a service never sleeps: the line follows.
        .replacen(SLEEPS_NEVER, "", 1)
        .replacen(
            "    encrypted: true\n",
            "    encrypted: true\n    datasets:\n      - name: share\n        path: /srv/share\n",
            1,
        );
    assert!(
        edited.contains("unlock: tpm")
            && !edited.contains(MEMBER_S_OWN)
            && !edited.contains(SLEEPS_NEVER),
        "{edited}"
    );
    format!(
        "{edited}\nssh:\n  reachable_from: [lan]\n  users:\n    - user: root\n      keys: \
         [generate]\n\nservices:\n  - name: reader\n    command: [/usr/bin/sleep, infinity]\n    \
         reads: [/srv/share]\n"
    )
}

/// The member's test image, beside a share ([`member_beside_a_share`]),
/// built in `at` with k3s's binary pinned as its module pins it, the
/// stand-in for atomos Setup in it.
fn sealing_member_image(at: &Path) -> Vec<u8> {
    let configuration =
        changed_in_its_project(at, MEMBER, |fixture| member_beside_a_share(&fixture));
    admitted(at.as_os_str());
    acknowledging(
        at,
        "member.atomos.yaml",
        &[SEALED_ACKNOWLEDGES, MEMBER_ACKNOWLEDGES].concat(),
    );
    pinned_in_its_project(
        (at, &at.join("cache")),
        &["member"],
        &[PinnedDownload {
            name: atomos_modules::k3s::BINARY_NAME,
            pin: atomos_modulekit::download::Pin {
                url: atomos_modules::k3s::BINARY_URL.to_owned(),
                sha256: atomos_modules::k3s::SHA256.to_owned(),
                size: atomos_modules::k3s::SIZE,
            },
            bytes: None,
        }],
    );
    signing_keys(&at.join("keys"));
    built_answering(
        at,
        &configuration.display().to_string(),
        (false, None),
        &[PASSPHRASE],
    );
    fitted_for_a_test(
        at,
        &configuration,
        &std::fs::read(output(at, "efi")).expect("the UKI"),
        &[],
    )
}

/// What systemd says of each unit skipped by the unit module's rule where
/// its dataset's mount was skipped, naming the condition unmet it asked
/// first: k3s, on the cluster's dataset; the share's reader, on its own
/// state's -- written after the share's, and asked before it (systemd
/// prepends each condition it reads; read on this test's run of
/// 2026-12-31).
const SKIPPED: [&str; 2] = [
    "unmet condition check ConditionPathIsMountPoint=/var/lib/rancher/k3s",
    "reader.service - The service reader, which the configuration declares skipped, unmet \
     condition check ConditionPathIsMountPoint=/var/lib/reader",
];

/// What systemd says of each where its dataset's mount failed under it --
/// the pool's key failed with the vault, or the dataset held: its
/// requirement stops it before the rule is asked.
const FAILED_UNDER: [&str; 2] = [
    "Dependency failed for k3s.service",
    "Dependency failed for reader.service",
];

/// What started on memory where its dataset is not mounted, had nothing
/// stopped it: k3s, the share's reader.
const NEVER_STARTED: [&str; 2] = ["Started k3s.service", "Started reader.service"];

/// A start of the member that runs on without its pool, its units on the
/// pool not started as `how` says: none of them started, never halted, the
/// machine up.
fn ran_on_without_its_pool(said: &Said, start: &str, how: [&str; 2]) {
    for line in how.into_iter().chain([RUNS_ON]) {
        assert!(said.contains(line), "{start}: {line}:\n{}", tail(said));
    }
    for line in NEVER_STARTED.into_iter().chain([HALTED]) {
        assert!(!said.contains(line), "{start}: {line}:\n{}", tail(said));
    }
}

/// The member started beside `tpm` with its datasets shut, until systemd
/// has said each of `how` and the machine up -- not its daemon's summary,
/// which the claims of a cluster that is not there hold back by their own
/// time, k3s's start asked again for up to eleven minutes
/// (`k3s:apart_from_the_start`).
fn shut(member: &SealedDisk<'_>, tpm: &str, how: [&str; 2]) -> Said {
    member.started_until(&member.own, tpm, &[how[0], how[1], RUNS_ON])
}

/// Root's steps on the running member: k3s and its authorities stopped,
/// the cluster's dataset moved aside, and a plain one made in its place
/// under its name, its mount properties the same (attack-r21-1).
const PLANT_K3S: &str = r#"
exec 2>&1
systemctl stop k3s.service atomos-k3s-authorities.service; echo "stop=$?"
systemctl stop var-lib-rancher-k3s.mount; echo "unmounted=$?"
ds=data/atomos-k3s
mp=$(zfs get -H -o value mountpoint "$ds"); cm=$(zfs get -H -o value canmount "$ds")
zfs unmount "$ds" 2>/dev/null
zfs rename "$ds" "$ds-aside"; echo "rename=$?"
zfs create -o encryption=off -o mountpoint="$mp" -o canmount="$cm" "$ds"; echo "create=$?"
sync
"#;

/// Verifies: M7.34, REQ-ZFS-22. Technique: scenario. Oracle: observation
/// (what systemd, the early unit and the pool's acts say, and the claims
/// the member answers of itself where it runs as it ships).
///
/// No service starts on an empty tree in place of a person's or a
/// service's data (D-20261225-0413-3; the coordinator's ruling of
/// 2026-12-30 22:13): the member of a cluster of one, its encrypted pool
/// sealed to its TPM, beside a share -- a dataset of its pool and the
/// project's service that reads it. Sealed and started as it ships, k3s
/// runs. Beside another TPM, neither k3s nor the share's reader starts on
/// memory: the pool's key fails with the vault, each mount under them, and
/// systemd says each stopped by it; the way back is on the console, the
/// machine up. Under another Secure Boot state, where the vault's gate ends
/// with its declared success and the mounts are skipped -- which satisfies
/// a requirement -- each is skipped by the unit module's rule alone, said
/// by systemd. Then `atomos-k3s` planted plain (attack-r21-1): beside its
/// own TPM, the pool proven and held, said at the planted name, and
/// neither started; beside another TPM, the same.
#[test]
fn a_member_whose_datasets_are_shut_starts_neither_k3s_nor_its_share_on_memory() {
    let at = workspace();
    let image = sealing_member_image(&at);
    installed_on(&at, &started_from(&at), &image);
    let member = SealedDisk {
        at: &at,
        own: enrolled_firmware(&at.join("keys"), &at),
        handed: vec![{
            let (vault, own) = machine_own(&at, "member");
            setup_credential(&at, &vault, &own)
        }],
        measured: true,
    };
    let (mut machine, _) = member.start(&member.own, "tpm");
    let (_, first) = after_its_setup(&machine, Timeout::Boot.duration() * 2);
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
    nothing_failed_to_start(&first, &machine);
    drop(machine);
    for claim in ["k3s:running", "vault:opened_by/tpm"] {
        assert!(claim_held(&first, claim), "{claim}:\n{}", tail(&first));
    }

    // Beside another TPM the vault's gate fails, and with it the pool's
    // key: the mounts fail under k3s and the reader.
    let beside = shut(&member, "another-tpm", FAILED_UNDER);
    ran_on_without_its_pool(&beside, "another TPM", FAILED_UNDER);
    for line in [NOT_OPENED, THE_WAY_BACK] {
        assert!(beside.contains(line), "{line}:\n{}", tail(&beside));
    }
    // Under another Secure Boot state the vault's gate ends with its
    // declared success and the pool's key is not asked: the mounts are
    // skipped, which satisfies a requirement, and the rule alone keeps
    // k3s and the reader off the empty directories.
    let elsewhere = SealedDisk {
        at: &at,
        own: another_db(&at, &at.join("keys")),
        handed: Vec::new(),
        measured: member.measured,
    };
    let measured = shut(&elsewhere, "tpm", SKIPPED);
    ran_on_without_its_pool(&measured, "another Secure Boot state", SKIPPED);
    for line in FAILED_UNDER {
        assert!(!measured.contains(line), "{line}:\n{}", tail(&measured));
    }

    let (mut machine, port) = member.start(&member.own, "tpm");
    let shipped = machine
        .until(&["TESTD summary"], Timeout::Boot.duration() * 2)
        .plain();
    assert!(claim_held(&shipped, "k3s:running"), "{}", tail(&shipped));
    let (ran, said) = logged_in_as("root", port, &at.join("keys/ssh-root"), PLANT_K3S);
    assert!(ran && said.contains("create=0"), "{said}");
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
    drop(machine);

    let planted = "the dataset data/atomos-k3s of the pool data is not as this image declares \
                   it: it is not encrypted";
    // The pool held: each mount on it fails by its assertion under k3s and
    // the reader.
    for (tpm, start) in [
        ("tpm", "planted, its own TPM"),
        ("another-tpm", "planted, another TPM"),
    ] {
        let said = shut(&member, tpm, FAILED_UNDER);
        ran_on_without_its_pool(&said, start, FAILED_UNDER);
        assert!(said.contains(planted), "{start}:\n{}", tail(&said));
    }
}
