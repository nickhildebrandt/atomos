// SPDX-License-Identifier: Apache-2.0

//! An encrypted first pool on a machine its TPM opens (Q-399, decision 0258
//! as amended 2026-12-23), stage 3: the early key is HKDF-SHA256 of the
//! vault's unlock key K, which the TPM keeps, derived at every start and
//! kept nowhere. atomos Setup -- stood in for by the test image's program,
//! at the first start alone -- seals K once, and the machine starts again.
//! From then on the early unit opens the seal before any pool is read, the
//! barrier measures `atomos-pools` into PCR 11, which ends the moment the
//! seal opens in, and only then is the pool imported, by the identity the
//! ESP keeps; the keyring takes K from the early unit and never asks the
//! TPM, which refuses the seal to root once the pool is read (roadmap
//! M4.60): the installed system's first start creates the pool and makes
//! the journal's and the device vault's datasets with the key it derived;
//! the start after derives the same key from the same seal, and opens them,
//! making nothing.
//!
//! Where the hypervisor hands the vault's passphrase, the device's key is
//! its own too (decision 0258 as amended 2026-12-27): the stand-in wraps it
//! under the image's key, and two installations of one image open no pool
//! of the other.

use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use atomos_journal::message::test_setup::TEST_SETUP_KEY_MADE;
use atomos_modules::systemd::CONSOLE_AGENT;
use atomos_qemu::machine;
use atomos_test_image::fitting::Laid;
use atomos_testkit::qemu::{
    self, Machine, Machines, Said, asked, booted_from, card, credential, described, plain,
    user_network, workspace,
};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::{
    claim_held, it_handed_over, nothing_failed_to_start, reported, tail,
};
use crate::acceptance::building::{
    Starting, around, built_answering, enrolled_firmware, fitted_for_a_test, its_raw_disk,
    listed_on, output, shipped, signed_as_built, signing_keys, staged_unlock_key, started_from,
};
use crate::acceptance::kept::{kept_in_its_project, machine_vault, vault_secret};
use crate::acceptance::slots::{of_the_start, on_the_esp};
use crate::acceptance::vaulted::PASSPHRASE;
use crate::common::administrator::acknowledging;
use crate::common::fixtures::{SEALED_ACKNOWLEDGES, kept_encrypted, kept_unlocked_by};

/// The memory each machine of these tests is started with, in mebibytes:
/// what each test declares it at, one machine started after the other.
const MEMORY: std::num::NonZeroU64 = machine::mebibytes(2048);

// The same machine where its early key does not open -- another Secure
// Boot state, another TPM, on trial -- and where plain datasets were put
// under its encrypted ones' names: it runs on, nothing of the pool mounted
// (Q-499, decision 0152 §7 as amended 2026-12-30, attack-r20).
#[path = "unsealed.rs"]
mod unsealed;

/// What the stand-in for atomos Setup says once the seal is on the ESP, by
/// its message's name.
static SEALED_BY_THE_STAND_IN: LazyLock<String> =
    LazyLock::new(atomos_test_image::fitting::setup_installed);

/// What the stand-in for atomos Setup says before the fingerprint of the
/// device's key it made, by its message's name.
static KEY_MADE: LazyLock<String> = LazyLock::new(|| {
    format!(
        "[{}] {}",
        TEST_SETUP_KEY_MADE.id,
        atomos_test_world::DEVICE_KEY_MADE
    )
});

/// The claims of the early key and of the vault its hypervisor's
/// passphrase opens with the device's own key, each held at both starts:
/// the barrier before the pools among them, taken on every way (roadmap
/// M4.60).
const HELD_HANDED: [&str; 7] = [
    "storage:early_encrypted/data",
    "storage:early_key_prompted/data",
    "storage:early_order/data",
    "storage:encrypted/data",
    "vault:opened_by/hypervisor",
    "vault:held_open/hypervisor",
    "vault:closed_before_the_pools",
];

/// What the kernel says where the machine halts, as an early key given and
/// not loaded made it until decision 0152 §7 was amended on 2026-12-30.
const HALTED: &str = "reboot: System halted";

/// What a start whose early key was given and refused by its pool -- the
/// pool another installation's -- said: the key's act failed, said, and
/// the machine ran on, nothing of the pool mounted and never halted
/// (Q-499; decision 0152 §7 as amended 2026-12-30). Its daemon sums up.
fn refused_and_running_on(said: &Said, lines: &[&str]) {
    for line in lines
        .iter()
        .chain(&["Failed to start atomos-early-key.service"])
    {
        assert!(said.contains(line), "{line}:\n{}", tail(said));
    }
    assert!(!said.contains(HALTED), "{}", tail(said));
    for claim in OPENED_ONLY_WITH_ITS_KEY {
        assert!(
            !claim_held(said, claim),
            "{claim} held under another's key:\n{}",
            tail(said)
        );
    }
}

/// What `machine` -- started where atomos Setup's stand-in seals or wraps
/// the device's key -- said once the start that holds the key had its
/// daemon sum up, within `patience`: all of it, its console in its words
/// and its daemon's transcript; and what that start said after the
/// stand-in's line ([`of_the_start`]).
///
/// The stand-in runs before `sysinit.target`, so before the daemon of its
/// start; where the TPM opens the vault it starts the machine again as it
/// succeeds, before that daemon ever starts, and where a passphrase opens
/// it the start goes on. As its line is on the console, its start's daemon
/// has said nothing: the transcript from then on is the start's that holds
/// the key -- the one after, or the same going on -- alone.
fn after_its_setup(machine: &Machine, patience: std::time::Duration) -> (Said, Said) {
    let waited = std::time::Instant::now();
    let from = machine
        .waiting_for(
            &format!("{:?}", *SEALED_BY_THE_STAND_IN),
            patience,
            |said| plain(said).contains(SEALED_BY_THE_STAND_IN.as_str()),
        )
        .transcript()
        .len();
    let said = machine
        .waiting_for(
            &format!("TESTD summary after {:?}", *SEALED_BY_THE_STAND_IN),
            patience.saturating_sub(waited.elapsed()),
            |said| said.transcript()[from..].contains("TESTD summary"),
        )
        .plain();
    let after = of_the_start(&said, &SEALED_BY_THE_STAND_IN, from);
    (said, after)
}

/// The claims of the early key and of the vault the TPM opens, each held at
/// both starts: among them the barrier before the pools taken, and the seal
/// refused to root once the pool is read (roadmap M4.60).
const HELD: [&str; 8] = [
    "storage:early_encrypted/data",
    "storage:early_key_prompted/data",
    "storage:early_order/data",
    "storage:encrypted/data",
    "vault:opened_by/tpm",
    "vault:held_open/tpm",
    "vault:closed_before_the_pools",
    "vault:seal_shut/tpm",
];

/// Verifies: REQ-VAULT-357. Technique: state-transition, scenario.
/// Oracle: D-20261230-0009 (no machine's start asks for anything) and the
/// claims the machine answers of itself.
#[test]
fn an_encrypted_pool_its_tpm_opens_derives_one_early_key_at_every_start() {
    let _machines = qemu::declared(Machines::of(1, MEMORY, machine::Display::OF_A_MACHINE));
    // State transition over two starts of one disk and one TPM after
    // Setup's: created, then opened. The oracle: the claims the machine
    // answers of itself -- each early dataset its own encryption root,
    // `aes-256-gcm`, its key raw, available and given at the prompt -- and
    // what the stand-in, the early unit, the keyring and systemd say.
    let at = workspace();
    sealing_kept_machine(&at);
    // What the stand-in for atomos Setup seals at the first start: the
    // unlock key, derived on this side once. Handed at both starts, as a
    // machine is handed what it is; sealed once.
    let staged = staged_unlock_key(
        &at.join("setup.credential"),
        &machine_vault(&at, "kept"),
        &vault_secret(&at, "machines/kept/passphrase"),
    );
    let start = || {
        Machine::start(
            &enrolled_firmware(&at.join("keys"), &at),
            &at,
            &machine::Machine {
                memory: MEMORY,
                disks: vec![booted_from(&started_from(&at))],
                // The kept fixture's `lan` is on the card in slot 0x10:
                // without it the hardware is read short of what the version
                // needs, and its recorder fails.
                cards: vec![card("52:54:00:00:06:01", Some(0x10), user_network())],
                credentials: vec![staged.clone()],
                ..described(&at)
            },
        )
    };
    let held = |said: &Said, machine: &Machine, which: &str| {
        let answered = reported(said);
        for claim in HELD {
            assert!(
                answered
                    .iter()
                    .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
                "{claim} was not answered at the {which} start:\n{}",
                tail(said)
            );
        }
        // The early unit opens the seal, once, and hands the keyring the
        // key: the keyring does not ask the TPM again. It opens it from the
        // record's set where one was begun, else from the tree's.
        let opened = super::vault_sealed::OPENED_FROM;
        assert_eq!(
            said.matches(opened).count(),
            1,
            "the seal was not opened once at the {which} start:\n{}",
            tail(said)
        );
        the_seal_closed_before_the_pool(said, which);
        // A unit of `Type=notify`: started once it said it was ready, the
        // early key derived; one that failed is `nothing_failed_to_start`'s.
        assert!(
            said.contains("Started atomos-early-unlock.service"),
            "the early unit did not start at the {which} start:\n{}",
            tail(said)
        );
        nothing_failed_to_start(said, machine);
        // A machine with a person starts with nothing typed and nothing
        // asked (REQ-VAULT-357, D-20261230-0009: no start PIN). systemd's
        // console agent watches for a question from the start, and starts
        // its service, or the wall agent's, only for one there: a unit that
        // asked anything at the start would start it. The pool's dataset of
        // homes opens with the pool's key at the start -- a person's own key,
        // opened at that person's sign-in, is roadmap M6.27's, which makes
        // this claim name the person's key once it is built.
        assert!(
            said.contains(&format!("Started {CONSOLE_WATCH}")),
            "the console agent's watch did not start at the {which} start:\n{}",
            tail(said)
        );
        for agent in [CONSOLE_AGENT, WALL_AGENT] {
            assert!(
                !said.contains(agent),
                "a question was asked at the {which} start, {agent} ran:\n{}",
                tail(said)
            );
        }
        let home = OPENED_ONLY_WITH_ITS_KEY[1];
        assert!(
            answered
                .iter()
                .any(|line| line.starts_with(&format!("TESTD ok {home} "))),
            "{home} was not answered at the {which} start:\n{}",
            tail(said)
        );
    };

    let mut machine = start();
    let (started, first) = after_its_setup(&machine, Timeout::Boot.duration() * 2);
    assert!(
        started.contains(SEALED_BY_THE_STAND_IN.as_str()),
        "the stand-in for atomos Setup sealed nothing:\n{}",
        tail(&started)
    );
    it_handed_over(&first);
    assert!(
        started.contains("creating the pool data"),
        "the pool was not created:\n{}",
        tail(&started)
    );
    held(&first, &machine, "first");
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
    drop(machine);

    // The start after: the same seal opened by the same TPM, nothing sealed
    // or made again -- the datasets the first start made open with the key
    // this one derives.
    let mut machine = start();
    let again = machine
        .until(&["TESTD summary"], Timeout::Boot.duration())
        .plain();
    for made in [SEALED_BY_THE_STAND_IN.as_str(), "creating the pool"] {
        assert!(!again.contains(made), "{made}:\n{}", tail(&again));
    }
    held(&again, &machine, "second");
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
}

/// The units of the kept machine's encrypted pool `data` and of its vault,
/// each of which its start into atomos Setup pulls in -- the local
/// filesystems pull in the pool's, and those the vault's -- and each of
/// which is skipped there by a condition.
const KEPT_OUT_OF_SETUP: [&str; 13] = [
    "atomos-pool-create-data.service",
    "atomos-pool-import-data.service",
    "atomos-pool-reserve-data.service",
    "atomos-early-unlock.service",
    "atomos-early-key.service",
    "var-log-journal.mount",
    "var-lib-systemd-timers.mount",
    "var-lib-systemd-timesync.mount",
    "var-lib-atomos\\x2dkeyring-vault.mount",
    "atomos-pool-key-data.service",
    "srv-home.mount",
    "atomos-vault-opened.service",
    "atomos-keyring.service",
];

/// Of [`KEPT_OUT_OF_SETUP`], the units kept out by Setup's own condition
/// alone, which systemd names as it skips them.
const SKIPPED_FOR_SETUP: [&str; 3] = [
    "atomos-early-unlock.service",
    "atomos-vault-opened.service",
    "atomos-keyring.service",
];

/// What atomos Setup's install program says as it refuses a machine whose
/// vault opens at boot, until Setup makes the device's own key
/// (`atomos_installer::installation::not_keyed_yet`, 06-setupseals).
const NOT_KEYED_YET: &str = "nothing has been written (`unbuilt-tpm-staging`)";

/// What PID 1 says once every job of the start it was asked for has ended:
/// nothing it pulled in is started, skipped or failed after it.
const STARTED_WHOLE: &str = "systemd[1]: Startup finished in ";

#[test]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn an_encrypted_first_pool_its_tpm_opens_starts_nothing_of_its_pool_or_vault_in_setup() {
    // Requirement: decision 0260 point 4 and Q-370 as amended -- atomos
    // Setup's own boot of an image whose first pool is encrypted and whose
    // vault its TPM opens reaches Setup's target, nothing of the pool's and
    // nothing of the vault's started there: no unit failed, none whose
    // dependency failed, no halt (setupearlyunit; encryptmeasure's run C2
    // halted 7 s in, its run C3 failed the vault's gate). Technique:
    // scenario -- the machine's UKI made a test image of the daemon alone,
    // no stand-in for Setup in it, as the test images a medium starts are;
    // on its disk laid out as `atomos test` lays a machine's whose vault
    // opens at boot (every installer refuses it), started into its own
    // Setup entry, as a person chooses it in the boot menu
    // (`atomos machine setup`'s start). Oracle: systemd's own words on the
    // console, read once its start has ended whole -- every target reached,
    // every unit skipped by its condition, every failure -- and Setup's
    // program, which runs and says why it installs nothing yet.
    let _machines = qemu::declared(Machines::of(1, MEMORY, machine::Display::OF_A_MACHINE));
    let at = workspace();
    sealing_kept_built(&at);
    let uki = std::fs::read(output(&at, "efi")).expect("the UKI the build wrote");
    let daemon = std::fs::read(shipped("atomos-testd")).expect("the daemon");
    let alone = signed_as_built(
        &at,
        &atomos_test_image::tested(
            &uki,
            &atomos_test_image::fitting::TestFitting::alone(&daemon),
        )
        .unwrap_or_else(|why| panic!("the image made from it for a test: {why}")),
    );
    installed_on(&at, &started_from(&at), &alone);
    let entry = setup_entry(&at);
    let run = at.join("setup");
    std::fs::create_dir_all(&run).expect("a directory for the start");
    let firmware =
        enrolled_firmware(&at.join("keys"), &run).changed(&run, "setup.vars.fd", |store| {
            store
                .set(
                    "LoaderEntryOneShot",
                    super::installed_by_setup::LOADER_VARIABLES,
                    atomos_qemu::variables::BOOT,
                    &super::installed_by_setup::utf_16(&entry),
                )
                .expect("room");
        });
    let machine = Machine::start(
        &firmware,
        &run,
        &machine::Machine {
            memory: MEMORY,
            disks: vec![booted_from(&started_from(&at))],
            cards: vec![card("52:54:00:00:06:01", Some(0x10), user_network())],
            ..described(&run)
        },
    );
    let said = machine
        .waiting_for(
            &format!("{STARTED_WHOLE:?} and {NOT_KEYED_YET:?}, or {HALTED:?}"),
            Timeout::Boot.duration() * 2,
            |said| {
                let said = plain(said);
                said.contains(HALTED)
                    || (said.contains(STARTED_WHOLE) && said.contains(NOT_KEYED_YET))
            },
        )
        .plain();
    eprintln!("{said}");
    assert!(
        !said.contains(HALTED),
        "Setup's start halted:\n{}",
        tail(&said)
    );
    // Setup's target, and no target past the system's initialisation.
    let (targets, after) = super::installed_by_setup::setup_s_target_reached(&said);
    for target in after {
        assert!(
            super::installed_by_setup::SYSINIT.contains(&target),
            "{target} was reached after Setup's target: {targets:?}"
        );
    }
    let skipped = |unit: &str, condition: &str| {
        said.lines().any(|line| {
            line.contains(&format!("systemd[1]: {unit} - "))
                && line.contains(&format!(" skipped, unmet condition check {condition}"))
        })
    };
    for unit in KEPT_OUT_OF_SETUP {
        assert!(
            skipped(unit, ""),
            "{unit} was not skipped:\n{}",
            tail(&said)
        );
    }
    let (key, value) = atomos_init::boot::SETUP_PARAMETER;
    let setup = format!("ConditionKernelCommandLine=!{key}={value}");
    for unit in SKIPPED_FOR_SETUP {
        assert!(skipped(unit, &setup), "{unit}: {setup}:\n{}", tail(&said));
    }
    nothing_failed_to_start(&said, &machine);
    let failed: Vec<&str> = said
        .lines()
        .filter(|line| line.contains("Dependency failed for"))
        .collect();
    assert!(failed.is_empty(), "{failed:?}:\n{}", tail(&said));
    // Ended, not shut down: Setup starts no logind, which alone answers the
    // power button.
    drop(machine);
}

/// That the start `said` opened the seal, then measured `atomos-pools` into
/// PCR 11, then read the pool -- created, where it is new, and imported --
/// as systemd and the early unit say it on the console (roadmap M4.60): the
/// moment the seal opens in is over before anything of a pool is read. Each
/// place is that of systemd's own line, `systemd[1]: `, as the keyring's is:
/// its status lines on the console shorten a long unit's name and not a
/// short one's, and come before the journal's (the red of 2027-01-01).
fn the_seal_closed_before_the_pool(said: &str, which: &str) {
    let at = |line: &str| {
        said.find(line).unwrap_or_else(|| {
            panic!(
                "{line:?} was not said at the {which} start:\n{}",
                tail(said)
            )
        })
    };
    let opened = at(&super::vault_sealed::opened_by_the_tpm());
    let closed = at("systemd[1]: Finished atomos-pcrphase-pools.service");
    for read in [
        "systemd[1]: Starting atomos-pool-create-data.service",
        "systemd[1]: Starting atomos-pool-import-data.service",
    ] {
        let read = at(read);
        assert!(
            opened < closed && closed < read,
            "opened at {opened}, closed at {closed}, read at {read}, at the {which} start:\n{}",
            tail(said)
        );
    }
}

/// systemd's watch for a question at the console, which starts its agent,
/// [`CONSOLE_AGENT`], whenever one is there: started at every start.
const CONSOLE_WATCH: &str = "systemd-ask-password-console.path";

/// systemd's agent that forwards a question to every login, started by its
/// own watch whenever one is there.
const WALL_AGENT: &str = "systemd-ask-password-wall.service";

/// The claims that hold only where the pool opened with its own key: the
/// journal's early dataset mounted, and a declared dataset of the pool,
/// under a key of the pool's own.
const OPENED_ONLY_WITH_ITS_KEY: [&str; 2] = ["journal:dataset", "storage:owned/srv/home"];

/// What the keyring says before the fingerprint of the device's own key it
/// opened the vault with (`atomos_keyring::sealed::DEVICE_KEY`).
const OPENED_ON_THE_DEVICE: &str =
    "the vault is opened with this device's own key, its fingerprint ";

/// The ID of Setup's entry on the disk laid out at `at`: an entry file of
/// its own beside its version's system entry (`atomos_image::entries`),
/// named by the version the build recorded -- once the UKI's Setup profile's
/// kernel line is seen to name Setup's target, so that a start into any
/// other entry says so here, not as a halt.
fn setup_entry(at: &Path) -> String {
    let record = std::fs::read_to_string(output(at, "manifest.json")).expect("the record");
    let recorded = atomos_engine::manifest::version(&record)
        .unwrap_or_else(|| panic!("a record that names its version: {record}"));
    let version = atomos_image::entries::Version::new(&recorded).expect("a version");
    let entry = atomos_image::entries::id(version, atomos_image::entries::Kind::Setup);
    let laid = atomos_image::read::image(&its_raw_disk(at)).expect("the disk laid out");
    let setup = atomos_image::uki::carried_in(
        &laid.uki,
        atomos_image::uki::Section::Cmdline,
        atomos_image::pcr::SETUP_PROFILE,
    )
    .expect("the Setup profile's kernel line");
    let setup = String::from_utf8_lossy(setup);
    assert!(
        setup
            .split_whitespace()
            .any(|word| word == format!("systemd.unit={}", atomos_init::boot::SETUP_TARGET)),
        "the Setup profile's kernel line names Setup's target: {setup}"
    );
    entry
}

/// The fingerprint said after `prefix` in `said`, at its every saying,
/// each the 32 hexadecimal digits it is written as.
fn fingerprints(said: &str, prefix: &str) -> Vec<String> {
    said.match_indices(prefix)
        .map(|(at, _)| {
            let after = &said[at + prefix.len()..];
            let fingerprint: String = after.chars().take_while(char::is_ascii_hexdigit).collect();
            assert_eq!(fingerprint.len(), 32, "a fingerprint: {after:.40}");
            fingerprint
        })
        .collect()
}

/// One installation of the image: its directory -- its TPM's state, its
/// firmware's variables, its console -- and its disk.
struct Installation {
    directory: PathBuf,
    disk: PathBuf,
}

impl Installation {
    /// An installation of `image` in `at/<name>`, on a disk of its own.
    fn of(at: &Path, name: &str, image: &[u8]) -> Self {
        let directory = at.join(name);
        std::fs::create_dir_all(&directory).expect("a directory of its own");
        let disk = directory.join("disk.qcow2");
        installed_on(at, &disk, image);
        Self { directory, disk }
    }

    /// Started in `firmware` on its own TPM, `handed` what the stand-in for
    /// atomos Setup takes and what opens its vault, until testd sums up:
    /// what it said, its console in its words and its daemon's transcript.
    fn started(
        &self,
        firmware: &atomos_testkit::qemu::Firmware,
        handed: &[machine::Credential],
        patience: std::time::Duration,
    ) -> Said {
        let mut machine = self.machine(firmware, handed);
        let said = machine.until(&["TESTD summary"], patience).plain();
        machine
            .power_off(Timeout::Boot.duration())
            .unwrap_or_else(|why| panic!("{why}"));
        said
    }

    /// Started as [`Self::started`] starts it, the first time: atomos
    /// Setup's stand-in's start, and the start after it, until its testd
    /// sums up ([`after_its_setup`]): what it said, and what the start after
    /// said.
    fn set_up(
        &self,
        firmware: &atomos_testkit::qemu::Firmware,
        handed: &[machine::Credential],
        patience: std::time::Duration,
    ) -> (Said, Said) {
        let mut machine = self.machine(firmware, handed);
        let said = after_its_setup(&machine, patience);
        machine
            .power_off(Timeout::Boot.duration())
            .unwrap_or_else(|why| panic!("{why}"));
        said
    }

    /// The machine of [`Self::started`], started.
    fn machine(
        &self,
        firmware: &atomos_testkit::qemu::Firmware,
        handed: &[machine::Credential],
    ) -> Machine {
        Machine::start(firmware, &self.directory, &self.described(handed))
    }

    /// The description of the machine of [`Self::started`], `handed` its
    /// credentials.
    fn described(&self, handed: &[machine::Credential]) -> machine::Machine {
        machine::Machine {
            memory: MEMORY,
            disks: vec![booted_from(&self.disk)],
            cards: vec![card("52:54:00:00:06:01", Some(0x10), user_network())],
            credentials: handed.to_vec(),
            ..described(&self.directory)
        }
    }

    /// Installed and started twice -- atomos Setup's start, which makes
    /// the device's key and seals or wraps it, then the start after it: the
    /// fingerprint the stand-in said it made, which the keyring opened the
    /// vault with at each of both starts, every claim of `held` held.
    fn installed(
        &self,
        firmware: &atomos_testkit::qemu::Firmware,
        handed: &[machine::Credential],
        held: &[&str],
    ) -> String {
        let (first, sealed) = self.set_up(firmware, handed, Timeout::Boot.duration() * 2);
        let made = fingerprints(&first, &KEY_MADE);
        assert_eq!(made.len(), 1, "one key made:\n{}", tail(&first));
        let again = self.started(firmware, handed, Timeout::Boot.duration());
        for (said, which) in [(&sealed, "first"), (&again, "second")] {
            let opened = fingerprints(said, OPENED_ON_THE_DEVICE);
            assert!(
                !opened.is_empty(),
                "the {which} start opened no vault on the device:\n{}",
                tail(said)
            );
            assert!(
                opened.iter().all(|one| *one == made[0]),
                "the {which} start: {opened:?} against {made:?}"
            );
            for claim in held.iter().chain(&OPENED_ONLY_WITH_ITS_KEY) {
                assert!(
                    claim_held(said, claim),
                    "{claim} at the {which} start:\n{}",
                    tail(said)
                );
            }
        }
        made[0].clone()
    }

    /// The bytes of the file at `place` on its disk's ESP.
    fn read_on_the_esp(&self, place: &str) -> Vec<u8> {
        let read = self.directory.join("esp.read");
        on_the_esp(
            &self.disk,
            &[(
                "/usr/bin/mcopy",
                vec![
                    "-o".to_owned(),
                    format!("::{place}"),
                    read.display().to_string(),
                ],
            )],
        );
        let bytes = std::fs::read(&read).expect("read from the ESP");
        std::fs::remove_file(&read).expect("the copy removed");
        bytes
    }

    /// `bytes` written at `place` on its disk's ESP, over what is there.
    fn written_on_the_esp(&self, place: &str, bytes: &[u8]) {
        let written = self.directory.join("esp.written");
        std::fs::write(&written, bytes).expect("written");
        on_the_esp(
            &self.disk,
            &[(
                "/usr/bin/mcopy",
                vec![
                    "-o".to_owned(),
                    written.display().to_string(),
                    format!("::{place}"),
                ],
            )],
        );
        std::fs::remove_file(&written).expect("the copy removed");
    }
}

/// The seal and the master wrap on an ESP, as the ESP's own paths: the wrap
/// is `master` beside the seal (`atomos_tpm::device::beside`), named here
/// again as the test's own reading of the layout.
fn sealed_places() -> [String; 2] {
    beside_the_seal(["vault.tpm", "master"])
}

/// The key wrap and the master wrap on an ESP, as the ESP's own paths:
/// `unlock` and `master` beside the seal (`atomos_tpm::device`), named here
/// again as the test's own reading of the layout.
fn wrapped_places() -> [String; 2] {
    beside_the_seal(["unlock", "master"])
}

/// The files `names` beside the seal on an ESP, as the ESP's own paths.
fn beside_the_seal(names: [&str; 2]) -> [String; 2] {
    let seal = Path::new(atomos_config::schema::vault::SEALED);
    names.map(|name| {
        seal.with_file_name(name)
            .strip_prefix("/efi")
            .expect("on the ESP")
            .display()
            .to_string()
    })
}

#[test]
fn two_installations_of_one_image_each_make_a_key_of_their_own_and_open_no_pool_of_the_other() {
    let _machines = qemu::declared(Machines::of(1, MEMORY, machine::Display::OF_A_MACHINE));
    // Pairwise, two installations of one image (D-20261224-0120, decision
    // 0258 as amended 2026-12-24, REQ-VAULT-282, REQ-VAULT-283): each on a
    // disk and a TPM of its own, atomos Setup's stand-in makes each a key
    // -- its fingerprint said, never the key -- and the keyring opens the
    // vault with it at every start, the encrypted pool's early datasets
    // made and opened under it. The oracle: the two fingerprints differ,
    // and the one machine's seal and master wrap, laid on the other's disk
    // and opened by its own TPM, open the seal and not the other's pool.
    // The breaker is that crossed start: it gives the second's disk the
    // first's key, as a Setup that gave both one key would, and the
    // second's pool, opened at its own starts, refuses it.
    let at = workspace();
    let image = sealing_kept_image(&at);
    let staged = staged_unlock_key(
        &at.join("setup.credential"),
        &machine_vault(&at, "kept"),
        &vault_secret(&at, "machines/kept/passphrase"),
    );
    let firmware = enrolled_firmware(&at.join("keys"), &at);
    let one = Installation::of(&at, "one", &image);
    let two = Installation::of(&at, "two", &image);
    let handed = std::slice::from_ref(&staged);
    let first = one.installed(&firmware, handed, &HELD);
    let second = two.installed(&firmware, handed, &HELD);
    assert_ne!(first, second, "two installations of one image share a key");

    // The breaker: the first's seal and master wrap on the second's disk,
    // opened by the first's TPM -- the second's disk given the first's
    // key: the first's seal opens, and the early key derived from it is
    // given, and the second's pool -- its early datasets made under the
    // second's key -- refuses it. An early key given and not loaded fails
    // its act, said, and the machine runs on without the pool (decision
    // 0152 §7 as amended 2026-12-30), so the crossed start is summed up.
    let crossed = Installation {
        directory: one.directory.clone(),
        disk: two.disk.clone(),
    };
    for place in sealed_places() {
        crossed.written_on_the_esp(&place, &one.read_on_the_esp(&place));
    }
    // And the second's machine record zeroed, which would otherwise hand
    // on its own seal before the tree's (decision 0304 §3).
    crate::acceptance::esp::records_zeroed(&crossed.disk);
    let said = crossed.started(&firmware, handed, Timeout::Boot.duration());
    let opened = format!(
        "the vault's unlock key is opened by the TPM from {}",
        atomos_config::schema::vault::SEALED
    );
    refused_and_running_on(
        &said,
        &[
            &opened,
            "atomos-early-key.service was given the early key",
            // ZFS's answer to a wrong key, EACCES.
            "loading the key of data/atomos-journal: Permission denied",
        ],
    );
}

/// The pool the early key is for, as the ESP's record of the pools the
/// machine created names it (`atomos_config::schema::storage::RECORD`).
const POOL: &str = "data";

/// `record` -- the ESP's record of the pools the machine created, a line
/// each, `<pool> <guid>` -- with [`POOL`]'s GUID another: one more, as a
/// pool of that name another machine, or an attacker, created would have.
fn another_identity(record: &str) -> String {
    use std::fmt::Write as _;

    let crafted = record.lines().fold(String::new(), |mut crafted, line| {
        let _ = match line.split_once(' ') {
            Some((pool, guid)) if pool == POOL => {
                let guid: u64 = guid.trim().parse().expect("a GUID, as a number");
                writeln!(crafted, "{pool} {}", guid.wrapping_add(1))
            }
            _ => writeln!(crafted, "{line}"),
        };
        crafted
    });
    assert_ne!(crafted, record, "the record names {POOL}: {record}");
    crafted
}

/// `listed` -- the ESP's list of the pools' members, a line each,
/// `<pool>:<n> <partition GUID> <transport>` -- with each of [`POOL`]'s
/// members listed by another GUID: its last digit another, as a list
/// naming a partition somebody else put in would have it.
fn another_member(listed: &str) -> String {
    use std::fmt::Write as _;

    let crafted = listed.lines().fold(String::new(), |mut crafted, line| {
        let words: Vec<&str> = line.split(' ').collect();
        let _ = match words.as_slice() {
            [member, guid, transport]
                if member.split_once(':').is_some_and(|(pool, _)| pool == POOL) =>
            {
                let (kept, last) = guid.split_at(guid.len() - 1);
                let other = if last == "0" { "1" } else { "0" };
                writeln!(crafted, "{member} {kept}{other} {transport}")
            }
            _ => writeln!(crafted, "{line}"),
        };
        crafted
    });
    assert_ne!(crafted, listed, "the list names {POOL}'s members: {listed}");
    crafted
}

/// Verifies: REQ-BOOT-124, REQ-VAULT-113. Technique: fault-injection --
/// one installation started twice as the machine is, then each of the
/// ESP's files changed in turn: the record's identity of the pool, the
/// list of its members, the master wrap beside the seal, first with the
/// machine record whole and then with it zeroed (roadmap M4.60). Oracle:
/// what systemd, the early unit and ZFS's library say -- the early key is
/// loaded into no pool but the one the ESP's record names by its
/// identity: the import of a pool whose GUID is not the record's fails,
/// so the early key is given to nobody and loaded into nothing, and the
/// machine starts on without the pool, as a pool that does not import
/// leaves it (measured: no unit stops it), and the same where the list of
/// the members names another partition; the machine record's set of the
/// vault's files is tried before the tree's, so with the record whole the
/// vault opens from its set whatever the tree's wrap holds; with the
/// record zeroed, a master wrap that is not the one the vault was wrapped
/// with opens no vault, so the early unit derives nothing and stops the
/// machine.
#[test]
fn a_pool_of_the_right_name_and_another_identity_or_a_changed_wrap_gets_no_key() {
    let _machines = qemu::declared(Machines::of(1, MEMORY, machine::Display::OF_A_MACHINE));
    let at = workspace();
    let image = sealing_kept_image(&at);
    let staged = staged_unlock_key(
        &at.join("setup.credential"),
        &machine_vault(&at, "kept"),
        &vault_secret(&at, "machines/kept/passphrase"),
    );
    let firmware = enrolled_firmware(&at.join("keys"), &at);
    let one = Installation::of(&at, "one", &image);
    let handed = std::slice::from_ref(&staged);
    one.installed(&firmware, handed, &HELD);
    let record = Path::new(atomos_config::schema::storage::RECORD)
        .strip_prefix("/efi")
        .expect("on the ESP")
        .display()
        .to_string();
    let kept = String::from_utf8(one.read_on_the_esp(&record)).expect("text");

    // A pool of the right name the record does not know by its identity:
    // the seal opens and the moment ends as at every start, and the import
    // refuses what the disks hold -- no key is given, none loaded.
    one.written_on_the_esp(&record, another_identity(&kept).as_bytes());
    let said = one.started(&firmware, handed, Timeout::Boot.duration() * 2);
    for line in [
        super::vault_sealed::opened_by_the_tpm(),
        "Finished atomos-pcrphase-pools.service".to_owned(),
        "Failed to start atomos-pool-import-data.service".to_owned(),
        "atomos-early-key.service/start failed with result 'dependency'".to_owned(),
    ] {
        assert!(said.contains(&line), "{line}:\n{}", tail(&said));
    }
    for line in [
        "atomos-early-key.service was given the early key",
        "loading the key of",
    ] {
        assert!(!said.contains(line), "{line}:\n{}", tail(&said));
    }
    one.written_on_the_esp(&record, kept.as_bytes());

    // The pool's member listed by another partition GUID than its own
    // (Q-370, `members.id`): the pool's own partition is none of its
    // members, so it is taken for a copy of one -- the create refuses to
    // take the pool while it is there, the import depends on it, and no
    // key is given or loaded.
    let members = Path::new(atomos_pool_members::members::FILE)
        .strip_prefix("/efi")
        .expect("on the ESP")
        .display()
        .to_string();
    let listed = String::from_utf8(one.read_on_the_esp(&members)).expect("text");
    one.written_on_the_esp(&members, another_member(&listed).as_bytes());
    let said = one.started(&firmware, handed, Timeout::Boot.duration() * 2);
    for line in [
        super::vault_sealed::opened_by_the_tpm(),
        "Finished atomos-pcrphase-pools.service".to_owned(),
        "and is none of its members: a copy of one".to_owned(),
        "Failed to start atomos-pool-create-data.service".to_owned(),
        "Dependency failed for atomos-pool-import-data.service".to_owned(),
        "atomos-early-key.service/start failed with result 'dependency'".to_owned(),
    ] {
        assert!(said.contains(&line), "{line}:\n{}", tail(&said));
    }
    for line in [
        "atomos-early-key.service was given the early key",
        "loading the key of",
    ] {
        assert!(!said.contains(line), "{line}:\n{}", tail(&said));
    }
    one.written_on_the_esp(&members, listed.as_bytes());

    // The master wrap beside the tree's seal changed, the machine record
    // whole: the record's set is tried before the tree's, and its own
    // master wrap opens, so the machine starts as at every start and the
    // tree's changed copy stays as it was written (decision 0304 §3).
    let [_, master] = sealed_places();
    let mut changed = one.read_on_the_esp(&master);
    let last = changed.last_mut().expect("a master wrap that is not empty");
    *last ^= 1;
    one.written_on_the_esp(&master, &changed);
    let said = one.started(&firmware, handed, Timeout::Boot.duration() * 2);
    for line in [
        super::vault_sealed::opened_by_the_tpm(),
        "atomos-early-key.service was given the early key".to_owned(),
    ] {
        assert!(said.contains(&line), "{line}:\n{}", tail(&said));
    }
    assert_eq!(
        one.read_on_the_esp(&master),
        changed,
        "the tree's changed master wrap was written over"
    );

    // And both copies of the record zeroed: the seal in the tree opens,
    // the wrap beside it does not, so nothing counts as opened and nothing
    // is derived -- the early unit fails before any key is given, and the
    // machine runs on without what the key opens, never halted (Q-499;
    // decision 0152 §7 as amended 2026-12-30).
    crate::acceptance::esp::records_zeroed(&one.disk);
    let said = one.started(&firmware, handed, Timeout::Boot.duration() * 2);
    for line in [
        "opened, and the vault's master wrap beside it does not read or open".to_owned(),
        "Failed to start atomos-early-unlock.service".to_owned(),
    ] {
        assert!(said.contains(&line), "{line}:\n{}", tail(&said));
    }
    for line in [
        "atomos-early-key.service was given the early key",
        "loading the key of",
        HALTED,
    ] {
        assert!(!said.contains(line), "{line}:\n{}", tail(&said));
    }
}

/// The unit the test lays that asks whether the vault's seal is shut at
/// once after the pool is imported, as root, with the TPM and the ESP the
/// machine has: before `sysinit.target`, whose phase ends the moment the
/// seal opens in on every machine, so that what it finds is the barrier's
/// alone (roadmap M4.60).
const ASKED_AT_THE_IMPORT: &str = "atomos-test-seal-asked.service";

/// What the test image lays for [`ASKED_AT_THE_IMPORT`]: the unit, and a
/// drop-in by which the import of [`POOL`] wants it.
fn asked_at_the_import() -> Vec<Laid> {
    let import = atomos_config::schema::storage::import_unit(POOL);
    let unit = format!(
        "[Unit]\n\
         Description=Ask whether the vault's seal is shut once the pool is imported (a test's)\n\
         DefaultDependencies=no\n\
         After={import}\n\
         Before=sysinit.target\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         ExecStart={program} {shut}\n\
         StandardOutput=journal+console\n\
         StandardError=journal+console\n",
        program = atomos_config::schema::vault::PROGRAM,
        shut = atomos_vault::SEAL_SHUT,
    );
    let wanted = format!("[Unit]\nWants={ASKED_AT_THE_IMPORT}\n");
    [
        (format!("/etc/systemd/system/{ASKED_AT_THE_IMPORT}"), unit),
        (
            format!("/etc/systemd/system/{import}.d/96-atomos-test-asks.conf"),
            wanted,
        ),
    ]
    .into_iter()
    .map(|(path, text)| {
        Laid::file(&path, 0o644, text.into_bytes()).unwrap_or_else(|why| panic!("{path}: {why}"))
    })
    .collect()
}

/// The drop-in the test image lays over the barrier before the pools that
/// leaves its phase word out: it runs, succeeds and measures nothing.
fn phase_left_out() -> Laid {
    let path = format!(
        "/etc/systemd/system/{}.d/96-atomos-test-unmeasured.conf",
        atomos_config::schema::vault::BARRIER_UNIT
    );
    Laid::file(
        &path,
        0o644,
        b"[Service]\nExecStart=\nExecStart=/usr/bin/true\n".to_vec(),
    )
    .unwrap_or_else(|why| panic!("{path}: {why}"))
}

#[test]
fn the_seal_is_shut_at_once_after_the_import_and_opens_there_where_the_phase_is_left_out() {
    // Requirement: REQ-BOOT-124, REQ-VAULT-113 and roadmap M4.60 -- after
    // the import, nothing on the machine opens the seal: asked by root as
    // the early unit asks it, the TPM refuses. Technique: breaker -- the
    // same image with the barrier's phase word left out. Oracle: the TPM's
    // answer to root at once after the import (said by the keyring's
    // `shut`), and the claims: where the word is measured, the seal is
    // refused there and `vault:closed_before_the_pools` holds; where it is
    // left out, the TPM opens the seal there -- after the pool was read --
    // and the claim fails. Asked before `sysinit.target`, which would end
    // the moment on every machine, this fails without the barrier: on the
    // base the seal opened there.
    let _machines = qemu::declared(Machines::of(1, MEMORY, machine::Display::OF_A_MACHINE));
    let at = workspace();
    let asked = asked_at_the_import();
    let left_out: Vec<Laid> = asked.iter().cloned().chain([phase_left_out()]).collect();
    let images = sealing_kept_images(&at, &[&asked, &left_out]);
    let staged = staged_unlock_key(
        &at.join("setup.credential"),
        &machine_vault(&at, "kept"),
        &vault_secret(&at, "machines/kept/passphrase"),
    );
    let firmware = enrolled_firmware(&at.join("keys"), &at);
    let handed = std::slice::from_ref(&staged);
    let import = atomos_config::schema::storage::import_unit(POOL);
    for (name, image, measured) in [
        ("measured", &images[0], true),
        ("left-out", &images[1], false),
    ] {
        let installation = Installation::of(&at, name, image);
        let (_, first) = installation.set_up(&firmware, handed, Timeout::Boot.duration() * 2);
        let at_line = |line: &str| {
            first
                .find(line)
                .unwrap_or_else(|| panic!("{line:?} at {name}:\n{}", tail(&first)))
        };
        let imported = at_line(&format!("systemd[1]: Finished {import}"));
        let (answer, ended) = if measured {
            (
                "the TPM refused the vault's seal",
                format!("Finished {ASKED_AT_THE_IMPORT}"),
            )
        } else {
            (
                "the TPM opened the vault's seal at",
                format!("Failed to start {ASKED_AT_THE_IMPORT}"),
            )
        };
        let answered = at_line(answer);
        assert!(
            imported < answered,
            "asked at {answered}, imported at {imported}, at {name}:\n{}",
            tail(&first)
        );
        at_line(&ended);
        assert_eq!(
            claim_held(&first, "vault:closed_before_the_pools"),
            measured,
            "{name}:\n{}",
            tail(&first)
        );
    }
}

/// Why the machine whose barrier's profile lacks its rule is judged by its
/// journal: the kernel's records of the refusals it provokes come as
/// systemd's lines of the barrier's start are half written on the console
/// (seen under QEMU, 2026-12-30), never a line the judge can take for the
/// kernel's; the journal keeps each on a line of its own.
const REFUSED_BY_THE_JOURNAL: &str = "the barrier refused by its profile without its rule for \
                                      what no mount holds, whose kernel records the console \
                                      shows inside systemd's lines of that start";

/// The drop-in the test image lays over the one loader of the enforced
/// profiles so that, once it loaded them all, it loads the barrier's
/// profile again without its rule for what no mount of the barrier's
/// namespace holds: the flags that attach such names beneath their place,
/// and the read of that place, taken out of the profile the build wrote,
/// which replaces it in the kernel.
fn unattached() -> Laid {
    let unit = atomos_config::schema::vault::BARRIER_UNIT;
    let loader = atomos_config::expectations::profiles_loader_unit();
    let profile = format!("/etc/apparmor.d/{}", unit.trim_end_matches(".service"));
    let place = atomos_program_manifest::facts::DISCONNECTED;
    let path = format!("/etc/systemd/system/{loader}.d/96-atomos-test-unattached.conf");
    // One command: each of a unit's commands is given a `/tmp` of its own
    // (`PrivateTmp=disconnected`), so the profile is handed to the parser
    // on its standard input rather than in a file.
    let text = format!(
        "[Service]\n\
         ExecStartPost=/bin/sh -c \"sed -e 's/ flags=([^)]*)//' {profile} \
         | grep -v -x -F '  {place} r,' \
         | /usr/sbin/apparmor_parser --replace --skip-cache\"\n"
    );
    Laid::file(&path, 0o644, text.into_bytes()).unwrap_or_else(|why| panic!("{path}: {why}"))
}

#[test]
fn the_barrier_s_profile_without_its_rule_for_what_no_mount_holds_refuses_varlinkctl() {
    // Requirement: roadmap M4.60 and M4.9, the coordinator's ruling of
    // 2026-12-30 14:55 -- the barrier before the pools runs enforced under
    // its own profile, which attaches what no mount of its namespace holds
    // beneath one place and reads it there: the other claims of this file
    // boot it so with nothing refused. Technique: breaker -- the same image
    // with the profile loaded without that rule. Oracle: the kernel's
    // refusals as the test daemon's harness reads them, provoked by this
    // profile alone (`Machine::provoking`, which fails the test where none
    // came): `varlinkctl` is refused again as it ends, and the barrier still
    // measures.
    let _machines = qemu::declared(Machines::of(1, MEMORY, machine::Display::OF_A_MACHINE));
    let at = workspace();
    let images = sealing_kept_images(&at, &[&[unattached()]]);
    let staged = staged_unlock_key(
        &at.join("setup.credential"),
        &machine_vault(&at, "kept"),
        &vault_secret(&at, "machines/kept/passphrase"),
    );
    let firmware = enrolled_firmware(&at.join("keys"), &at);
    let handed = std::slice::from_ref(&staged);
    let installation = Installation::of(&at, "unattached", &images[0]);
    let mut machine = installation.machine(&firmware, handed);
    machine.provoking("atomos-pcrphase-pools");
    machine.judged_by_its_journal(REFUSED_BY_THE_JOURNAL);
    let (_, first) = after_its_setup(&machine, Timeout::Boot.duration() * 2);
    let measured = format!("Finished {}", atomos_config::schema::vault::BARRIER_UNIT);
    assert!(first.contains(&measured), "{measured}:\n{}", tail(&first));
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
}

#[test]
fn two_installations_its_hypervisor_opens_each_make_a_key_and_open_no_pool_of_the_other() {
    let _machines = qemu::declared(Machines::of(1, MEMORY, machine::Display::OF_A_MACHINE));
    // Pairwise, two installations of one image whose hypervisor hands the
    // vault's passphrase (D-20261224-0120, decision 0258 as amended
    // 2026-12-27, REQ-VAULT-283, REQ-VAULT-346): each on a disk of its own,
    // atomos Setup's stand-in makes each a key -- its fingerprint said,
    // never the key -- and wraps it under the image's key; the one
    // passphrase opens each installation's vault with that installation's
    // key at every start, the encrypted pool's early datasets made and
    // opened under it. The oracle: the two fingerprints differ, and the
    // first's key wrap and master wrap, laid on the second's disk and
    // opened by the same passphrase, open and do not open the second's
    // pool. The breaker is that crossed start: it gives the second's disk
    // the first's key, as a Setup that gave both one key would, and the
    // second's pool, made under its own key, refuses it.
    let at = workspace();
    let image = handed_kept_image(&at);
    let own = vault_secret(&at, "machines/kept/passphrase");
    let handed = [
        credential("atomos.vault", &own),
        staged_unlock_key(
            &at.join("setup.credential"),
            &machine_vault(&at, "kept"),
            &own,
        ),
    ];
    let firmware = enrolled_firmware(&at.join("keys"), &at);
    let one = Installation::of(&at, "one", &image);
    let two = Installation::of(&at, "two", &image);
    let first = one.installed(&firmware, &handed, &HELD_HANDED);
    let second = two.installed(&firmware, &handed, &HELD_HANDED);
    assert_ne!(first, second, "two installations of one image share a key");

    // The breaker: the first's key wrap and master wrap on the second's
    // disk -- the second's disk given the first's key: the passphrase
    // opens the first's key wrap, the early key derived from the first's
    // key is given, and the second's pool -- its early datasets made under
    // the second's key -- refuses it. The stand-in installs nothing where a
    // key wrap is. An early key given and not loaded fails its act, said,
    // and the machine runs on without the pool (decision 0152 §7 as amended
    // 2026-12-30), so the crossed start is summed up.
    let crossed = Installation {
        directory: two.directory.clone(),
        disk: two.disk.clone(),
    };
    for place in wrapped_places() {
        crossed.written_on_the_esp(&place, &one.read_on_the_esp(&place));
    }
    let said = crossed.started(&firmware, &handed, Timeout::Boot.duration());
    refused_and_running_on(
        &said,
        &[
            "atomos-early-key.service was given the early key",
            // ZFS's answer to a wrong key, EACCES.
            "loading the key of data/atomos-journal: Permission denied",
        ],
    );
    assert!(
        !said.contains(SEALED_BY_THE_STAND_IN.as_str()),
        "{}:\n{}",
        *SEALED_BY_THE_STAND_IN,
        tail(&said)
    );
}

/// The kept machine's test image, its pool encrypted and its vault opened
/// by the passphrase its hypervisor hands over, built in `at`, the stand-in
/// for atomos Setup in it, which wraps the device's key under the image's.
fn handed_kept_image(at: &Path) -> Vec<u8> {
    let configuration = kept_in_its_project(at, |fixture| kept_encrypted(&fixture));
    signing_keys(&at.join("keys"));
    built_answering(
        at,
        &configuration.display().to_string(),
        (false, None),
        &[PASSPHRASE],
    );
    // As every test image of the tests ([`fitted_for_a_test`]): the stand-in
    // on the way its file opens the vault, and atomos's NV indices where it
    // takes updates.
    fitted_for_a_test(
        at,
        &configuration,
        &std::fs::read(output(at, "efi")).expect("the UKI"),
        &[],
    )
}

/// The kept machine, its pool encrypted and its vault opened by its TPM,
/// built in `at` and installed on its disk, started from an overlay of it
/// ([`started_from`]) with the stand-in for atomos Setup in its test image.
fn sealing_kept_machine(at: &Path) {
    let image = sealing_kept_image(at);
    installed_on(at, &started_from(at), &image);
}

/// An installation of the image `image` the build in `at` made: an overlay
/// of its disk of its own at `place`, as each machine installed from one
/// image has a disk of its own.
fn installed_on(at: &Path, place: &Path, image: &[u8]) {
    let disk = its_raw_disk(at);
    around(place, image, &listed_on(&disk), Starting::Disk(&disk));
}

/// The kept machine, its pool encrypted and its vault opened by its TPM,
/// built in `at` and its disk laid out, as [`sealing_kept_machine`] builds
/// it: the configuration's path.
fn sealing_kept_built(at: &Path) -> PathBuf {
    let configuration = kept_in_its_project(at, |fixture| {
        kept_unlocked_by(&kept_encrypted(&fixture), "tpm")
    });
    // The stand-in for atomos Setup is the test's, as `atomos test`'s: the
    // staging Setup alone builds acknowledged, by the digest of its facts.
    acknowledging(at, "kept.atomos.yaml", SEALED_ACKNOWLEDGES);
    // Its pool is OpenZFS's, whose module loads under `module.sig_enforce=1`
    // signed alone: built with a db key, and started on firmware that
    // enrols it.
    signing_keys(&at.join("keys"));
    built_answering(
        at,
        &configuration.display().to_string(),
        (false, None),
        &[PASSPHRASE],
    );
    configuration
}

/// The kept machine's test image, built in `at` as [`sealing_kept_machine`]
/// builds it, the stand-in for atomos Setup in it.
fn sealing_kept_image(at: &Path) -> Vec<u8> {
    sealing_kept_images(at, &[&[]]).remove(0)
}

/// The kept machine's test images, built once in `at` as
/// [`sealing_kept_image`] builds it, and fitted once for each of `laid`:
/// what the test image lays over the root at boot.
fn sealing_kept_images(at: &Path, laid: &[&[Laid]]) -> Vec<Vec<u8>> {
    let configuration = sealing_kept_built(at);
    // atomos Setup, stood in for at the first start by the program a release
    // lays beside the daemon, as for every test machine: its seal, the TPM
    // opening the vault (decision 0258 as amended 2026-12-23), and atomos's
    // NV indices, the machine taking updates (decision 0094 as amended
    // 2026-12-26).
    let uki = std::fs::read(output(at, "efi")).expect("the UKI");
    laid.iter()
        .map(|laid| fitted_for_a_test(at, &configuration, &uki, laid))
        .collect()
}

/// The unit the test image lays that starts a unit again by hand once the
/// test daemon has summed up, as an administrator would -- the unit the
/// ESP's file at [`AGAIN_ASKED`] names, on no start but one that asks --
/// and says it on the console: [`STARTED_AGAIN`], the unit and how
/// `systemctl restart` ended. In the test's slice, beside the daemon that
/// wants it, among the processes no claim judges as the machine's.
const STARTS_AGAIN: &str = "atomos-test-started-again.service";

/// The ESP's place whose file names the unit [`STARTS_AGAIN`] starts again.
const AGAIN_ASKED: &str = "EFI/ATOMOS/test-start-again";

/// What [`STARTS_AGAIN`] says once `systemctl restart` ended.
const STARTED_AGAIN: &str = "ATOMOS-TEST started again:";

/// What [`STARTS_AGAIN`] says of the early unit's process once the unit
/// named started again -- before [`STARTED_AGAIN`] -- followed by `alive`
/// where the unit has a main process the kernel still lists, `none` where
/// it has none.
const EARLY_PROCESS: &str = "ATOMOS-TEST early process:";

/// What the test image lays for [`STARTS_AGAIN`]: the unit, and a drop-in
/// by which the test daemon wants it. It waits for the daemon's summary in
/// the journal -- followed, never polled, and bounded -- and starts the
/// unit named again at once.
fn starts_again() -> Vec<Laid> {
    let testd = "atomos-testd.service";
    let unit = format!(
        "[Unit]\n\
         Description=Start a unit again by hand once the test daemon summed up (a test's)\n\
         ConditionPathExists=/efi/{AGAIN_ASKED}\n\
         \n\
         [Service]\n\
         Type=exec\n\
         Slice={TEST_SLICE}\n\
         StandardOutput=journal+console\n\
         StandardError=journal+console\n\
         ExecStart=/bin/bash -c \"grep -q -m1 '^TESTD summary' < <(timeout 1800 journalctl \
         --follow --lines=all --output=cat --unit={testd}); read -r unit < /efi/{AGAIN_ASKED}; \
         echo ATOMOS-TEST starting again: $$unit; systemctl restart $$unit; ended=$$?; \
         early=$$(systemctl show -P MainPID {early}); if [ $$early -gt 0 ] && [ -d \
         /proc/$$early ]; then echo {EARLY_PROCESS} alive; else echo {EARLY_PROCESS} none; fi; \
         echo {STARTED_AGAIN} $$unit ended $$ended\"\n",
        early = atomos_config::schema::vault::EARLY_UNIT,
        TEST_SLICE = atomos_test_world::TEST_SLICE,
    );
    let wanted = format!("[Unit]\nWants={STARTS_AGAIN}\n");
    [
        (format!("/etc/systemd/system/{STARTS_AGAIN}"), unit),
        (
            format!("/etc/systemd/system/{testd}.d/96-atomos-test-again.conf"),
            wanted,
        ),
    ]
    .into_iter()
    .map(|(path, text)| {
        Laid::file(&path, 0o644, text.into_bytes()).unwrap_or_else(|why| panic!("{path}: {why}"))
    })
    .collect()
}

impl Installation {
    /// Started with the unit `again` named for [`STARTS_AGAIN`], until it
    /// said it started it again, then asked every claim again on its line:
    /// what it said by then and what its journal holds, the round answered.
    /// The machine powered off after.
    ///
    /// # Panics
    ///
    /// Where the machine halted, or said nothing of the start again within
    /// `patience`, or answered no round.
    fn started_again(
        &self,
        firmware: &atomos_testkit::qemu::Firmware,
        handed: &[machine::Credential],
        again: &str,
        patience: std::time::Duration,
    ) -> (Said, String) {
        self.written_on_the_esp(AGAIN_ASKED, format!("{again}\n").as_bytes());
        let mut machine = Machine::start(
            firmware,
            &self.directory,
            &machine::Machine {
                ports: vec![asked(&self.directory)],
                ..self.described(handed)
            },
        );
        let said = machine
            .try_waiting_for(patience, |said| said.holds_any(&[STARTED_AGAIN]))
            .unwrap_or_else(|unheard| {
                panic!(
                    "{again} started again: {}",
                    unheard.told(&format!("{STARTED_AGAIN} {again}"))
                )
            })
            .plain();
        // The same machine, up, answers: a round of every claim asked on its
        // line ends in its summary.
        let round = machine.ask_again(Timeout::Scenario.duration());
        assert!(
            round.contains("TESTD summary"),
            "no round after {again} started again:\n{round}"
        );
        let journal = String::from_utf8_lossy(&machine.own_journal()).into_owned();
        machine
            .power_off(Timeout::Boot.duration())
            .unwrap_or_else(|why| panic!("{why}"));
        (said, journal)
    }
}

/// What systemd says where a start of the early unit is skipped as the
/// moment its seal opens in is over: the barrier's directory there
/// (`job_emit_done_message`, systemd 257).
fn skipped_after_the_barrier() -> String {
    format!(
        "skipped, unmet condition check ConditionPathExists=!{}",
        atomos_config::schema::vault::POOLS_PHASE_DIRECTORY
    )
}

/// Verifies: REQ-VAULT-117. Technique: state-transition, breaker. Oracle:
/// what systemd and the keyring say, and the claims asked again on the
/// machine's line.
#[test]
fn the_early_unit_started_again_in_a_boot_is_skipped_and_the_machine_stays_up() {
    // Where the TPM opens the vault, the early unit runs once a boot: the
    // barrier's directory, made as it measures, is there from then on and
    // keeps every later start of it from running (the coordinator,
    // 2027-01-01 05:0x). After the daemon summed up, the keyring restarted
    // as the remedy of `keyring-refusing-ended` says -- which restarts the
    // target that wants the early unit -- and, on a start whose pool did not import, the early
    // key's unit started again by hand -- which requires it -- each skip
    // it: the machine stays up and answers, where a start after PCR 11's
    // moment had the TPM refuse the seal and the early unit's
    // `FailureAction=halt` halt it. A first start that fails still halts:
    // `a_pool_of_the_right_name_and_another_identity_or_a_changed_wrap_gets_no_key`.
    let _machines = qemu::declared(Machines::of(1, MEMORY, machine::Display::OF_A_MACHINE));
    let at = workspace();
    let images = sealing_kept_images(&at, &[&starts_again()]);
    let staged = staged_unlock_key(
        &at.join("setup.credential"),
        &machine_vault(&at, "kept"),
        &vault_secret(&at, "machines/kept/passphrase"),
    );
    let firmware = enrolled_firmware(&at.join("keys"), &at);
    let one = Installation::of(&at, "one", &images[0]);
    let handed = std::slice::from_ref(&staged);
    one.installed(&firmware, handed, &HELD);
    let early = atomos_config::schema::vault::EARLY_UNIT;
    let keyring = atomos_config::schema::vault::KEYRING_UNIT;
    let skipped = skipped_after_the_barrier();

    // The keyring restarted once the boot is up: handed nothing, it opens
    // no seal and says so, as the remedy's words say for the TPM's way.
    let (said, journal) =
        one.started_again(&firmware, handed, keyring, Timeout::Boot.duration() * 2);
    for line in [
        format!("{STARTED_AGAIN} {keyring} ended 0"),
        skipped.clone(),
    ] {
        assert!(said.contains(&line), "{line}:\n{}", tail(&said));
    }
    assert_eq!(
        said.matches(&format!("systemd[1]: Starting {early}"))
            .count(),
        1,
        "{}",
        tail(&said)
    );
    assert!(
        journal.contains("the early unit handed the keyring no unlock key"),
        "the restarted keyring did not say it was handed nothing:\n{}",
        tail(&said)
    );

    // A start whose pool does not import, the early key's unit started
    // again by hand: its import fails again, and the early unit it requires
    // is skipped.
    let record = Path::new(atomos_config::schema::storage::RECORD)
        .strip_prefix("/efi")
        .expect("on the ESP")
        .display()
        .to_string();
    let kept = String::from_utf8(one.read_on_the_esp(&record)).expect("text");
    one.written_on_the_esp(&record, another_identity(&kept).as_bytes());
    let key = atomos_config::schema::storage::EARLY_KEY_UNIT;
    let (said, _) = one.started_again(&firmware, handed, key, Timeout::Boot.duration() * 2);
    for line in [
        "Failed to start atomos-pool-import-data.service".to_owned(),
        format!("{STARTED_AGAIN} {key} ended"),
        skipped,
    ] {
        assert!(said.contains(&line), "{line}:\n{}", tail(&said));
    }
    assert_eq!(
        said.matches(&format!("systemd[1]: Starting {early}"))
            .count(),
        1,
        "{}",
        tail(&said)
    );
    one.written_on_the_esp(&record, kept.as_bytes());
}

/// Verifies: REQ-OBSERVE-391. Technique: state-transition. Oracle: what
/// systemd says of each start, and the claims asked again on the machine's
/// line. Escape: ESC-57.
#[test]
fn a_pool_that_did_not_import_is_not_started_again_by_an_unrelated_start() {
    // A start whose pool does not import (another identity in the ESP's
    // record), then, once the daemon summed up, an unrelated unit of
    // systemd's default dependencies started by hand -- as a socket's
    // activation starts one: its transaction pulls in `sysinit.target`, and
    // through it the journal's mount, the pool's import and what they
    // require, and drops their jobs as garbage once `sysinit.target`'s own
    // is redundant. The unit the mount wants to have journald write to the
    // pool again pulls nothing in, so nothing keeps them: no start of the
    // import, the early key's unit, the early unit or that unit follows,
    // and the machine stays up and answers. A mount and a flush that each
    // pulled in the other kept their jobs, and started the early unit again
    // after the barrier, which halted the machine (ESC-57). That unit's own
    // flush that fails -- journald not answering -- fails it alone: nothing
    // requires it, wants it but the mount, or starts it on its failure, so
    // no later transaction starts it again but the mount's next start. On
    // a machine whose journal is not on a pool there is no such mount and
    // no such unit.
    let _machines = qemu::declared(Machines::of(1, MEMORY, machine::Display::OF_A_MACHINE));
    let at = workspace();
    let images = sealing_kept_images(&at, &[&starts_again()]);
    let staged = staged_unlock_key(
        &at.join("setup.credential"),
        &machine_vault(&at, "kept"),
        &vault_secret(&at, "machines/kept/passphrase"),
    );
    let firmware = enrolled_firmware(&at.join("keys"), &at);
    let one = Installation::of(&at, "one", &images[0]);
    let handed = std::slice::from_ref(&staged);
    one.installed(&firmware, handed, &HELD);
    let record = Path::new(atomos_config::schema::storage::RECORD)
        .strip_prefix("/efi")
        .expect("on the ESP")
        .display()
        .to_string();
    let kept = String::from_utf8(one.read_on_the_esp(&record)).expect("text");
    one.written_on_the_esp(&record, another_identity(&kept).as_bytes());
    let unrelated = "systemd-hostnamed.service";
    let (said, journal) =
        one.started_again(&firmware, handed, unrelated, Timeout::Boot.duration() * 2);
    let import = atomos_config::schema::storage::import_unit(POOL);
    assert!(
        said.contains(&format!("Failed to start {import}")),
        "the pool imported:\n{}",
        tail(&said)
    );
    // What followed the start again, in the machine's own journal: the
    // console's text ends at the start's last word, before what came later.
    let asked = format!("ATOMOS-TEST starting again: {unrelated}");
    let from = journal
        .find(&asked)
        .unwrap_or_else(|| panic!("{asked}:\n{}", tail(&said)));
    let after = &journal[from..];
    assert!(
        after.contains(&format!("{STARTED_AGAIN} {unrelated} ended 0")),
        "{}",
        tail(&said)
    );
    for unit in [
        import.as_str(),
        atomos_config::schema::storage::EARLY_KEY_UNIT,
        atomos_config::schema::vault::EARLY_UNIT,
        atomos_config::schema::journal::BACK,
    ] {
        assert!(
            !after.contains(&format!("Starting {unit}")),
            "{unit} started again by an unrelated start:\n{}",
            tail(after)
        );
    }
    one.written_on_the_esp(&record, kept.as_bytes());
}

/// The unit the test image lays that the keyring requires, and its ESP's
/// file [`KEYRING_KEPT_FROM`] decides: where the file says `skipped`, it
/// marks [`KEYRING_SKIPPED`], which skips the keyring's start by the
/// condition its drop-in adds; where it says `fails`, it fails its first
/// run of the start -- so that the keyring's start ends as one whose
/// required unit failed -- and succeeds after; with no file, it succeeds.
/// A process of its own reads the ESP, after the local filesystems --
/// never systemd's manager, which a condition on a file there would have
/// had read it.
const KEYRING_NEEDS: &str = "atomos-test-keyring-needs.service";

/// The ESP's place whose file says what [`KEYRING_NEEDS`] does.
const KEYRING_KEPT_FROM: &str = "EFI/ATOMOS/test-keyring";

/// What [`KEYRING_NEEDS`] marks where the keyring's start is to be
/// skipped, which the keyring's drop-in names in its condition.
const KEYRING_SKIPPED: &str = "/run/atomos-test-keyring-skipped";

/// What [`KEYRING_NEEDS`] marks as it fails, so that it fails once a start.
const KEYRING_FAILED: &str = "/run/atomos-test-keyring-failed";

/// The unit the test image lays that reads the early unit's process once
/// the keyring's hand-over ended, either way: ordered after the two targets
/// of the hand-over and after the early unit, so that it waits for the
/// early unit's stop where the ended target's start queued one -- systemd
/// queues what `OnFailure=` starts before it runs the jobs ordered after
/// the failed one (`job_finish_and_invalidate`) -- and reads it at once
/// where nothing stops it. [`KEYRING_NEEDS`] wants it.
const EARLY_READ: &str = "atomos-test-early-read.service";

/// What [`EARLY_READ`] says, followed by `alive` where the early unit has a
/// main process the kernel still lists, `none` where it has none. No quote
/// in it: the shell of [`EARLY_READ`] reads it unquoted.
const EARLY_AT_HAND_OVER: &str = "ATOMOS-TEST early process as the hand-over ended:";

/// What the test image lays for [`KEYRING_NEEDS`]: the unit, the keyring's
/// drop-in that requires it, is ordered after it, and is skipped where it
/// marked [`KEYRING_SKIPPED`], and [`EARLY_READ`].
fn keyring_kept_from() -> Vec<Laid> {
    let keyring = atomos_config::schema::vault::KEYRING_UNIT;
    let unit = format!(
        "[Unit]\n\
         Description=Skip or fail the keyring's start as the ESP asks (a test's)\n\
         DefaultDependencies=no\n\
         After=local-fs.target\n\
         Wants={EARLY_READ}\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         StandardOutput=journal+console\n\
         StandardError=journal+console\n\
         ExecStart=/bin/sh -c \"asked=$$(cat /efi/{KEYRING_KEPT_FROM} 2>/dev/null); \
         echo ATOMOS-TEST keyring asked: $$asked; case $$asked in skipped) touch \
         {KEYRING_SKIPPED} ;; fails) test -e {KEYRING_FAILED} || {{ touch {KEYRING_FAILED}; \
         exit 1; }} ;; esac\"\n"
    );
    let dropped = format!(
        "[Unit]\n\
         Requires={KEYRING_NEEDS}\n\
         After={KEYRING_NEEDS}\n\
         ConditionPathExists=!{KEYRING_SKIPPED}\n"
    );
    let read = format!(
        "[Unit]\n\
         Description=Read the early unit's process once its hand-over ended (a test's)\n\
         DefaultDependencies=no\n\
         After={handed} {ended} {early}\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         StandardOutput=journal+console\n\
         StandardError=journal+console\n\
         ExecStart=/bin/sh -c \"early=$$(systemctl show -P MainPID {early}); if [ $$early -gt 0 ] \
         && [ -d /proc/$$early ]; then echo {EARLY_AT_HAND_OVER} alive; else echo \
         {EARLY_AT_HAND_OVER} none; fi\"\n",
        handed = atomos_config::schema::vault::EARLY_HANDED_TARGET,
        ended = atomos_config::schema::vault::EARLY_ENDED_TARGET,
        early = atomos_config::schema::vault::EARLY_UNIT,
    );
    [
        (format!("/etc/systemd/system/{KEYRING_NEEDS}"), unit),
        (
            format!("/etc/systemd/system/{keyring}.d/96-atomos-test-kept-from.conf"),
            dropped,
        ),
        (format!("/etc/systemd/system/{EARLY_READ}"), read),
    ]
    .into_iter()
    .map(|(path, text)| {
        Laid::file(&path, 0o644, text.into_bytes()).unwrap_or_else(|why| panic!("{path}: {why}"))
    })
    .collect()
}

/// The breaker of the early unit's end: the target a failed hand-over
/// starts, laid over by one that stops nothing -- the module's without its
/// `Conflicts=`.
fn ending_nothing() -> Laid {
    let ended = atomos_config::schema::vault::EARLY_ENDED_TARGET;
    let path = format!("/etc/systemd/system/{ended}");
    Laid::file(
        &path,
        0o644,
        b"[Unit]\nDescription=Ending nothing (a test's breaker)\nDefaultDependencies=no\n".to_vec(),
    )
    .unwrap_or_else(|why| panic!("{path}: {why}"))
}

/// What [`STARTS_AGAIN`] says as it starts a unit again.
const STARTING_AGAIN: &str = "ATOMOS-TEST starting again:";

/// What `said` says from the start again on: the lines after
/// [`STARTS_AGAIN`] said it starts the unit again, none where it did not.
fn from_the_start_again(said: &str) -> &str {
    said.find(STARTING_AGAIN).map_or("", |at| &said[at..])
}

impl Installation {
    /// Started with [`KEYRING_KEPT_FROM`] saying `asked`, and with the unit
    /// `again` started again once the daemon summed up
    /// ([`Self::started_again`]): what it said and its journal. The file
    /// emptied after.
    fn kept_from_its_keyring(
        &self,
        firmware: &atomos_testkit::qemu::Firmware,
        handed: &[machine::Credential],
        (asked, again): (&str, &str),
    ) -> (Said, String) {
        self.written_on_the_esp(KEYRING_KEPT_FROM, format!("{asked}\n").as_bytes());
        let started = self.started_again(firmware, handed, again, Timeout::Boot.duration() * 2);
        self.written_on_the_esp(KEYRING_KEPT_FROM, b"\n");
        started
    }
}

/// That `said` -- a start whose keyring's start ended without a running
/// keyring, then `again` started again by hand once it was up -- stopped
/// the early unit before the start again, by the target its hand-over's
/// failure starts -- its process gone as the hand-over ended, before the
/// test daemon's round, whose reload of systemd's units would stop it by
/// `BindsTo=` too --, and started the early unit once and the early key's
/// unit once: nothing of them again after, nor the keyring but where
/// `again` is it -- no ring of jobs kept their start alive in the later
/// transaction -- and the machine did not halt. What came after the start
/// again is read in `journal`, the machine's own, from its word on
/// ([`from_the_start_again`]): `said` ends at the start's last word, and
/// two programs' lines reach the console in no fixed order.
fn ended_before_and_started_nothing_again(said: &str, journal: &str, again: &str) {
    let early = atomos_config::schema::vault::EARLY_UNIT;
    let keyring = atomos_config::schema::vault::KEYRING_UNIT;
    let stopped = format!("Stopped {early}");
    for line in [
        stopped.clone(),
        format!(
            "Reached target {}",
            atomos_config::schema::vault::EARLY_ENDED_TARGET
        ),
        format!("{EARLY_AT_HAND_OVER} none"),
        format!("{EARLY_PROCESS} none"),
        format!("{STARTED_AGAIN} {again} ended 0"),
    ] {
        assert!(said.contains(&line), "{line}:\n{}", tail(said));
    }
    let before = said.find(STARTING_AGAIN).unwrap_or(said.len());
    assert!(
        said.find(&stopped).is_some_and(|at| at < before),
        "the early unit was not stopped before the start again:\n{}",
        tail(said)
    );
    for unit in [early, atomos_config::schema::storage::EARLY_KEY_UNIT] {
        assert_eq!(
            said.matches(&format!("systemd[1]: Starting {unit}"))
                .count(),
            1,
            "{unit}:\n{}",
            tail(said)
        );
    }
    let after = from_the_start_again(journal);
    assert!(
        !after.is_empty(),
        "the journal's start again:\n{}",
        tail(said)
    );
    for unit in [
        early,
        atomos_config::schema::storage::EARLY_KEY_UNIT,
        keyring,
    ] {
        if unit != again {
            assert!(
                !after.contains(&format!("Starting {unit}")),
                "{unit} started again after {again}:\n{}",
                tail(after)
            );
        }
    }
    assert!(!said.contains(HALTED), "{}", tail(said));
}

/// Verifies: R173-7 (c). Technique: state-transition, breaker. Oracle:
/// what systemd says of the early unit and the two targets of its
/// hand-over, and the round the machine answers after.
#[test]
fn the_early_unit_ends_where_the_keyring_s_start_ends_without_a_running_keyring() {
    // The early unit holds the vault's unlock key for the keyring, and is
    // bound to it: a keyring that ran and stops stops it. A keyring whose
    // start ends without it running never ran, so nothing stopped the early
    // unit, which held the key all the start (R173-7 (c)). Now the target
    // reached once the keyring runs fails then, and its failure starts the
    // target that conflicts with the early unit. Two such starts, each on
    // the TPM's way: the keyring skipped by a condition -- which systemd's
    // `Requisite=` counts as failed --, and the keyring cut short by a unit
    // it requires, which fails; after each, an unrelated unit started
    // again by hand (the host name's service, with systemd's default
    // dependencies), which pulls in `sysinit.target`'s closure: nothing of
    // the vault or the pool starts again -- the keyring no longer wants the
    // early unit, so no ring keeps their jobs -- and the machine answers.
    // The breaker: the ending target laid over by one that stops nothing,
    // and the early unit's process is still there as the hand-over ended.
    let at = workspace();
    let laid: Vec<Laid> = starts_again()
        .into_iter()
        .chain(keyring_kept_from())
        .collect();
    let breaker: Vec<Laid> = laid.iter().cloned().chain([ending_nothing()]).collect();
    let images = sealing_kept_images(&at, &[&laid, &breaker]);
    let staged = staged_unlock_key(
        &at.join("setup.credential"),
        &machine_vault(&at, "kept"),
        &vault_secret(&at, "machines/kept/passphrase"),
    );
    let firmware = enrolled_firmware(&at.join("keys"), &at);
    let handed = std::slice::from_ref(&staged);
    let unrelated = "systemd-hostnamed.service";

    let one = Installation::of(&at, "one", &images[0]);
    one.installed(&firmware, handed, &HELD);
    for asked in ["skipped", "fails"] {
        let (said, journal) = one.kept_from_its_keyring(&firmware, handed, (asked, unrelated));
        assert!(
            said.contains(&format!("ATOMOS-TEST keyring asked: {asked}")),
            "{asked}:\n{}",
            tail(&said)
        );
        ended_before_and_started_nothing_again(&said, &journal, unrelated);
    }

    let broken = Installation::of(&at, "broken", &images[1]);
    broken.installed(&firmware, handed, &HELD);
    let (said, _) = broken.kept_from_its_keyring(&firmware, handed, ("skipped", unrelated));
    let ended = format!(
        "Reached target {}",
        atomos_config::schema::vault::EARLY_ENDED_TARGET
    );
    assert!(
        said.contains(&ended),
        "{ended}, the breaker's:\n{}",
        tail(&said)
    );
    // Its process, and the keys in its memory with it, still there as the
    // hand-over ended: the unit's state alone would not say the keys' end.
    // Read then, not after the test daemon's round: the round reloads
    // systemd's units, and systemd looks at `BindsTo=` again as it reloads
    // -- seen on this start, the early unit stopped by the reload --, which
    // no start need do.
    assert!(
        said.contains(&format!("{EARLY_AT_HAND_OVER} alive")),
        "the early unit's process was gone as the hand-over ended, with the breaker laid:\n{}",
        tail(&said)
    );
}

/// The kept machine's test images whose hypervisor hands the vault's
/// passphrase, built once in `at` as [`handed_kept_image`] builds it, and
/// fitted once for each of `laid`: what the test image lays over the root
/// at boot.
fn handed_kept_images(at: &Path, laid: &[&[Laid]]) -> Vec<Vec<u8>> {
    let configuration = kept_in_its_project(at, |fixture| kept_encrypted(&fixture));
    signing_keys(&at.join("keys"));
    built_answering(
        at,
        &configuration.display().to_string(),
        (false, None),
        &[PASSPHRASE],
    );
    let uki = std::fs::read(output(at, "efi")).expect("the UKI");
    laid.iter()
        .map(|laid| fitted_for_a_test(at, &configuration, &uki, laid))
        .collect()
}

/// Verifies: R173-7 (c). Technique: state-transition. Oracle: what systemd
/// says of the early unit, the keyring's words as it opens the vault, and
/// the fingerprint of the key it opens it with.
#[test]
fn a_keyring_started_by_hand_after_its_start_failed_takes_its_credential_itself_and_opens_the_vault()
 {
    // Where the hypervisor hands the vault's passphrase, the early unit
    // opens the vault with it before the local filesystems and holds the
    // unlock key for the keyring. The keyring's start cut short by a unit it
    // requires, which fails once: the early unit is stopped with the key it
    // held. The keyring started by hand after -- its required unit succeeds
    // now -- is handed nothing by an early unit that is gone, takes the
    // hypervisor's credential itself, as without the early window, and
    // opens the vault with the device's own key; nothing of the early
    // window starts again.
    let at = workspace();
    let laid: Vec<Laid> = starts_again()
        .into_iter()
        .chain(keyring_kept_from())
        .collect();
    let image = handed_kept_images(&at, &[&laid]).remove(0);
    let own = vault_secret(&at, "machines/kept/passphrase");
    let handed = [
        credential("atomos.vault", &own),
        staged_unlock_key(
            &at.join("setup.credential"),
            &machine_vault(&at, "kept"),
            &own,
        ),
    ];
    let firmware = enrolled_firmware(&at.join("keys"), &at);
    let one = Installation::of(&at, "one", &image);
    let made = one.installed(&firmware, &handed, &HELD_HANDED);
    let keyring = atomos_config::schema::vault::KEYRING_UNIT;
    let (said, journal) = one.kept_from_its_keyring(&firmware, &handed, ("fails", keyring));
    ended_before_and_started_nothing_again(&said, &journal, keyring);
    // Its journal from the start again on: the keyring's word of the key
    // reaches the console after the start's own last word as often as not,
    // and an opening earlier in the boot does not count.
    let after = from_the_start_again(&journal);
    let opened = fingerprints(after, OPENED_ON_THE_DEVICE);
    assert_eq!(
        opened,
        [made],
        "the keyring started by hand did not open the vault with the device's key:\n{}",
        tail(after)
    );
}
