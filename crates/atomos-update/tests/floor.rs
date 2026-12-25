// SPDX-License-Identifier: Apache-2.0

//! The minimum version, the record of the last version marked good beside
//! it and the velocity brake's ledger anchor held to a software TPM
//! (decisions 0078, 0094 and 0097; roadmap M18.4): the program's modes as
//! the units run them -- `floor check`, `floor record`, `floor raise`, `floor held`,
//! `brake anchor` -- through `atomos-tpm`, on a TPM atomos Setup
//! provisioned (`atomos_tpm::nv::lay`, the one call): read,
//! recorded, raised and begun as asked, and never defined, taken away or
//! lowered; what Setup did not define said, an index of another program's
//! at atomos's handle refused for what it is and left, the record after a
//! Secure Boot state changed left as it is, and a TPM that does not answer
//! named. And the brake's clock as the writer reads it, read by
//! `tpm2_readclock` until `atomos-tpm` reads it.
//!
//! Oracles, run by the mechanism stage: each needs `swtpm` and `tpm2-tools`,
//! which give the TPM its storage parent, its PCR 7 and an index of another
//! program's.

mod common;

use std::path::Path;
use std::process::{Child, Output};

use atomos_cryptography::tpm::{Device, NvWriter, Tpm};
use atomos_image::floor::{Floor, count};
use atomos_ledger::anchor::{Anchor as _, Asked, Reading};
use atomos_syscall_process::replacement::{Existing, Name, moved};
use atomos_testkit::timeout::Timeout;
use atomos_testkit::tpm::{
    Emulator, Interposed, TPM_CC_NV_INCREMENT, TPM_CC_NV_READ_PUBLIC, TPM_CC_NV_WRITE,
    TPM_RC_FAILURE,
};
use atomos_tpm::nv::{self, Held};
use atomos_tpm::parent::{self, StorageParent};
use atomos_tpm_model::{Counter, NvIndex, Record};
use atomos_update::floor::{Clock, Error, Lost, Minimum, Proven, held, target};
use atomos_update::kept::{ANCHOR_FAILED, ANCHOR_READING, Kept, Unkept};
use atomos_update::machine::Machine as Updater;
use atomos_update::program::Context;
use atomos_vault::administrator::Day;

use common::{Machine, RUNNING, ran, today};

/// Whether the check of the minimum left its pass on `machine`
/// ([`atomos_image::floor::HELD`]).
fn pass_left(machine: &Machine) -> bool {
    Updater::under(machine.root())
        .floor_directory()
        .join(atomos_image::floor::HELD)
        .is_file()
}

/// A software TPM of the test's own, on a socket in a directory: stopped
/// when it is dropped.
struct SoftwareTpm {
    emulator: Child,
    /// How `tpm2-tools` is told to reach it.
    device: String,
}

impl SoftwareTpm {
    fn started(directory: &Path) -> Self {
        let state = directory.join("state");
        std::fs::create_dir_all(&state).expect("a directory");
        let socket = directory.join("tpm");
        let emulator = atomos_testkit::run::orphanless("/usr/bin/swtpm")
            .args(["socket", "--tpm2", "--flags", "not-need-init,startup-clear"])
            .arg(format!("--tpmstate=dir={}", state.display()))
            .arg(format!("--server=type=unixio,path={}", socket.display()))
            .arg(format!("--ctrl=type=unixio,path={}.ctrl", socket.display()))
            .spawn()
            .expect("swtpm starts");
        let until = std::time::Instant::now() + Timeout::Start.duration();
        while !atomos_testkit::accepting::accepts(&socket) {
            assert!(std::time::Instant::now() < until, "swtpm did not listen");
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/pauses.tsv): swtpm's command and control sockets, asked of \
                          the kernel every 20 ms until they accept; the event it should wait on \
                          instead: sockets the test binds and listens on itself and hands swtpm by \
                          descriptor (`--server` and `--ctrl` with `fd=`), which then need no wait"
            )]
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        Self {
            emulator,
            device: format!("swtpm:path={}", socket.display()),
        }
    }

    /// `commands` run by the image's `sh`, as the unit runs them, told this
    /// TPM: every program they start the image's (decision 0077).
    fn shell_ran(&self, commands: &str) -> Output {
        atomos_testkit::run::pinned("sh")
            .args(["-c", commands])
            .env("TPM2TOOLS_TCTI", &self.device)
            .output()
            .expect("sh runs")
    }
}

impl Drop for SoftwareTpm {
    fn drop(&mut self) {
        let _ = self.emulator.kill();
        let _ = self.emulator.wait();
    }
}

/// A software TPM on a socket in a directory of the test's own, and the
/// directory the commands leave what they read in.
fn with_a_software_tpm() -> (tempfile::TempDir, SoftwareTpm, std::path::PathBuf) {
    // A shallow directory, not CARGO_TARGET_TMPDIR (§5d rule
    // 31): swtpm binds its socket by its path, which deep in a checkout is
    // longer than a socket's address holds.
    let directory = atomos_testkit::shallow::directory("floor").expect("a directory");
    let tpm = SoftwareTpm::started(directory.path());
    let left = directory.path().join("run");
    std::fs::create_dir_all(&left).expect("made");
    (directory, tpm, left)
}

/// A TPM of the test's own in `directory`, its storage parent kept as
/// systemd keeps one and PCR 7 measured as a firmware measures it.
fn tpm_in(directory: &Path) -> Emulator {
    let tpm = Emulator::started(directory);
    tpm.with_parent("ecc256:aes128cfb", directory);
    tpm.extend(7, b"secure boot, with the project's db");
    tpm
}

/// The TPM of `emulator` opened as a program opens it, with its parent.
fn opened(emulator: &Emulator) -> (Tpm, StorageParent) {
    let mut tpm = Tpm::open(Device::Emulator {
        port: emulator.port(),
    })
    .expect("the TPM answers");
    let parent = parent::take(&mut tpm).expect("a parent");
    (tpm, parent)
}

/// PCR 7 as `emulator` holds it now.
fn pcr_7(emulator: &Emulator) -> [u8; 32] {
    let (mut tpm, _) = opened(emulator);
    tpm.pcrs(&[7]).expect("PCR 7")[0]
}

/// The day the version that runs is of.
fn running() -> Day {
    atomos_update::floor::day_of(RUNNING).expect("a day")
}

/// `emulator` as atomos Setup leaves it, the machine installed with the
/// version of `installed`: [`nv::lay`], the one call Setup makes.
fn provisioned(emulator: &Emulator, installed: Day) -> nv::Provisioned {
    nv::lay(
        Device::Emulator {
            port: emulator.port(),
        },
        count(installed.number()),
        &atomos_monotonic::Moved::default(),
    )
    .expect("provisioned")
}

/// What `emulator` holds at `index`, defined with the write policy
/// `policy`.
fn holding(emulator: &Emulator, index: NvIndex, policy: &[u8]) -> Held {
    let (mut tpm, parent) = opened(emulator);
    nv::held(&mut tpm, &parent, index, policy).expect("read")
}

/// The record's write policy for PCR 7 as `emulator` holds it now.
fn proven_policy(emulator: &Emulator) -> [u8; 32] {
    nv::proven_policy(&pcr_7(emulator))
}

/// The context of a run on `machine`, its TPM `emulator`'s, on `today`.
fn on_the_emulator(machine: &Machine, emulator: &Emulator, today: Day) -> Context {
    Context {
        root: machine.root().to_path_buf(),
        today,
        idle: Timeout::Answer.duration(),
        credentials: None,
        clocks: common::clocks(true),
        peak: common::held,
        wait_for_the_clock: common::never_waited,
        tpm: Device::Emulator {
            port: emulator.port(),
        },
        trigger: None,
        floor_read: atomos_update::program::read_the_tpm,
    }
}

/// Verifies: REQ-TPM-22. Requirement: decisions 0078 and 0094 -- the
/// minimum read, held, raised to the version marked good and never lowered,
/// and the record beside it written under its write policy,
/// never lower and never for a version after tomorrow, through
/// `atomos-tpm`. Technique: scenario, the units' order. Oracle: the TPM's
/// own reading of each index, held to its Name.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn the_minimum_and_the_record_are_read_raised_and_written_as_the_units_ask() {
    let directory = atomos_testkit::shallow::directory("floor").expect("a directory");
    let emulator = tpm_in(directory.path());
    let installed = running().days_later(-3);
    let first = provisioned(&emulator, installed);
    assert_eq!(first.minimum, count(installed.number()));
    assert_eq!(first.proven, count(installed.number()));
    let machine = Machine::new(None);
    let context = on_the_emulator(&machine, &emulator, today());
    let updater = Updater::under(machine.root());
    // Read by the check itself as Setup left it: the minimum and the
    // record of its day, the version that runs held, its pass left.
    assert_eq!(
        ran(
            &context,
            &["floor", "check", atomos_image::floor::UNSETTABLE]
        ),
        0
    );
    assert_eq!(
        updater.floor().expect("read"),
        Floor {
            count: first.minimum
        }
    );
    assert_eq!(updater.proven().expect("read"), Proven::Of(installed));
    assert!(pass_left(&machine), "the check's pass is left");
    // Marked good: recorded, then raised, then held -- the raise's unit.
    assert_eq!(ran(&context, &["floor", "record"]), 0);
    assert_eq!(ran(&context, &["floor", "raise"]), 0);
    assert_eq!(
        ran(
            &context,
            &["floor", "held", atomos_image::floor::UNSETTABLE]
        ),
        0
    );
    let at = count(running().number());
    assert_eq!(holding(&emulator, NvIndex::Minimum, &[]), Held::Written(at));
    let policy = proven_policy(&emulator);
    assert_eq!(
        holding(&emulator, NvIndex::Proven, &policy),
        Held::Written(at)
    );
    assert_eq!(updater.floor().expect("read"), Floor { count: at });
    assert_eq!(updater.proven().expect("read"), Proven::Of(running()));
    // Again: nothing counted, nothing written.
    assert_eq!(ran(&context, &["floor", "record"]), 0);
    assert_eq!(ran(&context, &["floor", "raise"]), 0);
    assert_eq!(holding(&emulator, NvIndex::Minimum, &[]), Held::Written(at));
    // A record of a later day: never written lower.
    {
        let (mut tpm, parent) = opened(&emulator);
        nv::proven_written(&mut tpm, &parent, &pcr_7(&emulator), at + 3)
            .expect("written under the record's policy");
    }
    assert_eq!(ran(&context, &["floor", "record"]), 0);
    assert_eq!(
        holding(&emulator, NvIndex::Proven, &policy),
        Held::Written(at + 3)
    );
    // A version of a day after tomorrow -- a build host's clock ahead:
    // neither recorded nor raised to, the raise's unit failed.
    let behind = Context {
        today: running().days_later(-2),
        ..context.clone()
    };
    assert_eq!(ran(&behind, &["floor", "record"]), 0);
    assert_eq!(ran(&behind, &["floor", "raise"]), 1);
    assert_eq!(holding(&emulator, NvIndex::Minimum, &[]), Held::Written(at));
}

/// Verifies: REQ-TPM-22. Requirement: roadmap M9.100 -- a boot not marked
/// good writes nothing to the TPM by the raise's steps, whatever their unit
/// was taken to have judged: each reads the boot's assessment itself before
/// it asks the TPM anything, as systemd 257 may count the raise's
/// condition as passed while it still runs, and a counter once raised
/// never comes down. Technique: state transition -- the version that runs
/// on trial, then marked bad -- each step started as the unit starts it
/// past its condition. Oracle: the TPM itself -- no command asked of it,
/// and each index as Setup left it.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn a_boot_not_marked_good_records_and_raises_nothing_past_its_condition() {
    let directory = atomos_testkit::shallow::directory("floor").expect("a directory");
    let emulator = tpm_in(directory.path());
    let installed = running().days_later(-3);
    provisioned(&emulator, installed);
    let policy = proven_policy(&emulator);
    let machine = Machine::new(None);
    // The version's system entry, which counts its tries; its UKI under
    // `EFI/ATOMOS/` is never renamed (roadmap M8.32).
    let listed =
        |name: &str| machine.path(&format!("efi/{}/{name}", atomos_image::entries::ENTRIES));
    let interposed = Interposed::before(&emulator);
    let context = Context {
        tpm: Device::Emulator {
            port: interposed.port(),
        },
        ..on_the_emulator(&machine, &emulator, today())
    };
    // On trial, its tries left; then marked bad.
    for (from, to) in [
        (
            format!("atomos_{RUNNING}.conf"),
            format!("atomos_{RUNNING}+2-1.conf"),
        ),
        (
            format!("atomos_{RUNNING}+2-1.conf"),
            format!("atomos_{RUNNING}+0-1.conf"),
        ),
    ] {
        moved(
            Name::path(&listed(&from)),
            Name::path(&listed(&to)),
            Existing::Replaced,
        )
        .expect("counted");
        machine.counted_in(Some(&format!("atomos_{RUNNING}+2-1.conf")));
        assert_eq!(
            ran(&context, &["marked-good"]),
            1,
            "{to}: the condition skips"
        );
        assert_eq!(ran(&context, &["floor", "record"]), 1, "{to}");
        assert_eq!(ran(&context, &["floor", "raise"]), 1, "{to}");
    }
    assert_eq!(
        interposed.asked_each([TPM_CC_NV_INCREMENT, TPM_CC_NV_WRITE, TPM_CC_NV_READ_PUBLIC]),
        [0; 3],
        "the TPM asked nothing"
    );
    let at = count(installed.number());
    assert_eq!(holding(&emulator, NvIndex::Minimum, &[]), Held::Written(at));
    assert_eq!(
        holding(&emulator, NvIndex::Proven, &policy),
        Held::Written(at)
    );
    // Marked good since -- its system entry under its name alone: both
    // written.
    moved(
        Name::path(&listed(&format!("atomos_{RUNNING}+0-1.conf"))),
        Name::path(&listed(&format!("atomos_{RUNNING}.conf"))),
        Existing::Replaced,
    )
    .expect("marked good");
    assert_eq!(ran(&context, &["floor", "record"]), 0);
    assert_eq!(ran(&context, &["floor", "raise"]), 0);
    let raised = count(running().number());
    assert_eq!(
        holding(&emulator, NvIndex::Minimum, &[]),
        Held::Written(raised)
    );
    assert_eq!(
        holding(&emulator, NvIndex::Proven, &policy),
        Held::Written(raised)
    );
}

/// Verifies: REQ-TPM-22. Requirement: D-20261223-0423-2 and decision 0094
/// as amended 2026-12-26 -- nothing at run time defines an index: one atomos
/// Setup did not define is said, and the check fails closed. Technique:
/// scenario, a TPM never provisioned. Oracle: the TPM's own answer -- no
/// index at the handle -- after every mode ran.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn what_setup_did_not_define_is_said_and_never_defined() {
    let directory = atomos_testkit::shallow::directory("floor").expect("a directory");
    let emulator = tpm_in(directory.path());
    let machine = Machine::new(None);
    let context = on_the_emulator(&machine, &emulator, today());
    let updater = Updater::under(machine.root());
    assert_eq!(
        ran(
            &context,
            &["floor", "check", atomos_image::floor::UNSETTABLE]
        ),
        1
    );
    let said = atomos_error::said(&updater.floor().expect_err("no minimum"));
    assert!(said.contains("atomos Setup defines it"), "{said}");
    assert_eq!(updater.proven().expect("read"), Proven::Lost(Lost::Absent));
    assert!(!pass_left(&machine), "a check that fails leaves no pass");
    assert_eq!(ran(&context, &["floor", "record"]), 0);
    assert_eq!(ran(&context, &["floor", "raise"]), 1);
    assert_eq!(ran(&context, &["brake", "anchor"]), 1);
    let failed = std::fs::read_to_string(machine.path(&format!(
        "{}/{ANCHOR_FAILED}",
        atomos_brake::clock::ANCHOR.trim_start_matches('/')
    )))
    .expect("said for the pass");
    assert!(failed.contains("atomos Setup defines it"), "{failed}");
    for index in NvIndex::ALL {
        assert_eq!(holding(&emulator, index, &[]), Held::Absent, "{index}");
    }
}

/// Verifies: REQ-TPM-22. Requirement: decision 0094 as amended 2026-12-26
/// (archreview-r37 R37-15) -- an index of another program's at atomos's
/// handle is refused for what it is and never taken away, by Setup and at
/// run time alike. Technique: scenario, a breaker that defines the
/// conflicting index first. Oracle: `tpm2_nvreadpublic`, which still lists
/// it after every mode ran.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn an_index_of_another_program_s_at_atomos_s_handle_is_refused_and_left() {
    let directory = atomos_testkit::shallow::directory("floor").expect("a directory");
    let emulator = tpm_in(directory.path());
    let minimum = format!("{:#x}", NvIndex::Minimum.handle());
    emulator.tool(
        "tpm2_nvdefine",
        &[
            &minimum,
            "-C",
            "o",
            "-s",
            "8",
            "-a",
            "ownerread|ownerwrite|no_da",
        ],
    );
    let refused = nv::lay(
        Device::Emulator {
            port: emulator.port(),
        },
        count(running().number()),
        &atomos_monotonic::Moved::default(),
    );
    assert!(
        matches!(
            refused,
            Err(atomos_tpm::Error::Foreign {
                index: NvIndex::Minimum,
                ..
            })
        ),
        "{refused:?}"
    );
    let machine = Machine::new(None);
    let context = on_the_emulator(&machine, &emulator, today());
    assert_eq!(
        ran(
            &context,
            &["floor", "check", atomos_image::floor::UNSETTABLE]
        ),
        1
    );
    let said = atomos_error::said(&Updater::under(machine.root()).floor().expect_err("refused"));
    assert!(said.contains("another program defined it"), "{said}");
    assert_eq!(ran(&context, &["floor", "raise"]), 1);
    let listed = emulator.asked("tpm2_nvreadpublic", &[&minimum]);
    assert!(
        String::from_utf8_lossy(&listed.stdout).contains("ownerwrite"),
        "{listed:?}"
    );
}

/// Verifies: REQ-TPM-22. Requirement: archreview-r37 R37-15 -- atomos's own
/// record after a firmware's `dbx` update changed PCR 7 is of its shape
/// under another write policy: read as lost, never written and never taken
/// away. Technique: scenario, PCR 7 extended after Setup. Oracle: the
/// record read under the policy Setup defined it with, unchanged.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn the_record_after_a_secure_boot_change_is_left_as_it_is() {
    let directory = atomos_testkit::shallow::directory("floor").expect("a directory");
    let emulator = tpm_in(directory.path());
    let installed = running().days_later(-3);
    provisioned(&emulator, installed);
    let defined = proven_policy(&emulator);
    emulator.extend(7, b"dbx, appended by a firmware update");
    let machine = Machine::new(None);
    let context = on_the_emulator(&machine, &emulator, today());
    assert_eq!(
        ran(
            &context,
            &["floor", "check", atomos_image::floor::UNSETTABLE]
        ),
        0
    );
    assert_eq!(
        Updater::under(machine.root()).proven().expect("read"),
        Proven::Lost(Lost::Unbound)
    );
    assert_eq!(ran(&context, &["floor", "record"]), 0);
    assert_eq!(
        holding(&emulator, NvIndex::Proven, &defined),
        Held::Written(count(installed.number()))
    );
    // The minimum, by its own authorization, is raised all the same.
    assert_eq!(ran(&context, &["floor", "raise"]), 0);
    assert_eq!(
        holding(&emulator, NvIndex::Minimum, &[]),
        Held::Written(count(running().number()))
    );
}

/// Verifies: REQ-UPDATE-74, REQ-UPDATE-75, REQ-UPDATE-83. Technique: scenario.
/// Oracle: specification.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn a_counter_another_counter_ran_ahead_of_is_ahead_and_locks_nothing_out() {
    // Decision 0078, "The residual risk": another counter, defined by a
    // process that may open the TPM, counted forty times and taken away.
    // atomos's counter, which Setup counts for the first time after it,
    // starts above it: forty days past the epoch, ahead of a machine whose
    // clock says the epoch's thirtieth.
    let directory = atomos_testkit::shallow::directory("floor").expect("a directory");
    let emulator = tpm_in(directory.path());
    let other = "0x1800200";
    emulator.tool(
        "tpm2_nvdefine",
        &[
            other,
            "-C",
            "o",
            "-s",
            "8",
            "-a",
            &format!("{:#x}", NvIndex::Minimum.attributes()),
        ],
    );
    for _ in 0..40 {
        emulator.tool("tpm2_nvincrement", &["-C", other, other]);
    }
    emulator.tool("tpm2_nvundefine", &[other, "-C", "o"]);
    let installed = Day::at(0).days_later(atomos_image::floor::EPOCH_DAY + 1);
    let pumped = Floor {
        count: provisioned(&emulator, installed).minimum,
    };
    assert!(pumped.count > 40, "{pumped:?}");

    let today: Day = "2026-01-30".parse().expect("a day");
    let tomorrow = today.days_later(1);
    let day = atomos_update::floor::day(pumped);
    // Held: the version that runs, of today, below it -- ahead, not below,
    // by a clock its keeper set: the check of a trial passes, said loudly,
    // held to the record of its own day; and by a clock nobody set, below:
    // closed.
    assert_eq!(
        held(
            pumped,
            "20260130t0800z",
            Clock::Synchronised(today),
            Proven::Of(today)
        ),
        Ok(Minimum::Ahead { day, tomorrow })
    );
    assert!(matches!(
        held(
            pumped,
            "20260130t0800z",
            Clock::Unsynchronised,
            Proven::Of(today)
        ),
        Err(Error::Unsynchronised { .. })
    ));
    // Raised: not, the unit failed on every start, said loudly.
    assert!(matches!(
        target(pumped, "20260130t0800z", today),
        Err(Error::Ahead(_))
    ));
    // Judged: by the version that runs alone.
    assert_eq!(Minimum::of(pumped, today).enforced(), None);
}

/// Verifies: REQ-TPM-22. Requirement: decision 0097 as amended -- the
/// ledger's anchor begun once where the ledger asks for it and it was never
/// counted, the count read written into the record beside it -- a begin cut
/// off before it is filled at the next reading --, raised one count a pass,
/// and kept across a TPM stopped without a shutdown. Technique: scenario.
/// Oracle: [`atomos_ledger::anchor::counter`] on the TPM's own answers.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn the_ledger_s_anchor_is_begun_when_asked_and_raised_one_count_a_pass() {
    let directory = atomos_testkit::shallow::directory("floor").expect("a directory");
    let emulator = tpm_in(directory.path());
    provisioned(&emulator, running());
    let device = Device::Emulator {
        port: emulator.port(),
    };
    let mut kept = Kept::open(device).expect("opened");
    assert_eq!(kept.anchor().expect("read"), Reading::Undefined);
    kept.anchor_asked(Asked::Begin).expect("begun");
    let Reading::Begun(first) = kept.anchor().expect("read") else {
        panic!("not begun");
    };
    // A raise to the count the pass after the begin anchored.
    kept.anchor_asked(Asked::Raise(first + 1)).expect("raised");
    assert_eq!(kept.anchor().expect("read"), Reading::Counted(first + 1));
    drop(kept);
    // Stopped without a shutdown: the count outlives it.
    let state = emulator.lost_power();
    let emulator = Emulator::on(state);
    let device = Device::Emulator {
        port: emulator.port(),
    };
    let mut kept = Kept::open(device).expect("opened");
    assert_eq!(kept.anchor().expect("read"), Reading::Counted(first + 1));
    drop(kept);
    // The unit's run: read, nothing asked of a ledger anchored elsewhere,
    // and left for the pass as it is.
    let machine = Machine::new(None);
    let context = on_the_emulator(&machine, &emulator, today());
    assert_eq!(ran(&context, &["brake", "anchor"]), 0);
    assert!(Updater::under(machine.root()).held().is_ok());
}

/// Verifies: REQ-TPM-22. Requirement: decision 0097 as amended -- the
/// begin writes the count it reads into the record over whatever the record
/// held. Technique: fault injection -- the record written before the begin,
/// as whoever holds its empty authorization may (the model check's
/// `BeginKeepsTheRecord`). Oracle: the reading after the begin, begun at
/// the counter's count.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn a_record_written_before_the_begin_is_written_over_by_it() {
    let directory = atomos_testkit::shallow::directory("floor").expect("a directory");
    let emulator = tpm_in(directory.path());
    provisioned(&emulator, running());
    let (mut tpm, parent) = opened(&emulator);
    nv::write(
        &mut tpm,
        &parent,
        Record::AnchorBegun,
        &[],
        &NvWriter::Own,
        12_345,
    )
    .expect("written before the begin");
    drop(tpm);
    let mut kept = Kept::open(Device::Emulator {
        port: emulator.port(),
    })
    .expect("opened");
    assert_eq!(kept.anchor().expect("read"), Reading::Undefined);
    kept.anchor_asked(Asked::Begin).expect("begun");
    let read = kept.anchor().expect("read");
    assert!(
        matches!(read, Reading::Begun(first) if first != 12_345),
        "{read:?}"
    );
}

/// Verifies: REQ-TPM-22. Requirement: decision 0097 as amended -- a begin
/// cut off after it counted and before it wrote the record is read begun
/// at that count, the record filled with it. Technique: scenario, the
/// count made by hand. Oracle: the record, read back.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn a_begin_cut_off_before_its_record_is_filled_at_the_next_reading() {
    let directory = atomos_testkit::shallow::directory("floor").expect("a directory");
    let emulator = tpm_in(directory.path());
    provisioned(&emulator, running());
    {
        let (mut tpm, parent) = opened(&emulator);
        nv::increment(&mut tpm, &parent, Counter::LedgerAnchor).expect("counted");
    }
    let Held::Written(count) = holding(&emulator, NvIndex::LedgerAnchor, &[]) else {
        panic!("not counted");
    };
    assert_eq!(
        holding(&emulator, NvIndex::AnchorBegun, &[]),
        Held::Unwritten
    );
    let mut kept = Kept::open(Device::Emulator {
        port: emulator.port(),
    })
    .expect("opened");
    assert_eq!(kept.anchor().expect("read"), Reading::Begun(count));
    drop(kept);
    assert_eq!(
        holding(&emulator, NvIndex::AnchorBegun, &[]),
        Held::Written(count)
    );
}

/// Verifies: REQ-TPM-22. Requirement: the brief tpmnv item 5 -- a TPM that
/// does not answer fails the brake's clock unit, the cause said and left for
/// the pass, never taken for an anchor. Technique: fault injection, the
/// TPM stopped. Oracle: the exit status and what the pass reads.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn an_anchor_the_tpm_does_not_answer_for_fails_the_unit_and_is_said() {
    let directory = atomos_testkit::shallow::directory("floor").expect("a directory");
    let emulator = tpm_in(directory.path());
    provisioned(&emulator, running());
    let machine = Machine::new(None);
    let context = on_the_emulator(&machine, &emulator, today());
    drop(emulator.lost_power());
    assert_eq!(ran(&context, &["brake", "anchor"]), 1);
    let said = atomos_error::said(&Updater::under(machine.root()).held().expect_err("refused"));
    assert!(said.contains("was not read"), "{said}");
}

/// Verifies: REQ-TPM-22. Requirement: decision 0078 -- the raise's unit
/// fails where the TPM refuses the count it read the minimum for.
/// Technique: fault injection -- `TPM2_NV_Increment` refused
/// (`TPM_RC_FAILURE`) after the minimum and the record were read. Oracle:
/// specification (TPM 2.0 Part 3, `TPM2_NV_Increment`): the unit fails,
/// and the minimum the TPM holds is the one it held.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn a_raise_the_tpm_refuses_fails_the_unit_and_counts_nothing() {
    let directory = atomos_testkit::shallow::directory("floor").expect("a directory");
    let emulator = tpm_in(directory.path());
    let first = provisioned(&emulator, running().days_later(-3));
    let machine = Machine::new(None);
    assert_eq!(
        ran(
            &on_the_emulator(&machine, &emulator, today()),
            &["floor", "record"]
        ),
        0
    );
    let interposed = Interposed::before(&emulator);
    interposed.answering(|code| (code == TPM_CC_NV_INCREMENT).then_some(TPM_RC_FAILURE));
    let refusing = Context {
        tpm: Device::Emulator {
            port: interposed.port(),
        },
        ..on_the_emulator(&machine, &emulator, today())
    };
    assert_eq!(ran(&refusing, &["floor", "raise"]), 1);
    assert_eq!(interposed.asked(TPM_CC_NV_INCREMENT), 1);
    assert_eq!(
        holding(&emulator, NvIndex::Minimum, &[]),
        Held::Written(first.minimum)
    );
}

/// Verifies: REQ-UPDATE-106. Technique: scenario, fault-injection.
/// Oracle: reference (swtpm's clock).
#[test]
#[ignore = "an oracle: needs swtpm and the pinned tpm2_readclock, sh and mv, and the mechanism stage runs it"]
fn the_brake_s_unit_leaves_the_boot_and_the_tpm_s_clock_as_the_writer_reads_them() {
    const BOOT: &str = "5e9a4b0c0d6f4f4e9a554a1c1b0d2e3f";
    // Decision 0097: what the brake's clock unit reads before each writer's
    // pass -- the boot as systemd's %b gives it -- read as the writer reads
    // it, the TPM's clock moving on.
    let (_directory, tpm, left) = with_a_software_tpm();
    let sensed = || {
        let out = tpm.shell_ran(&atomos_brake::clock::sense_commands(
            &left.display().to_string(),
            BOOT,
        ));
        assert!(out.status.success(), "{out:?}");
        assert!(!left.join("sensed.new").exists(), "sensed.new left behind");
        atomos_brake::clock::read(&std::fs::read_to_string(left.join("sensed")).expect("left"))
            .expect("it reads")
    };
    let first = sensed();
    #[expect(
        clippy::disallowed_methods,
        reason = "debt (ci/pauses.tsv): the TPM's clock let move on for 50 ms between two \
                  readings; the event it should wait on instead: none, a clock is set rather than \
                  let pass: the TPM's clock set forward by the test (TPM2_ClockSet, tpm2_setclock) \
                  between the readings"
    )]
    std::thread::sleep(std::time::Duration::from_millis(50));
    let second = sensed();
    assert_eq!(
        atomos_hexadecimal::encode(first.boot),
        BOOT,
        "the boot as told"
    );
    assert_eq!(first.boot, second.boot, "one boot");
    let (Some(then), Some(now)) = (first.tpm, second.tpm) else {
        panic!("no TPM clock: {first:?} {second:?}");
    };
    assert!(
        now.clock > then.clock,
        "the TPM's clock moved on: {then:?} then {now:?}"
    );
    // The TPM out of reach: the boot alone, and the unit never fails.
    let out = atomos_testkit::run::pinned("sh")
        .args([
            "-c",
            &atomos_brake::clock::sense_commands(&left.display().to_string(), BOOT),
        ])
        .env("TPM2TOOLS_TCTI", "swtpm:path=/nonexistent")
        .output()
        .expect("sh runs");
    assert!(out.status.success(), "{out:?}");
    let alone =
        atomos_brake::clock::read(&std::fs::read_to_string(left.join("sensed")).expect("left"))
            .expect("it reads");
    assert_eq!((alone.boot, alone.tpm), (first.boot, None));
}

/// Verifies: REQ-TPM-22. Requirement: decisions 0078 and 0097 as amended
/// -- a unit that cannot take away what an earlier run left, or leave what
/// it read, fails and says so; a ledger that does not read asks nothing of
/// the anchor; a machine that names no version, or one of a day after
/// tomorrow, is never raised to; what the brake's unit left that cannot be
/// read is no reading. Technique: fault injection -- a directory where a
/// file is left, a directory that cannot be written, the version's file
/// taken away and written otherwise. Oracle: specification: each unit's
/// status as its unit expects it.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn a_unit_that_cannot_leave_what_it_read_fails_and_says_so() {
    use std::os::unix::fs::PermissionsExt as _;
    let directory = atomos_testkit::shallow::directory("floor").expect("a directory");
    let emulator = tpm_in(directory.path());
    provisioned(&emulator, running());
    let machine = Machine::new(None);
    let context = on_the_emulator(&machine, &emulator, today());
    let mode = |path: &Path, mode| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("set");
    };
    let anchor = machine.path(atomos_brake::clock::ANCHOR.trim_start_matches('/'));
    // What an earlier run left that cannot be taken away: the unit fails.
    std::fs::create_dir_all(anchor.join(ANCHOR_READING).join("held")).expect("made");
    assert_eq!(ran(&context, &["brake", "anchor"]), 1);
    std::fs::remove_dir_all(anchor.join(ANCHOR_READING)).expect("taken away");
    // A ledger that does not read -- a file where its log's directory
    // is: nothing asked of the anchor, its reading left all the same.
    machine.ledger_taken_away();
    machine.write(
        &format!("efi/{}", atomos_update::ledger::LOG),
        "not a ledger\n",
    );
    assert_eq!(ran(&context, &["brake", "anchor"]), 0);
    assert!(anchor.join(ANCHOR_READING).is_file());
    // A directory the reading cannot be left in: the unit fails.
    std::fs::remove_file(anchor.join(ANCHOR_READING)).expect("taken away");
    mode(&anchor, 0o500);
    let unleft = ran(&context, &["brake", "anchor"]);
    mode(&anchor, 0o755);
    assert_eq!(unleft, 1);
    // The same of the minimum's reading, which the check makes itself: a
    // check that cannot leave it fails, and passes nothing.
    let held = ["floor", "check", atomos_image::floor::UNSETTABLE];
    assert_eq!(ran(&context, &held), 0);
    let floor = Updater::under(machine.root()).floor_directory();
    std::fs::remove_file(floor.join(atomos_image::floor::HELD)).expect("taken away");
    mode(&floor, 0o500);
    let unleft = ran(&context, &held);
    mode(&floor, 0o755);
    assert_eq!(unleft, 1);
    assert!(
        !pass_left(&machine),
        "a check that left nothing passes nothing"
    );
    // A pass an earlier run left that cannot be taken away: the check
    // fails before it reads anything.
    std::fs::create_dir_all(floor.join(atomos_image::floor::HELD).join("held")).expect("made");
    assert_eq!(ran(&context, &held), 1);
    std::fs::remove_dir_all(floor.join(atomos_image::floor::HELD)).expect("taken away");
    // No version the machine runs: nothing recorded, and never raised to.
    std::fs::remove_file(machine.path(atomos_update::release::FILE)).expect("taken away");
    assert_eq!(ran(&context, &["floor", "record"]), 0);
    assert_eq!(ran(&context, &["floor", "raise"]), 1);
    // A version of a day after tomorrow: never raised to.
    machine.write(
        atomos_update::release::FILE,
        "ID=atomos\nIMAGE_VERSION=20991231t0000z\n",
    );
    assert_eq!(ran(&context, &["floor", "raise"]), 1);
    // What the brake's unit left that cannot be read: no reading.
    std::fs::create_dir_all(anchor.join(ANCHOR_FAILED).join("held")).expect("made");
    assert!(Updater::under(machine.root()).held().is_err());
}

/// Verifies: REQ-TPM-22. Requirement: decisions 0078, 0094 and 0097 as
/// amended -- indices defined and never written are said for what they
/// are: a minimum never counted, a record of no version, which the first
/// start marked good writes, a counter begun beside no record of its
/// begin; nothing asked does nothing, and a raise before the begin is
/// refused. Technique: state transition -- each index defined, the anchor
/// counted, the record of its begin never defined. Oracle: specification,
/// and the TPM's own reading of the record after the write.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn indices_defined_and_never_written_are_said_for_what_they_are() {
    let directory = atomos_testkit::shallow::directory("floor").expect("a directory");
    let emulator = tpm_in(directory.path());
    let policy = proven_policy(&emulator);
    let (mut tpm, parent) = opened(&emulator);
    for (index, policy) in [
        (NvIndex::Minimum, &[][..]),
        (NvIndex::Proven, &policy[..]),
        (NvIndex::LedgerAnchor, &[][..]),
    ] {
        nv::define(&mut tpm, &parent, index, policy).expect("defined");
    }
    nv::increment(&mut tpm, &parent, Counter::LedgerAnchor).expect("counted");
    drop(tpm);
    let mut kept = Kept::open(Device::Emulator {
        port: emulator.port(),
    })
    .expect("opened");
    assert!(matches!(kept.minimum(), Err(Unkept::Uncounted)));
    assert_eq!(kept.proven().expect("read"), Proven::Lost(Lost::Empty));
    let missing = kept
        .anchor()
        .expect_err("the record of the begin is missing");
    assert!(
        matches!(
            missing,
            Unkept::Tpm(atomos_tpm::Error::Missing(NvIndex::AnchorBegun))
        ),
        "{missing:?}"
    );
    // Said in one line, with the one way to lay it.
    assert_eq!(
        atomos_error::said(&missing),
        format!(
            "the TPM holds no NV index at the handle of {}: atomos Setup defines it as it \
             installs the machine, and nothing defines it again at run time -- the machine was \
             installed otherwise, or the TPM cleared or the index taken away since; installing \
             the machine with atomos Setup lays it",
            NvIndex::AnchorBegun
        )
    );
    assert!(matches!(kept.anchor_asked(Asked::Nothing), Ok(())));
    assert!(matches!(
        kept.anchor_asked(Asked::Raise(5)),
        Err(Unkept::Unbegun)
    ));
    drop(kept);
    // The record of no version: the first start marked good writes it.
    let machine = Machine::new(None);
    let context = on_the_emulator(&machine, &emulator, today());
    assert_eq!(ran(&context, &["floor", "record"]), 0);
    assert_eq!(
        holding(&emulator, NvIndex::Proven, &policy),
        Held::Written(count(running().number()))
    );
}
