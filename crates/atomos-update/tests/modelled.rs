// SPDX-License-Identifier: Apache-2.0

//! The update and its fallback held to a model through random sequences of
//! what befalls a machine (Q-335, roadmap M0.32; decisions 0061 and 0067):
//! a version pushed whole, a push whose power is cut at any question the
//! writer asks, and one whose connection goes -- an abort -- and the
//! machine's starts, each a start of the version systemd-boot chooses that
//! comes up or fails. The machine is the writer's in the test's directory
//! (`common::Machine`), the writer and the ESP's code as they ship; the
//! boot loader is the one model of systemd-boot's choice
//! (`atomos_image::read::started_in`) and its count's rename
//! (`atomos_boot_disk::esp::boot_count`).
//!
//! **A power cut in a process** is the machine's persistent state as it
//! stood when it came: the ESP and slot B taken as they are at the
//! writer's question, the writer left to go on, and what it did after put
//! back as it was -- what a cut leaves where every write before it reached
//! the disk. The block layer's every instant is roadmap M0.136's; a rename
//! cut in the middle on FAT is `writing.rs`'s and `atomos-init`'s.
//!
//! **The model** is what decision 0067 promises of every state a cut
//! leaves: the version that runs, proven, starts again, or the new one,
//! whole in its slot, on trial with the tries it has left, never neither;
//! a version out of tries is passed over for the proven one; and a push of
//! the version whose tries are spent writes nothing.
//!
//! **What it does not reach.** A cut falls only at a question the writer
//! asks its source, never between two of its own writes with no question
//! between them -- between the slot staged and the UKI put in place, say:
//! those are the writer's own tests' (`writing.rs`), each order of its
//! writes cut. A full disk is not among the events: the slot is a
//! partition of a fixed size, written whole or refused before a byte
//! (`written`'s own tests), and an ESP too full for the UKI is roadmap
//! M0.663's. A machine out of memory or of processor time is a process's
//! end or its slowness, which the writer meets as a cut or as a
//! connection gone: both are here; under QEMU they are M0.663's too.

mod common;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use atomos_boot_disk::esp::boot_count;
use atomos_image::entries;
use atomos_syscall_process::replacement::{Existing, Name, moved};
use atomos_update::machine::SlotName;
use atomos_update::written;
use proptest::prelude::{Just, Strategy, prop_oneof};
use proptest::sample::select;
use proptest::strategy::ValueTree;
use proptest::test_runner::{Config, TestCaseError, TestError, TestRunner};

use common::{Handing, Machine, NEWER, RUNNING, Update};

/// How many questions a writer asks of a push that writes a version: the
/// manifest, the system, its verity partition and the UKI.
const QUESTIONS: usize = 4;

/// How a push is handed over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Handed {
    /// Whole.
    Whole,
    /// Whole, the machine's power cut as the writer asks its `n`th
    /// question, from one: its state as it stood then.
    Cut(usize),
    /// The connection gone after `n` questions: the writer's own failure.
    Gone(usize),
}

/// What befalls the machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Befalls {
    /// The newer version pushed to it as it runs.
    Pushed(Handed),
    /// It starts: the version systemd-boot chooses comes up -- and is
    /// marked good, where it is on trial -- or fails before it is.
    Started {
        /// Whether it comes up.
        up: bool,
    },
}

/// The model: the newer version's state on the machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Modelled {
    /// The tries it has left, where its UKI is in place counted.
    tries: Option<u32>,
    /// Whether it came up and was marked good: the run's end.
    good: bool,
    /// Whether the machine is down, the newer version having failed its
    /// start: it starts again before anything is pushed to it.
    down: bool,
}

impl Modelled {
    /// The version the model says systemd-boot starts next.
    fn next(self) -> &'static str {
        if self.good || self.tries.is_some_and(|tries| tries > 0) {
            NEWER
        } else {
            RUNNING
        }
    }
}

/// A plant of the breaker's: a writer that puts the UKI in place before
/// it wrote the system, which a cut finds in place over a slot not whole.
type Plant = fn(&Machine, &Update);

/// The writer as it ships: nothing planted.
fn as_it_ships(_: &Machine, _: &Update) {}

/// The persistent state of `machine`'s ESP and slot B: each file's path
/// below the root and its bytes.
fn persisted(machine: &Machine) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut held = BTreeMap::new();
    let mut pending = vec![machine.esp()];
    while let Some(directory) = pending.pop() {
        for entry in std::fs::read_dir(&directory).expect("listed") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                pending.push(path);
            } else {
                let bytes = std::fs::read(&path).expect("read");
                held.insert(path, bytes);
            }
        }
    }
    for partition in ["dev/vda4", "dev/vda5"] {
        let path = machine.path(partition);
        held.insert(path.clone(), std::fs::read(&path).expect("slot B"));
    }
    held
}

/// `machine`'s ESP and slot B put back as `held` says.
fn put_back(machine: &Machine, held: &BTreeMap<PathBuf, Vec<u8>>) {
    std::fs::remove_dir_all(machine.esp()).expect("the ESP taken away");
    for (path, bytes) in held {
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("its directory");
        std::fs::write(path, bytes).expect("put back");
    }
}

/// The name of the system entry systemd-boot starts next on `machine`'s
/// ESP, below `loader/entries` (roadmap M8.32): the one model of its menu
/// over the ESP's UKIs, its entries and its `loader.conf`.
fn uki_started_next(machine: &Machine) -> String {
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    for directory in [atomos_boot_disk::esp::BOOT_IMAGES, entries::ENTRIES] {
        let Ok(listed) = std::fs::read_dir(machine.esp().join(directory)) else {
            continue;
        };
        for entry in listed {
            let path = entry.expect("an entry").path();
            if path.is_file() {
                let name = path.file_name().expect("a name").to_string_lossy();
                files.push((
                    format!("{directory}/{name}"),
                    std::fs::read(&path).expect("read"),
                ));
            }
        }
    }
    if let Ok(conf) = std::fs::read(machine.esp().join(entries::LOADER_CONF)) {
        files.push((entries::LOADER_CONF.to_owned(), conf));
    }
    let files: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(path, bytes)| (path.as_str(), bytes.as_slice()))
        .collect();
    let menu = atomos_image::read::menu_of(&files);
    atomos_image::boot_entries::started(&menu, Some(entries::DEFAULT), <str as PartialEq>::eq)
        .expect("no tie")
        .expect("one entry started")
        .file
        .clone()
}

/// The version a system entry's file `name` is of, by its stem,
/// `atomos_<version>`.
fn version_of(name: &str) -> String {
    let named = boot_count::read(name).expect("an entry's name");
    named.stem().trim_start_matches("atomos_").to_owned()
}

/// The names of the newer version's system entries on `machine`'s ESP,
/// below `loader/entries`, in order.
fn newer_ukis(machine: &Machine) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(machine.esp().join(entries::ENTRIES))
        .expect("listed")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .into_string()
                .expect("text")
        })
        .filter(|name| {
            boot_count::read(name).is_ok_and(|named| named.stem() == format!("atomos_{NEWER}"))
        })
        .collect();
    names.sort();
    names
}

/// The system entry at `name` on `machine`'s ESP renamed to `to`, as
/// systemd-boot and `systemd-bless-boot` rename it.
fn renamed(machine: &Machine, name: &str, to: &boot_count::Named) {
    let directory = machine.esp().join(entries::ENTRIES);
    moved(
        Name::path(&directory.join(name)),
        Name::path(&directory.join(to.to_string())),
        Existing::Refused,
    )
    .expect("renamed");
}

/// `befalls` done to `machine` and to the model `modelled`, the update
/// `update`, with `plant` planted in the writer: the model's next state --
/// or, where a push handed over whole to a machine that holds none of the
/// newer version wrote nothing, why.
fn stepped(
    (machine, update, plant): (&Machine, &Update, Plant),
    modelled: Modelled,
    befalls: Befalls,
) -> Result<Modelled, String> {
    let mut next = modelled;
    match befalls {
        Befalls::Pushed(_) if modelled.down => {}
        Befalls::Pushed(handed) => {
            // The run's one publication, as its publisher read the machine
            // before the first push -- none taken -- and pushed again as it
            // is after a cut, as `atomos publish` pushes a manifest the
            // machine took before one: not a new publication following
            // the one cut.
            let served = update.following(None, &machine.key);
            let asked = std::cell::Cell::new(0);
            let at_the_cut = std::cell::RefCell::new(None);
            let cut_at = match handed {
                Handed::Cut(n) => Some(n),
                Handed::Whole | Handed::Gone(_) => None,
            };
            let mut handing = Handing::seeing(served, || {
                asked.set(asked.get() + 1);
                if cut_at == Some(asked.get()) {
                    plant(machine, update);
                    *at_the_cut.borrow_mut() = Some(persisted(machine));
                }
                String::new()
            });
            if let Handed::Gone(n) = handed {
                handing.gone_after = Some(n);
            }
            let wrote = written::written(&machine.updater(), &handing, common::pass(), SlotName::B);
            drop(handing);
            let cut = at_the_cut.into_inner();
            if let Some(held) = &cut {
                put_back(machine, held);
            }
            let handed_whole = match handed {
                Handed::Whole => true,
                Handed::Cut(n) => n > QUESTIONS,
                Handed::Gone(n) => n >= QUESTIONS,
            };
            if modelled.tries.is_none() && handed_whole {
                if let Err(error) = &wrote {
                    return Err(format!(
                        "a push handed over whole wrote nothing: {}",
                        atomos_error::said(error)
                    ));
                }
                next.tries = Some(boot_count::TRIES);
            }
        }
        Befalls::Started { up } => {
            let name = uki_started_next(machine);
            let named = boot_count::read(&name).expect("a UKI's name");
            let mut now = name.clone();
            if let Some(started) = named.started() {
                renamed(machine, &name, &started);
                now = started.to_string();
            }
            next.down = false;
            if version_of(&name) == NEWER && !modelled.good {
                next.tries = modelled.tries.map(|tries| tries.saturating_sub(1));
                if up {
                    let blessed = boot_count::read(&now).expect("a UKI's name").with(None);
                    renamed(machine, &now, &blessed);
                    next.good = true;
                } else {
                    next.down = true;
                }
            }
        }
    }
    Ok(next)
}

/// Whether `machine` holds to `modelled` -- the version systemd-boot starts
/// next the model's, never neither; the newer one, where it does, whole in
/// slot B; the running one's UKI on the ESP throughout -- or what it breaks.
fn holds(machine: &Machine, update: &Update, modelled: Modelled) -> Result<(), String> {
    let next = uki_started_next(machine);
    let version = version_of(&next);
    if version != modelled.next() {
        return Err(format!(
            "systemd-boot starts {next}, the model {}",
            modelled.next()
        ));
    }
    if version == NEWER {
        let (system, verity) = machine.slot_b();
        if !system.starts_with(&update.system) || !verity.starts_with(&update.verity) {
            return Err(format!(
                "systemd-boot starts {next}, and slot B does not hold its system whole"
            ));
        }
    }
    let counts: Vec<Option<u32>> = newer_ukis(machine)
        .iter()
        .map(|name| {
            boot_count::read(name)
                .expect("a UKI's name")
                .count()
                .map(boot_count::Count::left)
        })
        .collect();
    let modelled_counts: Vec<Option<u32>> = match (modelled.good, modelled.tries) {
        (true, _) => vec![None],
        (false, Some(tries)) => vec![Some(tries)],
        (false, None) => Vec::new(),
    };
    if counts != modelled_counts {
        return Err(format!(
            "the newer version's UKIs count the tries left as {counts:?}, the model {modelled_counts:?}"
        ));
    }
    let running = machine
        .esp()
        .join(atomos_boot_disk::disk::boot_image(RUNNING));
    if !running.is_file() {
        return Err(format!(
            "the running version's UKI is gone: {}",
            running.display()
        ));
    }
    Ok(())
}

/// The pushes whose power is cut, at each question and at a question past
/// the last.
fn cuts() -> Vec<Befalls> {
    (1..=QUESTIONS + 1)
        .map(|n| Befalls::Pushed(Handed::Cut(n)))
        .collect()
}

/// The pushes whose connection goes, after each question.
fn gones() -> Vec<Befalls> {
    (1..=QUESTIONS)
        .map(|n| Befalls::Pushed(Handed::Gone(n)))
        .collect()
}

/// The starts, one that fails and one that comes up.
fn starts() -> Vec<Befalls> {
    [false, true].map(|up| Befalls::Started { up }).to_vec()
}

/// What befalls a machine, as runs draw it: pushes whole, cut at each
/// question and a question past the last, gone after each, and starts
/// that come up or fail.
fn befalling() -> impl Strategy<Value = Befalls> {
    prop_oneof![
        2 => Just(Befalls::Pushed(Handed::Whole)),
        3 => select(cuts()),
        2 => select(gones()),
        4 => select(starts()),
    ]
}

/// Every step a run may draw, each once, in the order its strategy shrinks
/// towards: the arms in turn, each arm's from its first.
fn every_befalling() -> Vec<Befalls> {
    let mut every = vec![Befalls::Pushed(Handed::Whole)];
    every.extend(cuts());
    every.extend(gones());
    every.extend(starts());
    every
}

/// The fewest steps a run draws: no sequence that fails the model is
/// shorter.
const FEWEST: usize = 1;

/// Every sequence of `length` steps, in the order of [`every_befalling`]
/// from its first step to its last.
fn of_length(length: usize) -> Vec<Vec<Befalls>> {
    let every = every_befalling();
    let mut sequences = vec![Vec::new()];
    for _ in 0..length {
        sequences = sequences
            .into_iter()
            .flat_map(|head| {
                every.iter().map(move |&step| {
                    let mut sequence = head.clone();
                    sequence.push(step);
                    sequence
                })
            })
            .collect();
    }
    sequences
}

/// The cases a run of the model takes, its own count rather than its
/// tier's (§5d rule 34).
// Each step writes a slot of 40 kB and asks systemd-boot's model of a
// handful of UKIs: 64 runs of up to 15 steps hold the property within
// the bound, alongside the writer's own tests.
const CASES: u32 = 64;

/// `run` befallen a new machine, the writer with `plant` planted: where the
/// machine stops holding to the model, after which step and why.
fn ran(plant: Plant, run: &[Befalls]) -> Result<(), String> {
    let machine = Machine::new(None);
    let update = Update::of(NEWER, &machine.key);
    let mut modelled = Modelled::default();
    for &befalls in run {
        if modelled.good {
            break;
        }
        modelled = stepped((&machine, &update, plant), modelled, befalls)
            .and_then(|next| holds(&machine, &update, next).map(|()| next))
            .map_err(|why| format!("after {befalls:?}: {why}"))?;
    }
    Ok(())
}

/// The model run over generated sequences, the writer with `plant`
/// planted: every sequence's machine holding to it after every step.
fn held_through(plant: Plant, configuration: Config) -> Result<(), TestError<Vec<Befalls>>> {
    let mut runner = TestRunner::new(configuration);
    runner.run(&proptest::collection::vec(befalling(), FEWEST..16), |run| {
        ran(plant, &run).map_err(TestCaseError::fail)
    })
}

/// Verifies: REQ-UPDATE-181, REQ-UPDATE-180, REQ-TEST-271. Technique: state-transition, property, fault-injection. Oracle: invariant.
///
/// The invariant: the machine starts the version its model says, the
/// model being decision 0067's every state a cut leaves. A sequence that
/// fails is kept beside this file, and tried first by every later run.
///
/// Every sequence of pushes -- whole, their power cut at any question,
/// their connection gone -- and of starts that come up or fail leaves the
/// machine starting the version the model says: the proven one, or the
/// newer whole in its slot with the tries it has left; and the proven
/// one's UKI on the ESP throughout.
#[test]
fn the_update_and_its_fallback_hold_to_their_model_through_cuts_aborts_and_starts() {
    // Its own count of cases, as CASES says why.
    let kept = atomos_testkit::properties::with_cases_beside(CASES, file!());
    held_through(as_it_ships, kept).expect("every sequence holds to the model");
}

/// The breaker's plant: the UKI put in place counted before anything of
/// the slot was written, as a writer that went in the wrong order. It is
/// laid at the cut, into the state the cut leaves, before that state is
/// taken: the writer's own order is not changed, only what a cut of a
/// writer in the wrong order would leave.
fn in_place_first(machine: &Machine, update: &Update) {
    let newer = entries::Version::new(NEWER).expect("a moment");
    machine.write(
        &format!("efi/{}", atomos_boot_disk::disk::boot_image(NEWER)),
        &update.uki,
    );
    machine.write(
        &format!("efi/{}/atomos_{NEWER}+3-0.conf", entries::ENTRIES),
        entries::installed(newer, entries::Kind::System),
    );
}

/// Verifies: REQ-TEST-271. Technique: fault-injection, property. Oracle: invariant.
///
/// The model's breaker: a writer that puts the UKI in place before the
/// system is written fails the model where a cut finds it so -- runs drawn
/// at random find it -- and the smallest sequence that shows it is one
/// push, its power cut at the first question. The smallest is searched in
/// order of length, every sequence of the fewest steps a run draws first,
/// never read from a shrunk run: proptest deletes a sequence's steps in one
/// pass and keeps a step whose deletion passed while later steps stood,
/// which need not leave the smallest.
#[test]
fn a_writer_that_puts_the_uki_first_fails_the_model_in_one_cut_push() {
    // Its own count of cases, as CASES says why; a failing run is not
    // shrunk, as the smallest is searched below.
    let mut unkept = atomos_testkit::properties::with_cases_unkept(CASES);
    unkept.max_shrink_iters = 0;
    let failed = held_through(in_place_first, unkept).expect_err("the plant fails the model");
    assert!(
        matches!(failed, TestError::Fail(..)),
        "not a failing sequence: {failed:?}"
    );
    let smallest = of_length(FEWEST)
        .into_iter()
        .find_map(|run| ran(in_place_first, &run).err().map(|why| (run, why)));
    let Some((run, why)) = smallest else {
        panic!("no sequence of {FEWEST} step fails the model");
    };
    assert_eq!(run, [Befalls::Pushed(Handed::Cut(1))], "{why}");
}

/// Verifies: REQ-TEST-271. Technique: partition. Oracle: specification.
///
/// The steps the breaker's search tries are the steps a run draws: each a
/// run draws is one of them, and each of them is drawn.
#[test]
fn the_steps_the_breaker_searches_are_those_a_run_draws() {
    let every = every_befalling();
    let mut runner = TestRunner::deterministic();
    let mut drawn: Vec<Befalls> = Vec::new();
    for _ in 0..4096 {
        let step = befalling()
            .new_tree(&mut runner)
            .expect("a step drawn")
            .current();
        assert!(every.contains(&step), "{step:?} is drawn and not searched");
        if !drawn.contains(&step) {
            drawn.push(step);
        }
    }
    assert_eq!(drawn.len(), every.len(), "drawn {drawn:?} of {every:?}");
}

/// Verifies: REQ-UPDATE-181, REQ-TEST-271. Technique: state-transition. Oracle: invariant.
///
/// A step's postcondition holds the tries the newer version's UKI counts
/// to the model's: a machine whose UKI counts one try fewer than the model
/// -- a failed start a rename did not count, or counted twice -- fails it
/// at once, though systemd-boot would still start the newer version.
#[test]
fn a_uki_that_counts_other_tries_than_the_model_fails_the_step_s_postcondition() {
    let machine = Machine::new(None);
    let update = Update::of(NEWER, &machine.key);
    let modelled = stepped(
        (&machine, &update, as_it_ships),
        Modelled::default(),
        Befalls::Pushed(Handed::Whole),
    )
    .expect("pushed whole");
    holds(&machine, &update, modelled).expect("as the model");
    let [name] = newer_ukis(&machine)
        .try_into()
        .expect("one UKI of the newer version");
    let named = boot_count::read(&name).expect("a UKI's name");
    let one_fewer = boot_count::Count::new(2, Some(1)).expect("a count");
    renamed(&machine, &name, &named.with(Some(one_fewer)));
    let why = holds(&machine, &update, modelled).expect_err("one try fewer than the model");
    assert!(
        why.contains("count the tries left as [Some(2)], the model [Some(3)]"),
        "{why}"
    );
}

/// Verifies: REQ-TEST-271. Technique: state-transition. Oracle: specification.
///
/// The persisted state of a machine put back as it was taken: a cut's
/// state is the machine's as the question found it, whatever the writer
/// did after.
#[test]
fn a_machine_put_back_holds_what_was_taken_and_nothing_written_after() {
    let machine = Machine::new(None);
    let taken = persisted(&machine);
    machine.write("efi/EFI/Linux/atomos_later.efi", b"later");
    machine.write("dev/vda4", b"written over");
    put_back(&machine, &taken);
    assert_eq!(persisted(&machine), taken);
    assert!(!Path::new(&machine.path("efi/EFI/Linux/atomos_later.efi")).exists());
}
