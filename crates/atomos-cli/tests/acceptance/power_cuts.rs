// SPDX-License-Identifier: Apache-2.0

//! A machine's power cut hard at a durable write (Q-335, roadmap M0.31).
//!
//! **An update** (decisions 0061, 0067): a newer version pushed with
//! `atomos publish`, the machine's power cut as the updater says it took
//! the push, while it writes the free slot, or as it says the version is
//! written, its UKI in place; the next start is of the version before or
//! of the newer one, never neither, every claim holding, and the push
//! made again brings the newer version up, marked good.
//!
//! **A declared dataset** (decision 0054): files of the pooled machine's
//! dataset at `/srv` written whole under a name of their own, synced,
//! renamed over the file and the directory synced, again and again, each
//! replacement said once it is synced -- the act's own lines, which the cut
//! falls after ([`atomos_testkit_machines::qemu::Moment`]). The next start imports
//! the pool without force and every claim holds, and each file is one of
//! its generations whole, never a mixture or cut short, at least the one
//! said last before the cut.
//!
//! **The breaker of both on the ESP** (REQ-FILE-2): the vault's key and
//! the UKI live on the ESP, FAT, whose driver writes a renamed file's size
//! and first cluster with the file, not with its directory. A writer
//! planted on the pooled machine puts each back and says so, cut at its
//! word: in atomos's order, the file synced again under its name, both
//! survive; in the order before, the key's vault does not open and the
//! UKI's machine starts no kernel -- what the vault and update cases fail
//! on.
//!
//! The act runs as a unit of its own, started by root over SSH, so that it
//! goes on while the test reads the console, and its lines reach the
//! console as the journal's under its own name, [`ACT`]. ZFS commits what
//! was not synced with the transaction group of every few seconds: the act
//! holds the group open for two minutes, `zfs_txg_timeout`, so that what a
//! write did not sync itself is still unwritten when the power goes -- the
//! breaker, the same act without its syncs, then loses a write it said.

use std::collections::BTreeMap;
use std::path::Path;

use atomos_testkit::timeout::Timeout;
use atomos_testkit_machines::qemu::{Machine, Moment, Said, Step, plain};

use super::booted::{every_claim_it_makes_about_itself, tail};
use super::mirrored::POOL;
use super::pooled::{as_root, booted_on_its_pool};
use super::slots::{
    Laying, Started, Update, held_with_the_updater, of_the_start, until_said, updated_on,
};
use super::vm::every_pool_claim_holds;

/// The act's name, as its unit and its lines are named.
const ACT: &str = "atomos-cut-act";

/// The directory of the declared dataset `srv` the act writes in.
const WRITTEN_IN: &str = "/srv/cut";

/// The files the act writes, by their names.
pub(crate) const FILES: [&str; 4] = ["0", "1", "2", "3"];

/// How many generations of each file the act writes after the first.
pub(crate) const GENERATIONS: u32 = 6;

/// How many lines a file of one generation holds.
const LINES: usize = 4096;

/// Where OpenZFS reads how many seconds a transaction group is held open
/// at most.
const TXG_TIMEOUT: &str = "/sys/module/zfs/parameters/zfs_txg_timeout";

/// What the act says once a file's generation is written and synced, the
/// file and the generation after it.
const REPLACED: &str = "replaced ";

/// The bytes of file `file`'s generation `generation`: one line, said
/// [`LINES`] times, that names both.
fn generation(file: &str, generation: u32) -> Vec<u8> {
    format!("atomos-cut {file} {generation}\n")
        .repeat(LINES)
        .into_bytes()
}

/// Whether a replacement syncs what it writes: the act as atomos writes, or
/// the breaker's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Writes {
    /// Each file synced before its rename, the directory after it.
    Synced,
    /// Neither: the breaker's plant.
    Unsynced,
}

/// The command that writes generation `$g` of the file `$f` into
/// `$f.new`: `yes`'s lines cut by `head`, and `yes`'s word of the pipe
/// `head` closed discarded. systemd starts the act with `SIGPIPE` ignored
/// (`IgnoreSIGPIPE=yes`), so that `yes` ends on `EPIPE` and says so -- a
/// line of the act's on the console, which a cut would count as one of its
/// steps.
fn generated() -> String {
    format!("yes \"atomos-cut $f $g\" 2>/dev/null | head -n {LINES} > \"$f.new\"")
}

/// The script that writes generation `from` to `to` of every file in turn,
/// `writes` as said, each replacement said once it is done.
fn writing(writes: Writes, generations: std::ops::RangeInclusive<u32>) -> String {
    let (file_synced, directory_synced) = match writes {
        Writes::Synced => ("sync \"$f.new\"; ", "sync .; "),
        Writes::Unsynced => ("", ""),
    };
    format!(
        "set -e; cd {WRITTEN_IN}; for g in $(seq {first} {last}); do for f in {files}; do \
         {generated}; {file_synced}\
         mv \"$f.new\" \"$f\"; {directory_synced}echo \"{REPLACED}$f $g\"; done; done",
        first = generations.start(),
        last = generations.end(),
        files = FILES.join(" "),
        generated = generated(),
    )
}

/// The act started on the machine reached through `port` as root by
/// `root`'s key: OpenZFS's transaction groups held open for 120 s
/// (`zfs_txg_timeout`) -- the value taken by a group opened after it,
/// which `zpool sync` makes the next -- the dataset's files written at
/// their first generation and the pool synced, and then the act, `writes`
/// as said, as the unit [`ACT`] -- started, not waited for. What the act
/// writes is then on the disk only where it synced it: the breaker's
/// unsynced writes are lost at the cut, not written by a group's timer
/// before it.
fn act_started(port: u16, root: &Path, writes: Writes) {
    as_root(
        port,
        root,
        &format!(
            "set -e; mkdir -p {WRITTEN_IN}; systemd-run --wait --quiet --unit={ACT}-first \
             sh -c 'echo 120 > {TXG_TIMEOUT}; zpool sync {POOL}; {}; zpool sync {POOL}'; \
             systemd-run --quiet --unit={ACT} -p SyslogIdentifier={ACT} sh -c '{}'",
            writing(Writes::Synced, 0..=0),
            writing(writes, 1..=GENERATIONS)
        ),
    );
}

/// The generations the act said it replaced before the cut, by file: the
/// newest of each, read from what the machine said up to it.
fn said_replaced(said: &str) -> BTreeMap<String, u32> {
    let step = Step {
        program: ACT,
        begins: REPLACED,
    };
    let mut replaced = BTreeMap::new();
    for line in plain(said).lines() {
        let Some((_, message)) = line.split_once(&format!("{ACT}[")) else {
            continue;
        };
        let Some((_, said)) = message.split_once("]: ") else {
            continue;
        };
        let Some(rest) = said.strip_prefix(step.begins) else {
            continue;
        };
        if let Some((file, generation)) = rest.trim().split_once(' ')
            && let Ok(generation) = generation.parse::<u32>()
        {
            replaced.insert(file.to_owned(), generation);
        }
    }
    replaced
}

/// What each file of the dataset holds on the machine reached through
/// `port` as root by `root`'s key: the generation it is whole, by its
/// digest, or none where it is no generation's.
fn generations_held(port: u16, root: &Path) -> BTreeMap<String, Option<u32>> {
    let digests = as_root(
        port,
        root,
        &format!("cd {WRITTEN_IN} && sha256sum {}", FILES.join(" ")),
    );
    let known: BTreeMap<String, (String, u32)> = FILES
        .iter()
        .flat_map(|file| {
            (0..=GENERATIONS).map(move |number| {
                let digest = atomos_hexadecimal::encode(atomos_cryptography::digest::content(
                    &generation(file, number),
                ));
                (digest, ((*file).to_owned(), number))
            })
        })
        .collect();
    digests
        .lines()
        .filter_map(|line| line.split_once("  "))
        .map(|(digest, file)| {
            let whole = known
                .get(digest)
                .filter(|(of, _)| of == file)
                .map(|(_, number)| *number);
            (file.to_owned(), whole)
        })
        .collect()
}

/// What a cut left of the act's writes: each file a generation whole, at
/// least the one said last before the cut -- or which is not.
fn generations_lost(
    said: &BTreeMap<String, u32>,
    held: &BTreeMap<String, Option<u32>>,
) -> Vec<String> {
    FILES
        .iter()
        .filter_map(|file| {
            let at_least = said.get(*file).copied().unwrap_or(0);
            match held.get(*file).copied().flatten() {
                Some(whole) if whole >= at_least => None,
                Some(whole) => Some(format!(
                    "{file}: generation {whole} whole, {at_least} said written"
                )),
                None => Some(format!("{file}: no generation whole")),
            }
        })
        .collect()
}

/// The machine's power cut at `moment` of the act, `writes` as said, and
/// its next start: every claim holding, the pool's among them -- imported
/// without force -- and what the cut left of the act's writes.
fn cut_during_the_act(
    machine: &Machine,
    (port, root): (u16, &Path),
    writes: Writes,
    further: usize,
) -> Vec<String> {
    let mark = machine.console_mark();
    act_started(port, root, writes);
    let cut = machine.cut_at(
        &Moment {
            step: Step {
                program: ACT,
                begins: REPLACED,
            },
            further,
        },
        mark,
        Timeout::Start.duration(),
    );
    let _ = machine.waiting_for(
        "the summary of its start after the cut",
        Timeout::Boot.duration(),
        |_| {
            machine
                .started_after(cut.end)
                .transcript()
                .contains("TESTD summary")
        },
    );
    let next = machine.started_after(cut.end).plain();
    every_claim_it_makes_about_itself(&next, &[], 20);
    // Imported by the machine's own units, through ZFS's libraries, which
    // never force an import (roadmap M19.51): the import's claim holds.
    every_pool_claim_holds(&next);
    let said = said_replaced(&cut.said);
    assert!(
        !said.is_empty(),
        "the cut came before the act said a replacement:\n{}",
        tail(&cut.said)
    );
    generations_lost(&said, &generations_held(port, root))
}

/// Roadmap M0.31's dataset case (Q-335; REQ-STORAGE-124, REQ-FILE-1,
/// REQ-FILE-2): the pooled machine built in `at`, its power cut at the
/// act's replacement `further` lines after its first, as the run's seed
/// draws it; then at its next start every claim holds, the pool imported
/// without force, and every file of the dataset is a generation whole, at
/// least the one said written. Then the breaker: the same act without its
/// syncs, cut three replacements in, loses a write it said.
///
/// # Panics
///
/// Where any of that is not so, naming what was found.
pub(crate) fn keeps_each_write_said_through_a_cut_at_it(at: &Path, further: usize) {
    let (machine, port, root, _) = booted_on_its_pool(at);
    let lost_synced = cut_during_the_act(&machine, (port, &root), Writes::Synced, further);
    assert!(
        lost_synced.is_empty(),
        "the cut lost writes said synced: {lost_synced:?}"
    );
    let lost_unsynced = cut_during_the_act(&machine, (port, &root), Writes::Unsynced, 3);
    assert!(
        !lost_unsynced.is_empty(),
        "the breaker's writes, never synced, were all kept through the cut: the cut is no \
         power cut, or the transaction group was not held open"
    );
    drop(machine);
}

/// The ESP's directory of the device's key, beneath atomos's own directory
/// there, which its one owner spells: its key wrap, `unlock`, where a
/// passphrase opens the vault, or its seal, `vault.tpm`, where the TPM
/// does (decision 0258 as amended 2026-12-24).
const KEY_ON_THE_ESP: [&str; 2] = [atomos_image_names::ESP_DIRECTORY, "vault"];

/// The ESP's directory of the UKIs systemd-boot starts (decision 0061).
const UKIS_ON_THE_ESP: [&str; 2] = ["EFI", "Linux"];

/// What the planted ESP writer says once it put a file back in place, the
/// file after it.
const PUT_BACK: &str = "put back ";

/// A file of the ESP the planted writer puts back: its directory, and the
/// shell's words that name it there.
#[derive(Debug, Clone, Copy)]
struct OnTheEsp {
    /// The directory, beneath the ESP's mount point, by its parts.
    directory: [&'static str; 2],
    /// The words that name the file in it.
    named: &'static str,
}

/// The device's key wrap or seal, whichever the machine's way keeps.
const THE_KEY: OnTheEsp = OnTheEsp {
    directory: KEY_ON_THE_ESP,
    named: "$(ls unlock vault.tpm 2>/dev/null | head -n 1)",
};

/// The UKI the machine starts, its only one.
const THE_UKI: OnTheEsp = OnTheEsp {
    directory: UKIS_ON_THE_ESP,
    named: "$(ls atomos_*.efi | head -n 1)",
};

/// The script of the planted ESP writer: the file `file` put back in place
/// as a writer on FAT puts it, `writes` as said -- its content kept aside,
/// its name taken away and the directory synced, so that the name the
/// rename gives back is a new entry; the content written under a name of
/// its own and synced, renamed to its name, synced again under it where
/// `writes` is [`Writes::Synced`] -- atomos's replacement on FAT since the
/// vault case found the hole -- and the directory synced; then said.
/// [`Writes::Unsynced`] is the replacement as it was before: a directory's
/// sync, which on FAT does not write the size and first cluster of the
/// renamed file's new entry.
fn put_back_on_the_esp(file: OnTheEsp, writes: Writes) -> String {
    let under_its_name = match writes {
        Writes::Synced => "sync \"$n\"; ",
        Writes::Unsynced => "",
    };
    let esp = atomos_image_names::ESP;
    let [parent, directory] = file.directory;
    let named = file.named;
    format!(
        "set -e; cd {esp}/{parent}/{directory}; n={named}; cp \"$n\" /run/atomos-cut-kept; \
         rm \"$n\"; sync .; cp /run/atomos-cut-kept .replacing-cut; sync .replacing-cut; \
         mv .replacing-cut \"$n\"; {under_its_name}sync .; echo \"{PUT_BACK}$n\""
    )
}

/// The pooled machine reached through `port` as root by `root`'s key, its
/// file `file` of the ESP put back by the planted writer, `writes` as said,
/// as the unit `unit`, and its power cut once the writer says so: where
/// its next start's console begins.
fn cut_as_the_esp_is_written(
    machine: &Machine,
    (port, root): (u16, &Path),
    (file, writes): (OnTheEsp, Writes),
    unit: &str,
) -> atomos_testkit_machines::qemu::Mark {
    let mark = machine.console_mark();
    as_root(
        port,
        root,
        &format!(
            "systemd-run --quiet --unit={unit} -p SyslogIdentifier={ACT} sh -c '{}'",
            put_back_on_the_esp(file, writes)
        ),
    );
    machine
        .cut_at(
            &Moment {
                step: Step {
                    program: ACT,
                    begins: PUT_BACK,
                },
                further: 0,
            },
            mark,
            Timeout::Start.duration(),
        )
        .end
}

/// What the start of `machine` after the cut that ended at `end` said, to
/// its summary.
fn summarised_after(machine: &Machine, end: atomos_testkit_machines::qemu::Mark) -> Said {
    let _ = machine.waiting_for(
        "the summary of its start after the cut",
        Timeout::Boot.duration(),
        |_| {
            machine
                .started_after(end)
                .transcript()
                .contains("TESTD summary")
        },
    );
    machine.started_after(end).plain()
}

/// What the planted ESP writer puts back, and how its loss shows at the
/// next start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Breaking {
    /// The device's key: the vault case's breaker -- lost, the vault does
    /// not open and its claims fail.
    TheKey,
    /// The UKI: the update case's breaker -- lost, no kernel starts,
    /// neither version.
    TheUki,
}

/// The breaker of roadmap M0.31's vault or update case, as `breaking` says
/// (Q-335; REQ-FILE-2): an ESP writer on the pooled machine built in `at`,
/// cut as it says the file put back. In atomos's order -- the file synced
/// again under its name -- the file survives the cut, and every claim holds
/// at the next start; in the order before the vault case found the hole,
/// the key's cut leaves a vault that does not open, its claims failing, and
/// the UKI's a machine that starts no kernel. Last, as no one logs in after
/// either.
///
/// # Panics
///
/// Where any of that is not so, naming what was found.
pub(crate) fn an_esp_writer_is_held_to_its_sync_under_the_name(at: &Path, breaking: Breaking) {
    let (machine, port, root, _) = booted_on_its_pool(at);
    let file = match breaking {
        Breaking::TheKey => THE_KEY,
        Breaking::TheUki => THE_UKI,
    };
    let end = cut_as_the_esp_is_written(
        &machine,
        (port, &root),
        (file, Writes::Synced),
        "atomos-cut-esp-synced",
    );
    every_claim_it_makes_about_itself(&summarised_after(&machine, end), &[], 20);
    let end = cut_as_the_esp_is_written(
        &machine,
        (port, &root),
        (file, Writes::Unsynced),
        "atomos-cut-esp-unsynced",
    );
    match breaking {
        Breaking::TheKey => {
            let next = summarised_after(&machine, end);
            assert!(
                next.transcript()
                    .lines()
                    .any(|line| line.starts_with("TESTD failed vault:")),
                "the key put back unsynced under its name was whole after the cut: the cut is \
                 no power cut, or the ESP not FAT:\n{}",
                tail(&next)
            );
        }
        Breaking::TheUki => {
            let started = machine.try_waiting_for(Timeout::Boot.duration(), |_| {
                !machine.started_after(end).is_empty()
            });
            assert!(
                started.is_err(),
                "the UKI put back unsynced under its name started a kernel after the cut:\n{}",
                tail(&machine.started_after(end))
            );
        }
    }
    drop(machine);
}

/// The updater's steps of a push that the cut falls at: its receiver's
/// word that it took the push and handed it to the writer, which writes the
/// free slot from then on; and the writer's that the version is written,
/// its UKI in place counted.
pub(crate) const UPDATE_WRITES: [Moment<'static>; 2] = [
    Moment {
        step: Step {
            program: "atomos-update",
            begins: "[push-received] ",
        },
        further: 0,
    },
    Moment {
        step: Step {
            program: "atomos-update",
            begins: "[update-written] ",
        },
        further: 0,
    },
];

/// Roadmap M0.31's update case (Q-335; REQ-UPDATE-180): the machine of
/// `acceptance::slots` built in `at`, a newer version pushed to it and its
/// power cut at `moment` of the push; the start after the cut is of the
/// version before or of the newer one -- the newer one where the cut came
/// after it was said written -- every claim holding, the updater's among
/// them; and the push made again brings the newer version up, marked good.
///
/// # Panics
///
/// Where any of that is not so, naming what was found.
pub(crate) fn starts_either_version_after_a_cut_in_a_push(at: &Path, moment: &Moment<'_>) {
    let update = updated_on(
        at,
        Update::AsBuilt,
        (atomos_image::sector::Size::Bytes512, Laying::ByTheTest),
    );
    let Started { machine, port } = update.started(at);
    let (before, after) = (update.verified_before(), update.verified_after());
    until_said(&machine, "TESTD summary", Timeout::Boot.duration());
    let mark = machine.console_mark();
    let publishing = update.publishing(port);
    let cut = machine.cut_at(moment, mark, Timeout::Scenario.duration());
    let cut_off = publishing.cut_off();
    // The start after the cut: the version it starts, and its claims.
    let _ = machine.waiting_for(
        "the summary of the start after the cut",
        Timeout::Boot.duration(),
        |_| {
            machine
                .started_after(cut.end)
                .transcript()
                .contains("TESTD summary")
        },
    );
    let next = machine.started_after(cut.end).plain();
    let newer = next.contains(&after);
    assert!(
        newer != next.contains(&before),
        "the start after the cut started {}:\n{}\n(the publication said: {cut_off})",
        if newer {
            "both versions"
        } else {
            "neither version"
        },
        tail(&next)
    );
    if moment.step.begins == "[update-written] " {
        assert!(
            newer,
            "the version said written did not start after the cut:\n{}",
            tail(&next)
        );
    }
    // The transcript read from the cut on is the next start's alone.
    let booted = of_the_start(&next, if newer { &after } else { &before }, 0);
    every_claim_it_makes_about_itself(&booted, &[], 20);
    if newer {
        held_with_the_updater(
            &booted,
            &["updates:slot", "updates:blessed", "updates:floor"],
        );
        drop(machine);
        return;
    }
    held_with_the_updater(&booted, &["updates:slot", "updates:floor"]);
    // The push made again: written -- what the cut left taken up or written
    // anew -- started and marked good.
    let (mark, from) = (machine.console_mark(), machine.transcript().len());
    let publishing = update.publishing(port);
    let _ = machine.waiting_for(
        &format!("{after:?} and its summary after the push made again"),
        Timeout::Scenario.duration(),
        |said| {
            plain(&machine.said_since(mark)).contains(&after)
                && said.transcript().since(from).contains("TESTD summary")
        },
    );
    let again = Said::new(
        plain(&machine.said_since(mark)),
        machine.transcript().since(from),
    );
    let booted = of_the_start(&again, &after, 0);
    held_with_the_updater(
        &booted,
        &["updates:slot", "updates:blessed", "updates:floor"],
    );
    let (published, publication) = publishing.ended(Timeout::Scenario);
    assert!(published, "{publication}");
    drop(machine);
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{
        FILES, GENERATIONS, Writes, generated, generation, generations_lost, said_replaced, writing,
    };

    /// Verifies: REQ-TEST-270. Technique: partition. Oracle: specification.
    ///
    /// The act's lines read for the newest generation said of each file --
    /// another program's line, a line of no replacement and one of no
    /// number passed over -- and a cut's leavings judged: a file at least
    /// at its said generation kept, one below it or of no generation lost.
    #[test]
    fn the_act_s_lines_and_what_a_cut_left_are_read_as_said() {
        let said = said_replaced(
            "atomos-cut-act[7]: replaced 0 1\n\
             atomos-cut-act[7]: replaced 1 1\n\
             other[8]: replaced 2 1\n\
             atomos-cut-act[7]: started\n\
             atomos-cut-act[7]: replaced 2 x\n\
             atomos-cut-act[7]: replaced 0 2\n",
        );
        assert_eq!(
            said,
            BTreeMap::from([("0".to_owned(), 2), ("1".to_owned(), 1)])
        );
        let held = BTreeMap::from([
            ("0".to_owned(), Some(2)),
            ("1".to_owned(), Some(0)),
            ("2".to_owned(), None),
            ("3".to_owned(), Some(GENERATIONS)),
        ]);
        assert_eq!(
            generations_lost(&said, &held),
            [
                "1: generation 0 whole, 1 said written",
                "2: no generation whole"
            ]
        );
        assert_eq!(
            generation(FILES[1], 3).len(),
            "atomos-cut 1 3\n".len() * 4096
        );
        assert!(
            writing(Writes::Synced, 1..=2).contains(&format!(
                "for g in $(seq 1 2); do for f in 0 1 2 3; do {}; sync \"$f.new\"; mv",
                generated()
            )),
            "{}",
            writing(Writes::Synced, 1..=2)
        );
        assert!(!writing(Writes::Unsynced, 1..=2).contains("sync"));
    }

    /// Verifies: REQ-TEST-270. Technique: error guessing. Oracle: specification.
    ///
    /// A generation written as the act writes it, `SIGPIPE` ignored as
    /// systemd starts the act: whole, and nothing said on standard error,
    /// which would be a line of the act's that a cut counts.
    #[test]
    fn a_generation_is_written_whole_and_says_nothing_when_its_pipe_closes() {
        let directory = atomos_testkit::shallow::directory("cut-generation").expect("a directory");
        let written = atomos_testkit::run::Run::new("sh")
            .args([
                "-c".to_owned(),
                format!("trap '' PIPE; f={}; g=3; {}", FILES[1], generated()),
            ])
            .current_dir(directory.path())
            .output()
            .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why)));
        assert!(written.status.success(), "{written:?}");
        assert_eq!(String::from_utf8_lossy(&written.stderr), "");
        assert_eq!(
            std::fs::read(directory.path().join(format!("{}.new", FILES[1]))).expect("written"),
            generation(FILES[1], 3)
        );
    }
}
