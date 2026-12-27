// SPDX-License-Identifier: Apache-2.0

//! `renderer`: the session's compositor draws on a GPU's own driver, through
//! the render node it was given, and Mesa keeps no shader cache for it
//! (roadmap M22.285, measurement 0237; the rulebook's R22.57).
//!
//! The compositor says at its start how it draws -- `draws with <renderer>
//! on /dev/dri/renderD<n>` where it made its renderer on the render node,
//! `cannot draw on <node>, so draws on the card's own open: <why>` where
//! that failed, and `draws in software, with <renderer>: every frame costs
//! the processor` where Mesa named no GPU's driver -- and Mesa says in the
//! same stream whatever it does with a shader cache: `Failed to create
//! <directory> for shader cache (<why>)---disabling.` where it was refused
//! a directory, `disk shader cache: hits = <n>, misses = <n>` where it kept
//! one. The confinement of every compositor says
//! `MESA_SHADER_CACHE_DISABLE=true` (`atomos_modules::systemd::
//! MESA_ENVIRONMENT`), so none of Mesa's lines about a cache is ever said.
//!
//! The claim reads the lines each running compositor wrote to the journal
//! in this boot, by its process id and the boot's id, with the journal's
//! one reader of its format -- the shipper's, `atomos_node::journal` -- and
//! judges them alone ([`judged`]):
//!
//! - any line of Mesa's about a shader cache fails it: the disabling did
//!   not reach the compositor;
//! - a compositor that could not draw on its render node fails it;
//! - one drawn by the processor leaves it unmet, the reason said: a
//!   software renderer neither keeps a cache nor names a GPU, so the claim
//!   is answered elsewhere, on a machine with one -- never held here;
//! - one whose renderer line the journal does not hold -- removed with an
//!   old file, or not read -- leaves it invalid;
//! - and it holds where every compositor's line names its renderer on a
//!   render node.
//!
//! QEMU's machines draw with softpipe, which makes no cache, so only a
//! machine with a GPU -- the test laptop, stage 3 -- can hold it.

use std::collections::BTreeMap;

use atomos_node::journal::Journal;
use atomos_node::journal::cursor::Cursor;
use atomos_node::journal::file::Entry;
use atomos_test_record::{Conclusion, Measure, Unit, Verdict};

use crate::command::Settings;
use crate::machine::{self, Machine};
use crate::session;

/// The claim's word.
pub const CLAIM: &str = "renderer";

/// What the claim traces to.
pub const REQUIREMENTS: [&str; 4] = ["M22.285", "R22.57", "0237", "0263"];

/// How the compositor's line begins where its renderer is made.
pub const DRAWS_WITH: &str = "draws with ";

/// What that line ends with where the renderer is made on a render node:
/// ` on ` and the node's path.
pub const ON_A_RENDER_NODE: &str = " on /dev/dri/renderD";

/// How its line begins where its render node failed it.
pub const NOT_ON_THE_NODE: &str = "cannot draw on ";

/// How its line begins where it draws in software.
pub const IN_SOFTWARE: &str = "draws in software, with ";

/// What every line of Mesa's about a shader cache holds, in lower case:
/// `Failed to create ... for shader cache`, `Cannot use ... for shader
/// cache`, `disk shader cache: hits = ...` (Mesa 25.0's
/// `disk_cache_os.c` and `disk_cache.c`).
pub const SHADER_CACHE: &str = "shader cache";

/// The file whose line is the machine's identity, which names its
/// journal's directory.
pub const MACHINE_ID: &str = "/etc/machine-id";

/// The file whose line is this boot's identity.
pub const BOOT_ID: &str = "/proc/sys/kernel/random/boot_id";

/// Where journald keeps a machine's journal: on its storage, and in memory
/// until the storage is there, or where the journal is kept in memory
/// alone.
pub const JOURNALS: [&str; 2] = ["/var/log/journal", "/run/log/journal"];

/// The most entries one batch of the reader hands over: the compositor's
/// lines, a few dozen a start, fit in the first.
pub const BATCH: usize = 1024;

/// The most batches read of one directory: a bound on a journal journald
/// writes faster than it is read, far above any machine's whole journal
/// (each batch reads up to [`atomos_node::journal::PASSED_OVER`] times
/// [`BATCH`] entries).
pub const BATCHES: usize = 4096;

/// Why the journal was not read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The machine's or the boot's identity could not be read.
    #[error(transparent)]
    Machine(#[from] machine::Error),
    /// The boot's identity is no boot id.
    #[error("{BOOT_ID} holds no boot id: {0:?}")]
    NoBoot(String),
    /// The machine keeps no journal directory.
    #[error("the machine keeps no journal in {} or {}", JOURNALS[0], JOURNALS[1])]
    NoJournal,
}

/// What the journal held of the compositors' processes in this boot.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Read {
    /// Each line, by the process that said it, oldest first.
    pub lines: Vec<(u32, String)>,
    /// What of the journal could not be read, a line each.
    pub unread: Vec<String>,
}

/// The claim asked of `machine`.
#[must_use]
pub fn run(machine: &Machine, _settings: &Settings) -> Conclusion {
    let pids = session::compositors(machine);
    if pids.is_empty() {
        return record(
            Verdict::Unmet,
            Vec::new(),
            vec![format!(
                "no process runs {}: no session to ask",
                session::COMPOSITOR
            )],
        );
    }
    match read(machine, &pids, (BATCH, BATCHES)) {
        Ok(read) => judged(&pids, &read),
        Err(why) => record(Verdict::Invalid, Vec::new(), vec![atomos_error::said(&why)]),
    }
}

/// The lines the processes `pids` wrote to `machine`'s journal in this
/// boot, oldest first, read `batch` entries a time and in `batches` at
/// most a directory: [`BATCH`] and [`BATCHES`] on a machine.
///
/// # Errors
///
/// [`Error`] where the machine's or the boot's identity does not read, or
/// it keeps no journal directory at all.
pub fn read(
    machine: &Machine,
    pids: &[u32],
    (batch, batches): (usize, usize),
) -> Result<Read, Error> {
    let machine_id = machine.text(MACHINE_ID)?;
    let boot = machine.text(BOOT_ID)?;
    let boot = identity(&boot).ok_or_else(|| Error::NoBoot(boot.trim().to_owned()))?;
    let directories: Vec<String> = JOURNALS
        .iter()
        .map(|journals| format!("{journals}/{}", machine_id.trim()))
        .filter(|directory| machine.path(directory).is_dir())
        .collect();
    if directories.is_empty() {
        return Err(Error::NoJournal);
    }
    let said_by = |entry: &Entry| -> Option<u32> {
        (entry.boot_id == boot)
            .then(|| entry.field("_PID"))
            .flatten()
            .and_then(|pid| std::str::from_utf8(pid).ok())
            .and_then(|pid| pid.parse::<u32>().ok())
            .filter(|pid| pids.contains(pid))
    };
    let mut read = Read::default();
    let mut entries: Vec<(u64, u32, String)> = Vec::new();
    for directory in directories {
        let mut journal = Journal::of(&machine.path(&directory));
        read.unread.extend(journal.looked_at());
        let mut cursor = Cursor::default();
        let mut read_batches = 0;
        loop {
            let held = journal.after(&cursor, batch, &|entry| said_by(entry).is_some());
            read.unread.extend(held.said);
            // Each entry handed over was selected by its process.
            entries.extend(held.entries.into_iter().filter_map(|entry| {
                let pid = said_by(&entry)?;
                let message = entry.field("MESSAGE").map_or_else(String::new, |message| {
                    String::from_utf8_lossy(message).into_owned()
                });
                Some((entry.realtime, pid, message))
            }));
            cursor = held.cursor;
            read_batches += 1;
            if !held.more {
                break;
            }
            if read_batches == batches {
                read.unread.push(format!(
                    "{directory}: not read to its end within {batches} batches"
                ));
                break;
            }
        }
    }
    // The two directories hold an entry once: journald moves what it kept
    // in memory to the storage.
    entries.sort_by_key(|(realtime, _, _)| *realtime);
    read.lines = entries
        .into_iter()
        .map(|(_, pid, line)| (pid, line))
        .collect();
    Ok(read)
}

/// A boot's or a machine's id, as the kernel writes it -- 32 hexadecimal
/// digits, in groups joined by `-` -- as its 16 bytes.
#[must_use]
pub fn identity(text: &str) -> Option<[u8; 16]> {
    let digits: Vec<u8> = text.trim().bytes().filter(|byte| *byte != b'-').collect();
    let mut bytes = [0u8; 16];
    hex::decode_to_slice(digits, &mut bytes).ok()?;
    Some(bytes)
}

/// How one compositor draws, as its lines say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Drawn {
    /// On a GPU's own driver, through a render node.
    OnTheNode,
    /// On the card's own open: its render node failed it.
    NotOnTheNode,
    /// By the processor.
    InSoftware,
    /// The journal holds no line of how.
    Unsaid,
}

/// The claim judged from what the journal held of the compositors `pids`.
#[must_use]
pub fn judged(pids: &[u32], read: &Read) -> Conclusion {
    let mut drawn: BTreeMap<u32, Drawn> = pids.iter().map(|pid| (*pid, Drawn::Unsaid)).collect();
    let mut evidence = Vec::new();
    let mut cached = 0i64;
    for (pid, line) in &read.lines {
        let Some(how) = drawn.get_mut(pid) else {
            continue;
        };
        if line.to_lowercase().contains(SHADER_CACHE) {
            cached += 1;
            evidence.push(format!("process {pid} said: {line}"));
        } else if line.starts_with(NOT_ON_THE_NODE) {
            *how = Drawn::NotOnTheNode;
            evidence.push(format!("process {pid} said: {line}"));
        } else if line.starts_with(IN_SOFTWARE) {
            if *how != Drawn::NotOnTheNode {
                *how = Drawn::InSoftware;
            }
            evidence.push(format!("process {pid} said: {line}"));
        } else if line.starts_with(DRAWS_WITH) && line.contains(ON_A_RENDER_NODE) {
            if *how == Drawn::Unsaid {
                *how = Drawn::OnTheNode;
            }
            evidence.push(format!("process {pid} said: {line}"));
        }
    }
    evidence.extend(read.unread.iter().cloned());
    let measures = vec![
        Measure::new("shader-cache-lines", cached, Unit::Count),
        Measure::new(
            "lines-read",
            i64::try_from(read.lines.len()).unwrap_or(i64::MAX),
            Unit::Count,
        ),
    ];
    let of = |kind: Drawn| -> Vec<u32> {
        drawn
            .iter()
            .filter(|(_, how)| **how == kind)
            .map(|(pid, _)| *pid)
            .collect()
    };
    let (verdict, why) = if cached > 0 {
        (
            Verdict::Failed,
            format!(
                "Mesa said {cached} lines about a shader cache: MESA_SHADER_CACHE_DISABLE did not \
                 reach the compositor (measurement 0237)"
            ),
        )
    } else if !of(Drawn::NotOnTheNode).is_empty() {
        (
            Verdict::Failed,
            format!(
                "processes {:?} could not draw on their render node",
                of(Drawn::NotOnTheNode)
            ),
        )
    } else if !of(Drawn::Unsaid).is_empty() {
        (
            Verdict::Invalid,
            format!(
                "the journal holds no line of how processes {:?} draw: it says nothing of \
                 their renderer",
                of(Drawn::Unsaid)
            ),
        )
    } else if !of(Drawn::InSoftware).is_empty() {
        (
            Verdict::Unmet,
            format!(
                "processes {:?} are drawn by the processor, which keeps no shader cache and \
                 names no GPU: the claim is answered elsewhere, on a machine with one",
                of(Drawn::InSoftware)
            ),
        )
    } else {
        (
            Verdict::Held,
            format!(
                "processes {:?} draw on a GPU's driver through their render node, and Mesa said \
                 nothing of a shader cache",
                of(Drawn::OnTheNode)
            ),
        )
    };
    evidence.push(why);
    record(verdict, measures, evidence)
}

/// The claim's record.
fn record(verdict: Verdict, measures: Vec<Measure>, evidence: Vec<String>) -> Conclusion {
    Conclusion {
        claim: CLAIM.to_owned(),
        requirements: REQUIREMENTS.map(str::to_owned).to_vec(),
        verdict,
        measures,
        evidence,
    }
}

#[cfg(test)]
mod tests {
    use atomos_node::journal::file::File;
    use atomos_test_record::{Measure, Unit, Verdict};
    use proptest::prelude::*;

    use super::{
        BATCH, BATCHES, BOOT_ID, JOURNALS, MACHINE_ID, Read, identity, judged, read, record, run,
    };
    use crate::command::Settings;
    use crate::machine::Machine;
    use crate::session::COMPOSITOR;

    /// The test laptop's compositor's start, as its journal held it on
    /// 2026-12-23 (measurement 0237), with the confinement's disabling.
    const ON_THE_GPU: [&str; 2] = [
        "draws with Mesa Intel(R) Iris(R) Xe Graphics (RPL-U) on /dev/dri/renderD128",
        "frames: 412 drawn, 3 late",
    ];

    /// The same start before it: Mesa refused the home it would keep its
    /// cache in, once for each of the two iris screens it made.
    const REFUSED_A_CACHE: [&str; 3] = [
        "Failed to create /home/a-person for shader cache (Permission denied)---disabling.",
        "Failed to create /home/a-person for shader cache (Permission denied)---disabling.",
        "draws with Mesa Intel(R) Iris(R) Xe Graphics (RPL-U) on /dev/dri/renderD128",
    ];

    /// A start whose cache was kept, its statistics said.
    const KEPT_A_CACHE: [&str; 2] = [
        "draws with Mesa Intel(R) Iris(R) Xe Graphics (RPL-U) on /dev/dri/renderD128",
        "disk shader cache:  hits = 9, misses = 0",
    ];

    /// A QEMU machine's start: softpipe on the virtual GPU's render node.
    const IN_SOFTWARE: [&str; 2] = [
        "draws with softpipe on /dev/dri/renderD128",
        "draws in software, with softpipe: every frame costs the processor",
    ];

    /// A start whose render node failed it.
    const NOT_ON_THE_NODE: [&str; 2] = [
        "cannot draw on /dev/dri/renderD128, so draws on the card's own open: EGL has no \
         display",
        "draws with Mesa Intel(R) Iris(R) Xe Graphics (RPL-U) on /dev/dri/card1",
    ];

    fn said(pid: u32, lines: &[&str]) -> Read {
        Read {
            lines: lines.iter().map(|line| (pid, (*line).to_owned())).collect(),
            unread: Vec::new(),
        }
    }

    #[test]
    fn a_compositor_drawn_on_its_render_node_without_a_cache_holds() {
        let record = judged(&[52_384], &said(52_384, &ON_THE_GPU));
        assert_eq!(record.verdict, Verdict::Held, "{record:?}");
        assert_eq!(record.claim, "renderer");
        assert_eq!(
            record.measures,
            [
                Measure::new("shader-cache-lines", 0, Unit::Count),
                Measure::new("lines-read", 2, Unit::Count)
            ]
        );
        assert_eq!(
            record.evidence,
            [
                "process 52384 said: draws with Mesa Intel(R) Iris(R) Xe Graphics (RPL-U) on \
                 /dev/dri/renderD128",
                "processes [52384] draw on a GPU's driver through their render node, and Mesa \
                 said nothing of a shader cache"
            ]
        );
    }

    #[test]
    fn any_line_of_mesa_s_about_a_shader_cache_fails_it() {
        for (lines, count) in [(&REFUSED_A_CACHE[..], 2), (&KEPT_A_CACHE[..], 1)] {
            let record = judged(&[71_357], &said(71_357, lines));
            assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
            assert_eq!(
                record.measures[0],
                Measure::new("shader-cache-lines", count, Unit::Count)
            );
            assert_eq!(
                record.evidence.last().map(String::as_str),
                Some(
                    format!(
                        "Mesa said {count} lines about a shader cache: MESA_SHADER_CACHE_DISABLE \
                         did not reach the compositor (measurement 0237)"
                    )
                    .as_str()
                )
            );
        }
        // Also beside a compositor drawn by the processor.
        let mut lines = said(7, &IN_SOFTWARE);
        lines.lines.push((7, KEPT_A_CACHE[1].to_owned()));
        assert_eq!(judged(&[7], &lines).verdict, Verdict::Failed);
    }

    #[test]
    fn a_compositor_drawn_by_the_processor_is_answered_elsewhere_never_held() {
        let record = judged(&[903], &said(903, &IN_SOFTWARE));
        assert_eq!(record.verdict, Verdict::Unmet, "{record:?}");
        assert_eq!(
            record.evidence.last().map(String::as_str),
            Some(
                "processes [903] are drawn by the processor, which keeps no shader cache and \
                 names no GPU: the claim is answered elsewhere, on a machine with one"
            )
        );
        // Whichever line the journal held first.
        let mut reversed = IN_SOFTWARE;
        reversed.reverse();
        assert_eq!(
            judged(&[903], &said(903, &reversed)).verdict,
            Verdict::Unmet
        );
        // And with a second compositor on a GPU beside it.
        let mut both = said(903, &IN_SOFTWARE);
        both.lines.extend(said(904, &ON_THE_GPU).lines);
        assert_eq!(judged(&[903, 904], &both).verdict, Verdict::Unmet);
    }

    #[test]
    fn a_compositor_its_render_node_failed_fails_it() {
        let record = judged(&[44], &said(44, &NOT_ON_THE_NODE));
        assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
        assert_eq!(
            record.evidence.last().map(String::as_str),
            Some("processes [44] could not draw on their render node")
        );
        // Drawn in software on the card's open after it: still failed.
        let mut lines = said(44, &NOT_ON_THE_NODE);
        lines.lines.push((44, IN_SOFTWARE[1].to_owned()));
        assert_eq!(judged(&[44], &lines).verdict, Verdict::Failed);
    }

    #[test]
    fn a_compositor_whose_renderer_line_is_not_in_the_journal_leaves_it_invalid() {
        let mut lines = said(52_384, &ON_THE_GPU);
        // Another process's lines, and one of a compositor no longer
        // running, are not its.
        lines.lines.push((1, IN_SOFTWARE[1].to_owned()));
        lines
            .unread
            .push("system@1.journal~: the file could not be read".to_owned());
        let record = judged(&[52_384, 60_000], &lines);
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert_eq!(
            record.evidence[1..],
            [
                "system@1.journal~: the file could not be read".to_owned(),
                "the journal holds no line of how processes [60000] draw: it says nothing of \
                 their renderer"
                    .to_owned()
            ]
        );
        assert_eq!(
            record.measures[1],
            Measure::new("lines-read", 3, Unit::Count)
        );
        // A renderer line on no render node is none.
        let card = judged(&[5], &said(5, &[NOT_ON_THE_NODE[1]]));
        assert_eq!(card.verdict, Verdict::Invalid, "{card:?}");
    }

    #[test]
    fn a_machine_without_a_session_is_not_asked() {
        let directory = tempfile::tempdir().expect("a directory");
        let record = run(&Machine::under(directory.path()), &Settings::default());
        assert_eq!(record.verdict, Verdict::Unmet);
        assert_eq!(
            record.evidence,
            [format!("no process runs {COMPOSITOR}: no session to ask")]
        );
    }

    /// The machine under `root` running the compositor as `pid`, its
    /// identity and its boot's `boot` written as the kernel writes them.
    fn laid_out(root: &std::path::Path, pid: u32, boot: &str) -> Machine {
        let machine = Machine::under(root);
        let process = machine.path(&format!("/proc/{pid}"));
        std::fs::create_dir_all(&process).expect("a process");
        if !process.join("exe").is_symlink() {
            std::os::unix::fs::symlink(COMPOSITOR, process.join("exe")).expect("its program");
        }
        let random = machine.path(BOOT_ID);
        std::fs::create_dir_all(random.parent().expect("a directory")).expect("made");
        std::fs::write(random, format!("{boot}\n")).expect("written");
        std::fs::create_dir_all(machine.path("/etc")).expect("made");
        std::fs::write(
            machine.path(MACHINE_ID),
            "0fec05e2f2524efb82411d5b5587b4a5\n",
        )
        .expect("written");
        machine
    }

    /// The process, boot and line of the first entry of a journal file
    /// journald wrote that a process said a message in.
    fn first_message(bytes: &[u8]) -> (u32, [u8; 16], String) {
        let mut file = File::open(bytes).expect("a journal file");
        (0..file.entries())
            .map(|index| file.entry(index).expect("an entry"))
            .find_map(|entry| {
                let pid = std::str::from_utf8(entry.field("_PID")?)
                    .ok()?
                    .parse()
                    .ok()?;
                let message = String::from_utf8_lossy(entry.field("MESSAGE")?).into_owned();
                Some((pid, entry.boot_id, message))
            })
            .expect("a process's message")
    }

    #[test]
    fn the_compositor_s_lines_are_read_from_the_journal_journald_wrote() {
        let written = atomos_testkit::journal_files::ARCHIVED;
        let (pid, boot, message) = first_message(written);
        let directory = tempfile::tempdir().expect("a directory");
        // The boot id as the kernel writes it, in groups.
        let hex = hex::encode(boot);
        let grouped = format!(
            "{}-{}-{}-{}-{}",
            &hex[..8],
            &hex[8..12],
            &hex[12..16],
            &hex[16..20],
            &hex[20..]
        );
        let machine = laid_out(directory.path(), pid, &grouped);
        let journal = machine.path(&format!("{}/0fec05e2f2524efb82411d5b5587b4a5", JOURNALS[0]));
        std::fs::create_dir_all(&journal).expect("made");
        std::fs::write(journal.join("system.journal"), written).expect("written");
        let held = read(&machine, &[pid], (BATCH, BATCHES)).expect("read");
        assert!(held.unread.is_empty(), "{held:?}");
        assert_eq!(held.lines.first(), Some(&(pid, message.clone())));
        assert!(held.lines.iter().all(|(said_by, _)| *said_by == pid));
        // Read an entry a batch, the same lines, oldest first.
        assert_eq!(
            read(&machine, &[pid], (1, BATCHES)).expect("read").lines,
            held.lines
        );
        // A journal not read to its end within the bound is said so, and
        // what was read is kept.
        assert!(held.lines.len() > 1, "{held:?}");
        let bounded = read(&machine, &[pid], (1, 1)).expect("read");
        assert_eq!(bounded.lines, [(pid, message)]);
        assert_eq!(
            bounded.unread,
            [format!(
                "{}/0fec05e2f2524efb82411d5b5587b4a5: not read to its end within 1 batches",
                JOURNALS[0]
            )]
        );
        // Another process's lines, or another boot's, are none of them.
        assert_eq!(
            read(&machine, &[pid + 1], (BATCH, BATCHES)).expect("read"),
            Read::default()
        );
        let other = laid_out(
            directory.path(),
            pid,
            "00000000-0000-0000-0000-000000000001",
        );
        assert_eq!(
            read(&other, &[pid], (BATCH, BATCHES)).expect("read"),
            Read::default()
        );
        // The claim asked of it judges those lines: the fixture's process is
        // no compositor that says how it draws.
        let asked = run(
            &laid_out(directory.path(), pid, &grouped),
            &Settings::default(),
        );
        assert_eq!(asked.verdict, Verdict::Invalid, "{asked:?}");
    }

    #[test]
    fn a_machine_whose_journal_or_identity_does_not_read_is_said_so() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), 10, "a boot");
        assert_eq!(
            read(&machine, &[10], (BATCH, BATCHES)).map_err(|error| atomos_error::said(&error)),
            Err("/proc/sys/kernel/random/boot_id holds no boot id: \"a boot\"".to_owned())
        );
        let machine = laid_out(directory.path(), 10, "fab35aa1-059f-4d78-8b8d-5abf2eddb9bc");
        assert_eq!(
            read(&machine, &[10], (BATCH, BATCHES)).map_err(|error| atomos_error::said(&error)),
            Err("the machine keeps no journal in /var/log/journal or /run/log/journal".to_owned())
        );
        let asked = run(&machine, &Settings::default());
        assert_eq!(asked.verdict, Verdict::Invalid);
        std::fs::remove_file(machine.path(MACHINE_ID)).expect("removed");
        assert_eq!(
            read(&machine, &[10], (BATCH, BATCHES)).map_err(|error| atomos_error::said(&error)),
            Err(
                "/etc/machine-id could not be read: No such file or directory (os error 2)"
                    .to_owned()
            )
        );
        // A journal directory with a file that is no journal: said, and
        // the lines of the rest read.
        let machine = laid_out(directory.path(), 10, "fab35aa1-059f-4d78-8b8d-5abf2eddb9bc");
        let journal = machine.path(&format!("{}/0fec05e2f2524efb82411d5b5587b4a5", JOURNALS[1]));
        std::fs::create_dir_all(&journal).expect("made");
        std::fs::write(journal.join("system.journal"), b"no journal").expect("written");
        let held = read(&machine, &[10], (BATCH, BATCHES)).expect("read");
        assert_eq!(held.lines, Vec::<(u32, String)>::new());
        assert_eq!(held.unread.len(), 1, "{held:?}");
        assert!(held.unread[0].starts_with("system.journal: "), "{held:?}");
        assert_eq!(
            record(Verdict::Held, Vec::new(), Vec::new()).requirements,
            ["M22.285", "R22.57", "0237", "0263"]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Whatever the journal held, the claim says its verdict with a
        /// reason, and never holds where one of Mesa's lines about a shader
        /// cache is among a compositor's.
        #[test]
        fn any_lines_are_judged_and_a_cache_line_never_holds(
            lines in proptest::collection::vec((0u32..4, ".{0,80}"), 0..12),
            cached in any::<bool>(),
        ) {
            let mut read = Read {
                lines,
                unread: Vec::new(),
            };
            if cached {
                read.lines.push((1, KEPT_A_CACHE[1].to_owned()));
            }
            let record = judged(&[1, 2], &read);
            prop_assert!(!record.evidence.is_empty());
            if cached {
                prop_assert_eq!(record.verdict, Verdict::Failed);
            }
        }

        /// A boot id reads back from what the kernel writes, grouped or
        /// not; anything else of another length or with a digit that is
        /// none reads as no id.
        #[test]
        fn a_boot_id_reads_back(bytes in any::<[u8; 16]>(), noise in "[^0-9a-fA-F-]") {
            let hex = hex::encode(bytes);
            prop_assert_eq!(identity(&hex), Some(bytes));
            let grouped = format!("{}-{}\n", &hex[..8], &hex[8..]);
            prop_assert_eq!(identity(&grouped), Some(bytes));
            prop_assert_eq!(identity(&hex[1..]), None);
            prop_assert_eq!(identity(&format!("{}{noise}", &hex[1..])), None);
        }
    }
}
