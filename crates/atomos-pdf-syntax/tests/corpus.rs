// SPDX-License-Identifier: Apache-2.0

//! The parse-level gate (decision 0254 section 8, roadmap M22.193): the
//! corpus files the lab pins (`atomos-pdf-lab`'s manifest), each read
//! whole by the syntax -- opened, every object of its cross-reference
//! data read, every stream decoded but an image's, every page found --
//! with no panic, no abort and no file past its time, and the diagnostics
//! each recorded counted by their code.
//!
//! Stage 2 reads a sample its seed chooses of the files fetched whole
//! from their origins; stage 3, where the driver says the release tier
//! (`ATOMOS_CI_TIER=release`), reads every file
//! ([`Manifest::parse_gate`]). The gate fetches nothing: the stage's
//! preparation lays those files into the lab's store before any test
//! starts -- the driver's job `cargo xtask pdf-corpus lay`, which
//! `ci/legacy.sh` runs and which runs `cargo xtask pdf-lab lay` within a
//! deadline of its own -- and names it in `ATOMOS_PDF_CORPUS`; the gate
//! reads them offline, its step in a network of its own, by the lab's one
//! reading of the laid store, which the interpretation gate
//! (`atomos-pdf-interpret`'s `tests/corpus.rs`) reads it by too
//! ([`atomos_pdf_lab::gate`]). A file not laid fails the gate naming the
//! lay, and one not the manifest's names its place to remove before the
//! lay -- never a fetch, never a skip -- but for a file of a server a
//! `.link` names, which the lay said it could not have. That reading's
//! tests, over stores of their own, need no network and are the lab's
//! (its `tests/gate.rs`). By hand, the whole of it in one line:
//!
//! ```text
//! ATOMOS_PDF_CORPUS=$(cargo xtask pdf-lab lay) cargo test -p atomos-pdf-syntax --features network --test corpus
//! ```
//!
//! A panic and an overrun are caught file by file and named; an abort (a
//! stack overflow, an allocation that fails) ends the test's process, and
//! the output the test harness captured with it. So before each file is
//! read its path is written to a file of its own
//! ([`atomos_pdf_lab::gate::Reading`]), `parse-level-gate-reading` in
//! cargo's temporary directory for the tests (`CARGO_TARGET_TMPDIR`,
//! `target/tmp` beneath the target directory): after an abort, that file
//! names the file being read. A run that read every file removes it. Its
//! place is said here, not by the gate: a line the gate wrote past the
//! harness's capture would stand in every job's log, a green run's too
//! (CONTRIBUTING §6b).
//!
//! Behind the `network` feature: its suite's stages lay the corpus from
//! the files' origins before it runs (CONTRIBUTING §5d rule 33).

#![cfg(feature = "network")]

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::mpsc;

use atomos_budget::{Budget, Limits as BudgetLimits};
use atomos_pdf_lab::gate::{Reading, Sorted, read_laid};
use atomos_pdf_lab::manifest::{Manifest, Reach, TIER};
use atomos_pdf_lab::store::{self, Laid};
use atomos_pdf_syntax::context::{Context, Limits};
use atomos_pdf_syntax::diagnostic::Code;
use atomos_pdf_syntax::document::Document;
use atomos_pdf_syntax::object::Object;
use atomos_testkit::timeout::Timeout;

/// The budget a file is read within: a gibibyte, and no bound on work of
/// its own -- a file that works without end is ended by its time.
const BUDGET: BudgetLimits = BudgetLimits {
    bytes: 1 << 30,
    work: u64::MAX,
};

/// What reading a file whole came to.
#[derive(Debug)]
enum Read {
    /// It opened: its pages, the objects read, the streams decoded, and
    /// the diagnostics recorded.
    Opened {
        pages: usize,
        objects: usize,
        streams: usize,
        codes: Vec<Code>,
    },
    /// The syntax refused it, with why.
    Refused(String),
}

/// `bytes` read whole: opened, every object read, every stream decoded
/// but an image's, every page found.
fn read_whole(bytes: Vec<u8>) -> Read {
    let context = Context::new(Budget::new(BUDGET), Limits::DEFAULT);
    let document = match Document::read(bytes, context) {
        Ok(document) => document,
        Err(error) => return Read::Refused(error.to_string()),
    };
    let (mut objects, mut streams) = (0, 0);
    for identifier in document.cross_reference().identifiers() {
        if let Some(object) = document.cross_reference().get::<Object<'_>>(identifier) {
            objects += 1;
            if let Object::Stream(stream) = object {
                let decoded = stream.decode(document.context(), None);
                streams += usize::from(decoded.is_complete());
            }
        }
    }
    let pages = document.page_count();
    let pages = (0..pages)
        .filter(|page| document.page(*page).is_some())
        .count();
    let codes = document
        .context()
        .diagnostics()
        .kept()
        .iter()
        .map(|diagnostic| diagnostic.code)
        .collect();
    Read::Opened {
        pages,
        objects,
        streams,
        codes,
    }
}

/// What the syntax's reading of the files laid came to.
#[derive(Debug, Default)]
struct Gated {
    /// The files the syntax panicked on.
    panicked: Vec<String>,
    /// The files it took longer than its time on.
    overran: Vec<String>,
    /// What it read, summed.
    read: Totals,
    /// The diagnostics recorded, by their code.
    counted: BTreeMap<Code, usize>,
    /// Why the files refused were refused, each with how many.
    refusals: BTreeMap<String, usize>,
}

/// What the gate read, summed over its files.
#[derive(Debug, Default)]
struct Totals {
    /// Files opened.
    opened: usize,
    /// Files refused, each with an error.
    refused: usize,
    /// Pages the opened files' trees gave.
    pages: usize,
    /// Objects read.
    objects: usize,
    /// Streams decoded whole.
    streams: usize,
}

impl Gated {
    /// The file `path` of `bytes` read whole on a thread of its own, within
    /// its time.
    fn read(&mut self, path: &str, bytes: Vec<u8>) {
        let (sender, receiver) = mpsc::channel();
        std::thread::spawn(move || {
            let read = std::panic::catch_unwind(move || read_whole(bytes));
            let _ = sender.send(read);
        });
        match receiver.recv_timeout(Timeout::Answer.duration()) {
            Ok(Ok(Read::Opened {
                pages,
                objects,
                streams,
                codes,
            })) => {
                self.read.opened += 1;
                self.read.pages += pages;
                self.read.objects += objects;
                self.read.streams += streams;
                for code in codes {
                    *self.counted.entry(code).or_default() += 1;
                }
            }
            Ok(Ok(Read::Refused(why))) => {
                self.read.refused += 1;
                *self.refusals.entry(why).or_default() += 1;
            }
            Ok(Err(_)) => self.panicked.push(path.to_owned()),
            Err(_) => self.overran.push(path.to_owned()),
        }
    }
}

/// Verifies: REQ-PDF-33, REQ-PDF-9, REQ-PDF-247. Technique: corpus-based
/// robustness testing (fault tolerance on real and fuzzed files). Oracle:
/// the requirement itself -- no panic, no abort, no file past its time --
/// over the files the stage laid, each held to the manifest's SHA-256.
#[test]
fn every_corpus_file_chosen_reads_whole_with_no_panic_and_in_time() {
    let manifest = Manifest::pinned().expect("the pinned manifest reads");
    let laid = Laid::named(std::env::var_os(store::VARIABLE))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut gated = Gated::default();
    let sorted = read_laid(
        &manifest,
        &laid,
        Reach::of_tier(std::env::var_os(TIER).as_deref()),
        Reading::beneath(Path::new(env!("CARGO_TARGET_TMPDIR")), "parse-level gate"),
        |entry, bytes| gated.read(&entry.path, bytes),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    report(&sorted, &gated);
    sorted
        .held()
        .unwrap_or_else(|unheld| panic!("{}", atomos_error::said(&unheld)));
    assert!(
        gated.panicked.is_empty(),
        "the syntax panicked on {:?}",
        gated.panicked
    );
    assert!(
        gated.overran.is_empty(),
        "the syntax took longer than {:?} on {:?}",
        Timeout::Answer.duration(),
        gated.overran
    );
    assert_eq!(
        gated.read.opened + gated.read.refused + sorted.unlinked.len(),
        sorted.chosen
    );
}

/// The gate's count, said where the run's log keeps it: the files read,
/// and those of a gone server the lay could not have.
#[expect(
    clippy::print_stdout,
    reason = "the gate's count of diagnostics is its record in the run's log (decision 0254 section 8)"
)]
fn report(sorted: &Sorted, gated: &Gated) {
    let read = &gated.read;
    println!(
        "parse-level gate: {} files, {} opened ({} pages, {} objects, {} streams decoded \
         whole), {} refused",
        sorted.chosen, read.opened, read.pages, read.objects, read.streams, read.refused
    );
    for (code, count) in &gated.counted {
        println!("  diagnostic {code}\t{count}");
    }
    for (why, count) in &gated.refusals {
        println!("  refused: {why}\t{count}");
    }
    if !sorted.unlinked.is_empty() {
        println!(
            "  not had, from a server a link names: {:?}",
            sorted.unlinked
        );
    }
}
