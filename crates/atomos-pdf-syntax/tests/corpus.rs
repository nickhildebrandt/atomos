// SPDX-License-Identifier: Apache-2.0

//! The parse-level gate (decision 0254 section 8, roadmap M22.193): the
//! corpus files the lab pins (`atomos-pdf-lab`'s manifest), each read
//! whole by the syntax -- opened, every object of its cross-reference
//! data read, every stream decoded but an image's, every page found --
//! with no panic, no abort and no file past its time, and the diagnostics
//! each recorded counted by their code.
//!
//! Stage 2 reads a sample its seed chooses of the files fetched whole
//! from their origins ([`SEED`], [`SAMPLE`]): a file inside an archive
//! needs its whole archive, a SafeDocs ZIP of a gibibyte, which is stage
//! 3's to fetch. Stage 3, where the driver says the release tier
//! (`ATOMOS_CI_TIER=release`), reads every file. The files are kept in the
//! store beneath the target directory, so a machine fetches each once.
//!
//! A panic and an overrun are caught file by file and named; an abort (a
//! stack overflow, an allocation that fails) ends the test's process, and
//! the output the test harness captured with it. So before each file is
//! read its path is written to a file of its own ([`Reading`]), whose
//! place the gate says at its start on the standard error, which the
//! harness does not capture: after an abort, that file names the file
//! being read. A run that read every file removes it.
//!
//! Behind the `network` feature: it fetches the files from their origins.

#![cfg(feature = "network")]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::mpsc;

use atomos_budget::{Budget, Limits as BudgetLimits};
use atomos_pdf_lab::manifest::{Entry, Gate, Listing, Manifest};
use atomos_pdf_lab::store::Store;
use atomos_pdf_syntax::context::{Context, Limits};
use atomos_pdf_syntax::diagnostic::Code;
use atomos_pdf_syntax::document::Document;
use atomos_pdf_syntax::object::Object;
use atomos_testkit::timeout::Timeout;

/// The seed stage 2's sample is chosen by: the day the gate was made,
/// 2026-12-24, written as a number.
const SEED: u64 = 20_261_224;

/// How many files stage 2 reads.
const SAMPLE: usize = 300;

/// The budget a file is read within: a gibibyte, and no bound on work of
/// its own -- a file that works without end is ended by its time.
const BUDGET: BudgetLimits = BudgetLimits {
    bytes: 1 << 30,
    work: u64::MAX,
};

/// The file that names the corpus file being read, so that an abort,
/// which ends the process before the gate can say anything, leaves the
/// file it was reading named.
struct Reading {
    /// Its path.
    path: PathBuf,
}

impl Reading {
    /// The file in `directory`, its place said as the workspace's tools
    /// say what they do (atomos-output, CONTRIBUTING section 6b): on the
    /// standard error itself, which the harness does not capture -- it
    /// captures only what its tests print -- so an abort cannot take the
    /// line back.
    fn said_in(directory: &Path) -> Self {
        let path = directory.join("parse-gate-reading");
        atomos_output::Output::new(false).note(&format!(
            "parse-level gate: the corpus file being read is named in {}; after an abort it \
             names the file the syntax was reading",
            path.display()
        ));
        Self { path }
    }

    /// `path` named as the file being read, before it is read.
    fn now(&self, path: &str) {
        std::fs::write(&self.path, format!("{path}\n")).expect("the file being read named");
    }

    /// Every file read: nothing is being read.
    fn ended(self) {
        std::fs::remove_file(&self.path).expect("the name of the file being read removed");
    }
}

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

/// The files the gate reads at the tier the driver says: in the release
/// tier every file; otherwise the sample, drawn from the files a source's
/// repository holds at its pinned commit -- fetched by themselves from the
/// repository's host, never from an archive of gibibytes or a third
/// party's server a `.link` names, which would make a stage's verdict
/// another host's.
fn chosen(manifest: &Manifest) -> Vec<&Entry> {
    if std::env::var_os("ATOMOS_CI_TIER").is_some_and(|tier| tier == "release") {
        return manifest.used_by(Gate::Parse).collect();
    }
    manifest
        .sample(Gate::Parse, SEED, usize::MAX)
        .into_iter()
        .filter(|entry| {
            manifest
                .source(entry.source())
                .is_some_and(|source| matches!(source.listing, Listing::Tree(_)))
        })
        .take(SAMPLE)
        .collect()
}

/// Verifies: REQ-PDF-33, REQ-PDF-9. Technique: corpus-based robustness
/// testing (fault tolerance on real and fuzzed files). Oracle: the
/// requirement itself -- no panic, no abort, no file past its time -- over
/// files fetched and held to the manifest's SHA-256.
#[test]
fn every_corpus_file_chosen_reads_whole_with_no_panic_and_in_time() {
    let manifest = Manifest::pinned().expect("the pinned manifest reads");
    let files = chosen(&manifest);
    let store = Store::at(&std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("pdf-corpus"));
    let filled = store.fill(&files, &atomos_oci::fetch::Scheduler::default());
    // A file a `.link` names lies on a third party's server, which may be
    // gone: it is said, and the gate reads what it has. Every other file
    // lies on its source's own host and is had, or the gate fails.
    let (linked, unhad): (Vec<_>, Vec<_>) = filled.failed.iter().partition(|(path, _)| {
        manifest
            .entries()
            .iter()
            .find(|entry| &entry.path == path)
            .and_then(|entry| manifest.source(entry.source()))
            .is_some_and(|source| matches!(source.listing, Listing::Links(_)))
    });
    assert!(
        unhad.is_empty(),
        "corpus files that could not be had: {unhad:#?}"
    );
    let unlinked: Vec<&String> = linked.iter().map(|(path, _)| path).collect();
    let files: Vec<&Entry> = files
        .into_iter()
        .filter(|entry| !unlinked.contains(&&entry.path))
        .collect();
    let mut panicked = Vec::new();
    let mut overran = Vec::new();
    let mut counted: BTreeMap<Code, usize> = BTreeMap::new();
    let mut refusals: BTreeMap<String, usize> = BTreeMap::new();
    let mut read = Totals::default();
    let mut unread = Vec::new();
    let reading = Reading::said_in(Path::new(env!("CARGO_TARGET_TMPDIR")));
    for entry in &files {
        let bytes = match store.read(entry) {
            Ok(bytes) => bytes,
            Err(error) => {
                unread.push((entry.path.clone(), error.to_string()));
                continue;
            }
        };
        reading.now(&entry.path);
        let (sender, receiver) = mpsc::channel();
        std::thread::spawn(move || {
            let read = std::panic::catch_unwind(move || read_whole(bytes));
            let _ = sender.send(read);
        });
        match atomos_testkit::waited::received(&receiver, Timeout::Answer) {
            Ok(Ok(Read::Opened {
                pages,
                objects,
                streams,
                codes,
            })) => {
                read.opened += 1;
                read.pages += pages;
                read.objects += objects;
                read.streams += streams;
                for code in codes {
                    *counted.entry(code).or_default() += 1;
                }
            }
            Ok(Ok(Read::Refused(why))) => {
                read.refused += 1;
                *refusals.entry(why).or_default() += 1;
            }
            Ok(Err(_)) => panicked.push(entry.path.clone()),
            Err(_) => overran.push(entry.path.clone()),
        }
    }
    reading.ended();
    report(files.len(), &read, &counted, &refusals);
    if !unlinked.is_empty() {
        report_unlinked(&unlinked);
    }
    assert!(
        unread.is_empty(),
        "files the store holds wrongly: {unread:?}"
    );
    assert!(panicked.is_empty(), "the syntax panicked on {panicked:?}");
    assert!(
        overran.is_empty(),
        "the syntax took longer than {:?} on {overran:?}",
        Timeout::Answer.duration()
    );
    assert_eq!(read.opened + read.refused, files.len());
}

/// Verifies: REQ-PDF-33. Technique: scenario. Oracle: the gate's
/// definition -- before each file is read its path alone is named in a
/// file of its own, which a run that read every file removes, so that a
/// run an abort ended leaves the file it was reading named.
#[test]
fn the_file_being_read_is_named_where_an_abort_leaves_it() {
    let directory = atomos_testkit::shallow::directory("parse-gate").expect("a directory");
    let reading = Reading::said_in(directory.path());
    let named = directory.path().join("parse-gate-reading");
    reading.now("pdfjs/first.pdf");
    reading.now("verapdf/second file.pdf");
    // What an abort here would leave: the second file, and only it.
    assert_eq!(
        std::fs::read_to_string(&named).expect("named"),
        "verapdf/second file.pdf\n"
    );
    reading.ended();
    assert!(!named.exists());
}

/// The gate's count, said where the run's log keeps it.
#[expect(
    clippy::print_stdout,
    reason = "the gate's count of diagnostics is its record in the run's log (decision 0254 section 8)"
)]
fn report(
    files: usize,
    read: &Totals,
    counted: &BTreeMap<Code, usize>,
    refusals: &BTreeMap<String, usize>,
) {
    println!(
        "parse-level gate: {files} files, {} opened ({} pages, {} objects, {} streams decoded \
         whole), {} refused",
        read.opened, read.pages, read.objects, read.streams, read.refused
    );
    for (code, count) in counted {
        println!("  diagnostic {code}\t{count}");
    }
    for (why, count) in refusals {
        println!("  refused: {why}\t{count}");
    }
}

/// The files a gone server held, said.
#[expect(
    clippy::print_stdout,
    reason = "the files a gone server held are the gate's record in the run's log, not its verdict"
)]
fn report_unlinked(unlinked: &[&String]) {
    println!("  not had, from a server a link names: {unlinked:?}");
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
