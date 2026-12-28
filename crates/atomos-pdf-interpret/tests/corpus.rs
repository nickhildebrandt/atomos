// SPDX-License-Identifier: Apache-2.0

//! The corpus gate extended to interpretation (roadmap M22.192): the
//! corpus files the lab pins (`atomos-pdf-lab`'s manifest), each read by
//! the syntax and every page of it interpreted for the screen and for
//! paper, every image of each list decoded small, with no panic, no abort
//! and no page past its time; the findings counted by their code, and the
//! time of a page and the peak of a file's budget said, where the
//! interpreter's measurement record reads them.
//!
//! Stage 2 reads the sample the parse-level gate reads ([`SEED`],
//! [`SAMPLE`]): the files fetched whole from their origins. Stage 3, where
//! the driver says the release tier (`ATOMOS_CI_TIER=release`), reads every
//! file. The files are kept in the store beneath the target directory, so
//! a machine fetches each once.
//!
//! A panic and an overrun are caught page by page and named; an abort ends
//! the test's process, and the output the harness captured with it. So
//! before each file is read its path is written to a file of its own
//! ([`Underway`]), whose place the gate says at its start on the standard
//! error: after an abort, that file names the file being interpreted. A run
//! that read every file removes it.
//!
//! Behind the `network` feature: it fetches the files from their origins.

#![cfg(feature = "network")]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use atomos_budget::{Budget, Limits as BudgetLimits};
use atomos_paint::list::{Item, Kind};
use atomos_pdf_font::Fonts;
use atomos_pdf_font::substitute::SystemFonts;
use atomos_pdf_interpret::{Purpose, interpret};
use atomos_pdf_lab::manifest::{Entry, Gate, Listing, Manifest};
use atomos_pdf_lab::store::Store;
use atomos_pdf_syntax::context::{Context, Limits};
use atomos_pdf_syntax::diagnostic::Code;
use atomos_pdf_syntax::document::Document;
use atomos_testkit::timeout::Timeout;

/// The seed the sample is chosen by: the parse-level gate's, so that both
/// gates read the same files.
const SEED: u64 = 20_261_224;

/// How many files stage 2 reads.
const SAMPLE: usize = 300;

/// The budget a file is interpreted within: a gibibyte, and no bound on
/// work of its own -- a page that works without end is ended by its time.
const BUDGET: BudgetLimits = BudgetLimits {
    bytes: 1 << 30,
    work: u64::MAX,
};

/// The size every image of a list is decoded at: small, so that the gate
/// runs the image's way to its pixels and not the cost of large ones.
const DECODED: u32 = 64;

/// The file that names the corpus file being interpreted, so that an
/// abort leaves it named.
struct Underway {
    /// Its path.
    path: PathBuf,
}

impl Underway {
    /// The file in `directory`, its place said on the standard error
    /// itself, which the harness does not capture (CONTRIBUTING section
    /// 6b).
    fn said_in(directory: &Path) -> Self {
        let path = directory.join("interpretation-gate-reading");
        atomos_output::Output::new(false).note(&format!(
            "interpretation gate: the corpus file being interpreted is named in {}; after an \
             abort it names the file the interpreter was reading",
            path.display()
        ));
        Self { path }
    }

    /// `path` named as the file being interpreted, before it is.
    fn now(&self, path: &str) {
        std::fs::write(&self.path, format!("{path}\n")).expect("the file being read named");
    }

    /// Every file interpreted: nothing is being read.
    fn ended(self) {
        std::fs::remove_file(&self.path).expect("the name of the file being read removed");
    }
}

/// What one page's interpretation for one purpose came to.
#[derive(Debug)]
struct Page {
    /// The time it took, its images' decoding included.
    took: Duration,
    /// Its findings' codes, the decoding's with them.
    codes: Vec<Code>,
    /// Whether it ran to the page's end.
    complete: bool,
    /// The items of its list, depth first.
    items: usize,
}

/// What interpreting a file sends, page by page.
#[derive(Debug)]
enum Sent {
    /// The syntax refused the file, with why.
    Refused(String),
    /// A page interpreted.
    Page(Page),
    /// A page the document's tree names but cannot give.
    Missing,
    /// Every page interpreted, and the peak of the file's budget.
    Done { peak: u64 },
}

/// Every item of `items`, depth first.
fn listed_items(items: &[Item]) -> Vec<&Item> {
    let mut walked = Vec::new();
    for item in items {
        walked.push(item);
        match &item.kind {
            Kind::Clip { items, .. } => walked.extend(self::listed_items(items)),
            Kind::Group(group) => walked.extend(self::listed_items(&group.items)),
            _ => {}
        }
    }
    walked
}

/// `bytes` read and every page interpreted for both purposes, each page's
/// outcome sent as it ends, so that the waiting side bounds a page's time
/// and not a file's.
fn interpreted_whole(bytes: Vec<u8>, sender: &mpsc::Sender<Sent>) {
    let budget = Budget::new(BUDGET);
    let context = Context::new(budget.clone(), Limits::DEFAULT);
    let fonts = Fonts::new(context.clone(), Arc::new(SystemFonts::empty()));
    let document = match Document::read(bytes, context) {
        Ok(document) => Arc::new(document),
        Err(error) => {
            let _ = sender.send(Sent::Refused(error.to_string()));
            return;
        }
    };
    for page in 0..document.page_count() {
        for purpose in [Purpose::Display, Purpose::Print] {
            let started = Instant::now();
            let Some(interpretation) = interpret(&document, &fonts, page, purpose) else {
                let _ = sender.send(Sent::Missing);
                continue;
            };
            let items = listed_items(&interpretation.list.items);
            for item in &items {
                if let Kind::Image(image) = &item.kind {
                    let _ = image.source.decoded(DECODED, DECODED, &Budget::new(BUDGET));
                }
            }
            let mut codes: Vec<Code> = interpretation
                .findings
                .kept()
                .iter()
                .map(|finding| finding.code)
                .collect();
            codes.extend(
                interpretation
                    .decoding
                    .findings()
                    .kept()
                    .iter()
                    .map(|finding| finding.code),
            );
            let _ = sender.send(Sent::Page(Page {
                took: started.elapsed(),
                codes,
                complete: interpretation.complete,
                items: items.len(),
            }));
        }
    }
    let _ = sender.send(Sent::Done {
        peak: budget.most_held(),
    });
}

/// The files the gate reads at the tier the driver says: in the release
/// tier every file; otherwise the parse-level gate's sample, drawn from the
/// files a source's repository holds at its pinned commit.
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

/// What the gate read, summed over its files.
#[derive(Debug, Default)]
struct Totals {
    /// Files interpreted to their last page.
    interpreted: usize,
    /// Files the syntax refused.
    refused: usize,
    /// Pages interpreted, a purpose each.
    pages: usize,
    /// Pages the budget stopped.
    incomplete: usize,
    /// Pages a document's tree names and cannot give.
    missing: usize,
    /// Items of every list.
    items: usize,
    /// Each page's time.
    took: Vec<Duration>,
    /// Each interpreted file's peak of its budget.
    peaks: Vec<u64>,
    /// Each finding's code, counted.
    counted: BTreeMap<Code, usize>,
    /// Each refusal's sentence, counted.
    refusals: BTreeMap<String, usize>,
}

/// What a file came to: its pages into `totals`, and whether it panicked
/// or a page overran.
enum Ended {
    /// To its end, or refused.
    Whole,
    /// The interpreter panicked.
    Panicked,
    /// A page took longer than its time.
    Overran,
}

/// The file of `bytes` interpreted on a thread of its own, its pages
/// summed into `totals`.
fn gated(bytes: Vec<u8>, totals: &mut Totals) -> Ended {
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let panicked = std::panic::catch_unwind(|| interpreted_whole(bytes, &sender)).is_err();
        if panicked {
            let _ = sender.send(Sent::Done { peak: u64::MAX });
        }
    });
    loop {
        match receiver.recv_timeout(Timeout::Answer.duration()) {
            Ok(Sent::Refused(why)) => {
                totals.refused += 1;
                *totals.refusals.entry(why).or_default() += 1;
                return Ended::Whole;
            }
            Ok(Sent::Page(page)) => {
                totals.pages += 1;
                totals.incomplete += usize::from(!page.complete);
                totals.items += page.items;
                totals.took.push(page.took);
                for code in page.codes {
                    *totals.counted.entry(code).or_default() += 1;
                }
            }
            Ok(Sent::Missing) => totals.missing += 1,
            Ok(Sent::Done { peak: u64::MAX }) => return Ended::Panicked,
            Ok(Sent::Done { peak }) => {
                totals.interpreted += 1;
                totals.peaks.push(peak);
                return Ended::Whole;
            }
            Err(_) => return Ended::Overran,
        }
    }
}

/// Verifies: REQ-PDF-246, REQ-PDF-33. Technique: corpus-based robustness
/// testing (fault tolerance on real and fuzzed files). Oracle: the
/// requirement itself -- no panic, no abort, no page past its time -- over
/// files fetched and held to the manifest's SHA-256.
#[test]
fn every_corpus_file_chosen_interprets_every_page_with_no_panic_and_in_time() {
    let manifest = Manifest::pinned().expect("the pinned manifest reads");
    let files = chosen(&manifest);
    let store = Store::at(&Path::new(env!("CARGO_TARGET_TMPDIR")).join("pdf-corpus"));
    let filled = store.fill(&files, &atomos_oci::fetch::Scheduler::default());
    // A file a `.link` names lies on a third party's server, which may be
    // gone: it is left out. Every other file lies on its source's own host
    // and is had, or the gate fails.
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
    let mut totals = Totals::default();
    let mut panicked = Vec::new();
    let mut overran = Vec::new();
    let underway = Underway::said_in(Path::new(env!("CARGO_TARGET_TMPDIR")));
    for entry in &files {
        let bytes = store
            .read(entry)
            .expect("the store holds the file it was filled with");
        underway.now(&entry.path);
        match gated(bytes, &mut totals) {
            Ended::Whole => {}
            Ended::Panicked => panicked.push(entry.path.clone()),
            Ended::Overran => overran.push(entry.path.clone()),
        }
    }
    underway.ended();
    said(files.len(), &mut totals);
    assert_eq!(panicked, Vec::<String>::new(), "the interpreter panicked");
    assert_eq!(
        overran,
        Vec::<String>::new(),
        "a page took longer than {:?}",
        Timeout::Answer.duration()
    );
    assert_eq!(totals.interpreted + totals.refused, files.len());
}

/// The value below which `share` of `sorted` lies.
fn quantile<T: Copy + Default>(sorted: &[T], share: f64) -> T {
    let last = sorted.len().saturating_sub(1);
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss,
        reason = "a place among the corpus's pages, far below 2^52"
    )]
    let place = (last as f64 * share).round() as usize;
    sorted.get(place).copied().unwrap_or_default()
}

/// The gate's count, and the figures of its pages, said where the run's
/// log keeps them.
#[expect(
    clippy::print_stdout,
    reason = "the gate's counts and figures are its record in the run's log, which the measurement record reads"
)]
fn said(files: usize, totals: &mut Totals) {
    totals.took.sort_unstable();
    totals.peaks.sort_unstable();
    println!(
        "interpretation gate: {files} files, {} interpreted ({} pages for a purpose, {} stopped \
         by the budget, {} missing, {} items), {} refused",
        totals.interpreted,
        totals.pages,
        totals.incomplete,
        totals.missing,
        totals.items,
        totals.refused
    );
    println!(
        "  page time: median {:?}, 90th {:?}, 99th {:?}, most {:?}; total {:?}",
        quantile(&totals.took, 0.5),
        quantile(&totals.took, 0.9),
        quantile(&totals.took, 0.99),
        totals.took.last().copied().unwrap_or_default(),
        totals.took.iter().sum::<Duration>()
    );
    println!(
        "  file peak of its budget in bytes: median {}, 90th {}, 99th {}, most {}",
        quantile(&totals.peaks, 0.5),
        quantile(&totals.peaks, 0.9),
        quantile(&totals.peaks, 0.99),
        totals.peaks.last().copied().unwrap_or_default()
    );
    for (code, count) in &totals.counted {
        println!("  finding {code}\t{count}");
    }
    for (why, count) in &totals.refusals {
        println!("  refused: {why}\t{count}");
    }
}
