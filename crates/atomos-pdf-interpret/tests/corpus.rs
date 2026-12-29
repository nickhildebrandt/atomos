// SPDX-License-Identifier: Apache-2.0

//! The corpus gate extended to interpretation (roadmap M22.192): the
//! corpus files the lab pins (`atomos-pdf-lab`'s manifest), each read by
//! the syntax and every page of it interpreted for the screen and for
//! paper, every image of each list decoded small, with no panic, no abort
//! and no page past its time; the findings counted by their code, and the
//! time of a page and the peak of a file's budget said, where the
//! interpreter's measurement record reads them.
//!
//! It reads the files the parse-level gate reads (`atomos-pdf-syntax`'s
//! `tests/corpus.rs`), as that gate reads them: stage 2 the sample its
//! seed chooses of the files fetched whole from their origins, stage 3,
//! where the driver says the release tier (`ATOMOS_CI_TIER=release`), every
//! file ([`Manifest::parse_gate`]). The gate fetches nothing: the stage's
//! preparation lays those files into the lab's store before any test
//! starts -- the driver's job `cargo xtask pdf-corpus lay`, which
//! `ci/legacy.sh` runs for every crate whose tests take the lab -- and
//! names it in `ATOMOS_PDF_CORPUS`; the gate reads them offline, its step
//! in a network of its own, by the lab's one reading of the laid store
//! ([`atomos_pdf_lab::gate`]), whose tests over stores of their own are the
//! lab's. A file not laid fails the gate naming the lay, and one not the
//! manifest's names its place to remove before the lay -- never a fetch,
//! never a skip -- but for a file of a server a `.link` names, which the
//! lay said it could not have. By hand, the whole of it in one line:
//!
//! ```text
//! ATOMOS_PDF_CORPUS=$(cargo xtask pdf-lab lay) cargo test -p atomos-pdf-interpret --features network --test corpus
//! ```
//!
//! A panic and an overrun are caught page by page and named; an abort ends
//! the test's process, and the output the harness captured with it. So
//! before each file is read its path is written to a file of its own
//! ([`atomos_pdf_lab::gate::Reading`]), `interpretation-gate-reading` in
//! cargo's temporary directory for the tests (`CARGO_TARGET_TMPDIR`,
//! `target/tmp` beneath the target directory): after an abort, that file
//! names the file being interpreted. A run that read every file removes
//! it. Its place is said here, not by the gate: a line the gate wrote past
//! the harness's capture would stand in every job's log, a green run's too
//! (CONTRIBUTING §6b).
//!
//! Behind the `network` feature: its suite's stages lay the corpus from
//! the files' origins before it runs (CONTRIBUTING §5d rule 33).

#![cfg(feature = "network")]

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use atomos_budget::{Budget, Limits as BudgetLimits};
use atomos_paint::list::{Item, Kind};
use atomos_pdf_font::Fonts;
use atomos_pdf_font::substitute::SystemFonts;
use atomos_pdf_interpret::{Purpose, interpret};
use atomos_pdf_lab::gate::{Reading, Sorted, read_laid};
use atomos_pdf_lab::manifest::{Manifest, Reach, TIER};
use atomos_pdf_lab::store::{self, Laid};
use atomos_pdf_syntax::context::{Context, Limits};
use atomos_pdf_syntax::diagnostic::Code;
use atomos_pdf_syntax::document::Document;
use atomos_testkit::timeout::Timeout;

/// The budget a file is interpreted within: a gibibyte, and no bound on
/// work of its own -- a page that works without end is ended by its time.
const BUDGET: BudgetLimits = BudgetLimits {
    bytes: 1 << 30,
    work: u64::MAX,
};

/// The size every image of a list is decoded at: small, so that the gate
/// runs the image's way to its pixels and not the cost of large ones.
const DECODED: u32 = 64;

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

/// Verifies: REQ-PDF-246, REQ-PDF-33, REQ-PDF-247. Technique: corpus-based
/// robustness testing (fault tolerance on real and fuzzed files). Oracle:
/// the requirement itself -- no panic, no abort, no page past its time --
/// over the files the stage laid, each held to the manifest's SHA-256.
#[test]
fn every_corpus_file_chosen_interprets_every_page_with_no_panic_and_in_time() {
    let manifest = Manifest::pinned().expect("the pinned manifest reads");
    let laid = Laid::named(std::env::var_os(store::VARIABLE))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut totals = Totals::default();
    let mut panicked = Vec::new();
    let mut overran = Vec::new();
    let sorted = read_laid(
        &manifest,
        &laid,
        Reach::of_tier(std::env::var_os(TIER).as_deref()),
        Reading::beneath(
            Path::new(env!("CARGO_TARGET_TMPDIR")),
            "interpretation gate",
        ),
        |entry, bytes| match gated(bytes, &mut totals) {
            Ended::Whole => {}
            Ended::Panicked => panicked.push(entry.path.clone()),
            Ended::Overran => overran.push(entry.path.clone()),
        },
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    said(&sorted, &mut totals);
    sorted
        .held()
        .unwrap_or_else(|unheld| panic!("{}", atomos_error::said(&unheld)));
    assert_eq!(panicked, Vec::<String>::new(), "the interpreter panicked");
    assert_eq!(
        overran,
        Vec::<String>::new(),
        "a page took longer than {:?}",
        Timeout::Answer.duration()
    );
    assert_eq!(
        totals.interpreted + totals.refused + sorted.unlinked.len(),
        sorted.chosen
    );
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
/// log keeps them; and the files of a gone server the lay could not have.
#[expect(
    clippy::print_stdout,
    reason = "the gate's counts and figures are its record in the run's log, which the measurement record reads"
)]
fn said(sorted: &Sorted, totals: &mut Totals) {
    totals.took.sort_unstable();
    totals.peaks.sort_unstable();
    println!(
        "interpretation gate: {} files, {} interpreted ({} pages for a purpose, {} stopped \
         by the budget, {} missing, {} items), {} refused",
        sorted.chosen,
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
    if !sorted.unlinked.is_empty() {
        println!(
            "  not had, from a server a link names: {:?}",
            sorted.unlinked
        );
    }
}
