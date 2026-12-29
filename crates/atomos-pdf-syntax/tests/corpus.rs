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
//! reads them offline ([`Laid`]), its step in a network of its own. A file
//! not laid fails the gate naming the lay, and one not the manifest's
//! names its place to remove before the lay -- never a fetch, never a
//! skip -- but for a file of a server a `.link` names, which the lay said
//! it could not have. The gate's own tests, over stores of their own,
//! need no network and are the `laid` target's. By hand, the whole of it
//! in one line:
//!
//! ```text
//! ATOMOS_PDF_CORPUS=$(cargo xtask pdf-lab lay) cargo test -p atomos-pdf-syntax --features network --test corpus
//! ```
//!
//! A panic and an overrun are caught file by file and named; an abort (a
//! stack overflow, an allocation that fails) ends the test's process, and
//! the output the test harness captured with it. So before each file is
//! read its path is written to a file of its own ([`gate::Reading`]), whose
//! place the gate says at its start on the standard error, which the
//! harness does not capture: after an abort, that file names the file
//! being read. A run that read every file removes it.
//!
//! Behind the `network` feature: its suite's stages lay the corpus from
//! the files' origins before it runs (CONTRIBUTING §5d rule 33).

#![cfg(feature = "network")]

mod gate;

use std::path::Path;

use atomos_pdf_lab::manifest::{Manifest, Reach, TIER};
use atomos_pdf_lab::store::{self, Laid};

use gate::{Gated, gate, held};

/// Verifies: REQ-PDF-33, REQ-PDF-9. Technique: corpus-based robustness
/// testing (fault tolerance on real and fuzzed files). Oracle: the
/// requirement itself -- no panic, no abort, no file past its time -- over
/// the files the stage laid, each held to the manifest's SHA-256.
#[test]
fn every_corpus_file_chosen_reads_whole_with_no_panic_and_in_time() {
    let manifest = Manifest::pinned().expect("the pinned manifest reads");
    let laid = Laid::named(std::env::var_os(store::VARIABLE))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let gated = gate(
        &manifest,
        &laid,
        Reach::of_tier(std::env::var_os(TIER).as_deref()),
        Path::new(env!("CARGO_TARGET_TMPDIR")),
    );
    report(&gated);
    held(&gated);
}

/// The gate's count, said where the run's log keeps it: the files read,
/// and those of a gone server the lay could not have.
#[expect(
    clippy::print_stdout,
    reason = "the gate's count of diagnostics is its record in the run's log (decision 0254 section 8)"
)]
fn report(gated: &Gated) {
    let read = &gated.read;
    println!(
        "parse-level gate: {} files, {} opened ({} pages, {} objects, {} streams decoded \
         whole), {} refused",
        gated.chosen, read.opened, read.pages, read.objects, read.streams, read.refused
    );
    for (code, count) in &gated.counted {
        println!("  diagnostic {code}\t{count}");
    }
    for (why, count) in &gated.refusals {
        println!("  refused: {why}\t{count}");
    }
    if !gated.unlinked.is_empty() {
        println!(
            "  not had, from a server a link names: {:?}",
            gated.unlinked
        );
    }
}
