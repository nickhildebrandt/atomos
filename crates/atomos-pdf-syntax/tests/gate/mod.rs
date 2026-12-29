// SPDX-License-Identifier: Apache-2.0

//! The parse-level gate's reading of a laid store (decision 0254 section
//! 8, REQ-PDF-247), which its targets share: the gate over the corpus
//! the stage laid (`corpus`, behind the `network` feature, whose suite's
//! stages lay it) and the gate's own tests over stores of their own,
//! which need no network (`laid`).

#![allow(dead_code, reason = "each test target uses a part of what is shared")]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::mpsc;

use atomos_budget::{Budget, Limits as BudgetLimits};
use atomos_pdf_lab::manifest::{Manifest, Reach};
use atomos_pdf_lab::store::{self, LAY, Laid};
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

/// The file that names the corpus file being read, so that an abort,
/// which ends the process before the gate can say anything, leaves the
/// file it was reading named.
pub(crate) struct Reading {
    /// Its path.
    path: PathBuf,
}

impl Reading {
    /// The file in `directory`, its place said as the workspace's tools
    /// say what they do (atomos-output, CONTRIBUTING section 6b): on the
    /// standard error itself, which the harness does not capture -- it
    /// captures only what its tests print -- so an abort cannot take the
    /// line back.
    pub(crate) fn said_in(directory: &Path) -> Self {
        let path = directory.join("parse-gate-reading");
        atomos_output::Output::new(false).note(&format!(
            "parse-level gate: the corpus file being read is named in {}; after an abort it \
             names the file the syntax was reading",
            path.display()
        ));
        Self { path }
    }

    /// `path` named as the file being read, before it is read.
    pub(crate) fn now(&self, path: &str) {
        std::fs::write(&self.path, format!("{path}\n")).expect("the file being read named");
    }

    /// Every file read: nothing is being read. Where none was laid to be
    /// read, none was named either.
    pub(crate) fn ended(self) {
        match std::fs::remove_file(&self.path) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                panic!(
                    "the name of the file being read not removed: {}",
                    atomos_error::said(&error)
                )
            }
            _ => (),
        }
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

/// What the gate came to over the files it chose.
#[derive(Debug)]
pub(crate) struct Gated {
    /// How much of the corpus it read.
    pub(crate) reach: Reach,
    /// How many files it chose.
    pub(crate) chosen: usize,
    /// The files not laid, each with why: the lay's to mend.
    pub(crate) unlaid: Vec<String>,
    /// The files laid that cannot be read as the manifest pins them --
    /// other bytes in their place, or a place that cannot be read -- each
    /// with why.
    pub(crate) unread: Vec<String>,
    /// The files of a server a `.link` names that the lay could not have.
    pub(crate) unlinked: Vec<String>,
    /// The files the syntax panicked on.
    pub(crate) panicked: Vec<String>,
    /// The files it took longer than its time on.
    pub(crate) overran: Vec<String>,
    /// What it read, summed.
    pub(crate) read: Totals,
    /// The diagnostics recorded, by their code.
    pub(crate) counted: BTreeMap<Code, usize>,
    /// Why the files refused were refused, each with how many.
    pub(crate) refusals: BTreeMap<String, usize>,
}

/// The files of `manifest` the gate reads at `reach`, read from `laid`
/// whole, each named before it is read in a file beneath `directory`
/// ([`Reading`]).
pub(crate) fn gate(manifest: &Manifest, laid: &Laid, reach: Reach, directory: &Path) -> Gated {
    let files = manifest.parse_gate(reach);
    let mut gated = Gated {
        reach,
        chosen: files.len(),
        unlaid: Vec::new(),
        unread: Vec::new(),
        unlinked: Vec::new(),
        panicked: Vec::new(),
        overran: Vec::new(),
        read: Totals::default(),
        counted: BTreeMap::new(),
        refusals: BTreeMap::new(),
    };
    let reading = Reading::said_in(directory);
    for entry in files {
        let bytes = match laid.read(entry) {
            Ok(bytes) => bytes,
            Err(store::Error::Unlaid { .. }) if manifest.linked(entry) => {
                gated.unlinked.push(entry.path.clone());
                continue;
            }
            Err(error @ store::Error::Unlaid { .. }) => {
                gated.unlaid.push(atomos_error::said(&error));
                continue;
            }
            Err(error) => {
                gated.unread.push(atomos_error::said(&error));
                continue;
            }
        };
        reading.now(&entry.path);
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
                gated.read.opened += 1;
                gated.read.pages += pages;
                gated.read.objects += objects;
                gated.read.streams += streams;
                for code in codes {
                    *gated.counted.entry(code).or_default() += 1;
                }
            }
            Ok(Ok(Read::Refused(why))) => {
                gated.read.refused += 1;
                *gated.refusals.entry(why).or_default() += 1;
            }
            Ok(Err(_)) => gated.panicked.push(entry.path.clone()),
            Err(_) => gated.overran.push(entry.path.clone()),
        }
    }
    reading.ended();
    gated
}

/// The gate's verdict on what it came to: every file chosen laid as the
/// manifest pins it -- but a linked server's that the lay said it could
/// not have -- and read whole, with no panic and none past its time.
pub(crate) fn held(gated: &Gated) {
    let lay = match gated.reach {
        Reach::Whole => format!("{LAY} --tier release"),
        Reach::Sample => LAY.to_owned(),
    };
    assert!(
        gated.unlaid.is_empty(),
        "{} of the {} files the gate reads are not laid; lay them with `{lay}`: {:#?}",
        gated.unlaid.len(),
        gated.chosen,
        gated.unlaid
    );
    assert!(
        gated.unread.is_empty(),
        "files laid that cannot be read as the manifest pins them; remove each place named, \
         and `{lay}` lays them again: {:#?}",
        gated.unread
    );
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
        gated.read.opened + gated.read.refused + gated.unlinked.len(),
        gated.chosen
    );
}

/// What the gate read, summed over its files.
#[derive(Debug, Default)]
pub(crate) struct Totals {
    /// Files opened.
    pub(crate) opened: usize,
    /// Files refused, each with an error.
    pub(crate) refused: usize,
    /// Pages the opened files' trees gave.
    pub(crate) pages: usize,
    /// Objects read.
    pub(crate) objects: usize,
    /// Streams decoded whole.
    pub(crate) streams: usize,
}
