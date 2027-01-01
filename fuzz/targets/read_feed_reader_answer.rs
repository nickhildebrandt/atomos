// SPDX-License-Identifier: Apache-2.0

//! What the scan's reader of its feeds hands the scan, and what the scan
//! hands it (§7: every parser boundary; decision 0139 as amended
//! 2027-01-01): a piece of an answer, as the one channel hands it over
//! (`atomos_fuzz::channel`, decision 0350); an
//! answer, read as the answer of every kind of work -- a digest alone,
//! NVD's `.meta`, Debian's tracker, CISA's catalogue, FIRST's scores,
//! NVD's assessments, OSV's records and Google's releases -- and the
//! request the reader reads. The reader runs what a feed's publisher
//! wrote, so the scan trusts none of its bytes: any bytes are an answer
//! of the kind or refused, never a panic, and an answer read is read the
//! same once written again. The first byte picks the reader, so that one
//! corpus reaches them all.
//!
//! Checksums: none.

use atomos_confinement::channel::Messages as _;
use atomos_fuzz::channel::framed;
use atomos_scan::confined::answer::{self, Answered};
use atomos_scan::confined::{Pieces, request};

/// `input` read as the answer of a `T`; where it reads, written again and
/// read the same.
fn answered<T: Answered + PartialEq + std::fmt::Debug>(input: &[u8]) {
    if let Ok(read) = answer::read::<T>(input) {
        assert_eq!(answer::read::<T>(&answer::written(&read)), Ok(read));
    }
}

/// One run: the rest of the input, read by the reader the first byte picks.
fn exercise(data: &[u8]) {
    let Some((&which, input)) = data.split_first() else {
        return;
    };
    match which % 10 {
        0 => framed::<Pieces>(input, &[], |read| {
            if let Ok(received) = read {
                let piece = received.message;
                assert_eq!(Pieces::read(&piece.written()), Ok(piece));
            }
        }),
        1 => answered::<()>(input),
        2 => answered::<atomos_scan::feeds::nvd::meta::Meta>(input),
        3 => answered::<atomos_scan::feeds::tracker::Tracker>(input),
        4 => answered::<atomos_scan::feeds::kev::Catalogue>(input),
        5 => answered::<atomos_scan::feeds::epss::Scores>(input),
        6 => answered::<Vec<atomos_scan::feeds::nvd::Scored>>(input),
        7 => answered::<atomos_scan::feeds::osv::archive::Ecosystem>(input),
        8 => answered::<Vec<atomos_intake::chromiumdash::Published>>(input),
        _ => {
            if let Ok(read) = request::read(input) {
                assert_eq!(request::read(&request::written(&read)), Ok(read));
            }
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
