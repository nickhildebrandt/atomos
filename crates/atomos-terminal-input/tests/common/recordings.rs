// SPDX-License-Identifier: Apache-2.0

//! The recordings of real peers (CONTRIBUTING §7a rule 18): the recorder
//! writes them (`tests/recording.rs`), the decoder's test reads them
//! (`tests/recorded.rs`).
//!
//! A table a peer, `<peer>.tsv`; a row `mode<TAB>input<TAB>reads`: each
//! read the bytes it gave in lower-case hexadecimal, `@`, and the
//! microseconds since the read before it (the first: since the key was
//! typed or the query written), the reads apart by a space; `-` where
//! nothing came.

use atomos_tsv::Form;

/// A recording's columns.
pub(crate) const ROWS: Form<3> = Form::new(["mode", "input", "reads"]);

/// Where the recordings are: the recorder's goldens.
pub(crate) const RECORDED: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/golden/recorded");
