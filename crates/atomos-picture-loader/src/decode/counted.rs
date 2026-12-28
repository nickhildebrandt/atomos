// SPDX-License-Identifier: GPL-3.0-or-later

//! The decodes of a picture's pixels a process has made, counted in a
//! build for the tests alone: the gate of a decode done twice that needs
//! no clock (CONTRIBUTING §5d rule 45, roadmap M0.504).
//!
//! The first frame's absolute budget of processor time is judged on the
//! machine reserved for the budgets alone, and its overhead -- the helper's
//! time in hundredths of the same decode and resize in the test's process
//! beside it -- cannot see a fault of the decode both share: done twice, it
//! slows both alike, and on a shared machine it reads as load (measurement
//! 0427, section 4). A count does not: each time a format's decoder is
//! asked for a picture's pixels -- the JPEG's or the PNG's, by
//! [`decode`](super::decode) -- is one decode here, and the tests hold one
//! first frame to one, the helper's and the shared decode's. Work a
//! decoder repeats within that one call is not counted: it slows the
//! decoder for every caller, and stays the reserved machine's to judge.
//!
//! The count is the whole process's, whatever thread decodes; a test reads
//! the difference over its span, which another test decoding beside it can
//! only raise. It is compiled with the feature `counted` alone, which the
//! crate's own tests turn on and no shipped program is built with
//! (`crates/atomos-epoch/data/resolved-features.tsv`; nothing checks it
//! until roadmap M0.580): the helper as
//! shipped counts nothing, and its messages carry no count. The helper's
//! count comes back from the probe of `tests/confined.rs` -- the test
//! binary doing the helper's work under the helper's own confinement --
//! which says it on its standard error once that work has ended.

use std::sync::atomic::{AtomicU64, Ordering};

/// The decodes made so far.
static DECODES: AtomicU64 = AtomicU64::new(0);

/// The decodes of a picture's pixels this process has made, a JPEG's or a
/// PNG's, refused by the decoder or not; a picture refused at its header,
/// its bounds or its palette is no decode.
#[must_use]
pub fn decodes() -> u64 {
    // Ordering: Relaxed -- a count read alone: it orders no other memory,
    // and a test reads it once the decodes it counts have returned to it.
    DECODES.load(Ordering::Relaxed)
}

/// One decode more: a format's decoder asked for a picture's pixels.
pub(super) fn decoded() {
    // Ordering: Relaxed -- a count added to alone: it publishes no data,
    // and the increment is atomic whatever the order.
    DECODES.fetch_add(1, Ordering::Relaxed);
}
