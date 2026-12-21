// SPDX-License-Identifier: Apache-2.0

//! What single devices need beyond the protocol, as data (SC-23): one
//! table, each row a prefix of the make and model a scanner's capabilities
//! say, the quirks of the devices it names, and where the quirk was found
//! -- sane-airscan's flag of the same behaviour. A scanner takes the quirks
//! of every row whose prefix its make and model begins with, in any case.
//!
//! Each quirk has a scenario of the eSCL simulator that fails without it
//! and passes with it (`crates/atomos-escl/tests/client.rs`).
//!
//! sane-airscan's nine flags (`airscan-escl.c`), each accounted for:
//!
//! - `quirk_retry_on_404`, `quirk_retry_on_410` (Xerox B205, B215): rows
//!   here, [`Quirks::retry_on_missing_first_page`].
//! - `quirk_status_before_load` (Ricoh): a row here,
//!   [`Quirks::status_before_load`].
//! - `quirk_check_adf_state` (Canon MF410, Xerox `WorkCentre` 3345): no row
//!   -- every scan reads the status and refuses an empty or jammed feeder
//!   before its job, for every device ([`crate::condition::of`]).
//! - `quirk_broken_ipv6_location` (Xerox B205, B215): no row -- a job's
//!   `Location` is taken by its path alone, joined to the address the job
//!   was posted to, for every device ([`crate::location`]).
//! - `quirk_skip_cleanup` (Xerox B205, B215): no row -- a job that ended
//!   is never deleted; only a cancelled one is.
//! - `quirk_localhost` (HP `LaserJet` MFP M630, Color `LaserJet` `FlowMFP`
//!   M578: `Host: localhost`), `quirk_port_in_host` (Epson: the port named
//!   in `Host` even where it is the scheme's), `quirk_next_load_delay`
//!   (Brother, from a feeder: a second between pages): not built yet,
//!   roadmap M22.131.

/// What a scanner needs beyond the protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Quirks {
    /// The first page of a job is asked for again where the scanner says
    /// there is none -- 404 or 410 -- as where it says it is not ready:
    /// the device answers so before it has scanned the page (sane-airscan's
    /// `quirk_retry_on_404` and `quirk_retry_on_410`).
    pub retry_on_missing_first_page: bool,
    /// The scanner's status is read before each page is asked for: the
    /// device leaves the job pending otherwise (sane-airscan's
    /// `quirk_status_before_load`).
    pub status_before_load: bool,
}

/// A row of [`TABLE`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Row {
    /// The beginning of the make and model of the devices it names, in any
    /// case.
    pub prefix: &'static str,
    /// What those devices need.
    pub quirks: Quirks,
    /// Which devices they are, and where it was found.
    pub why: &'static str,
}

/// Every device known to need a quirk.
pub const TABLE: &[Row] = &[
    Row {
        prefix: "B205",
        quirks: Quirks {
            retry_on_missing_first_page: true,
            status_before_load: false,
        },
        why: "the Xerox B205, whose capabilities say B205 alone, answers 404 or 410 for a \
              job's first page before it has scanned it (sane-airscan's quirk_retry_on_404 and \
              quirk_retry_on_410)",
    },
    Row {
        prefix: "B215",
        quirks: Quirks {
            retry_on_missing_first_page: true,
            status_before_load: false,
        },
        why: "the Xerox B215, whose capabilities say B215 alone, answers 404 or 410 for a \
              job's first page before it has scanned it (sane-airscan's quirk_retry_on_404 and \
              quirk_retry_on_410)",
    },
    Row {
        prefix: "Ricoh",
        quirks: Quirks {
            retry_on_missing_first_page: false,
            status_before_load: true,
        },
        why: "Ricoh's devices leave a job pending unless their status is read before each \
              page (sane-airscan's quirk_status_before_load)",
    },
];

/// The quirks of a scanner whose capabilities say `make_and_model`: those
/// of every row of [`TABLE`] it begins with.
#[must_use]
pub fn of(make_and_model: &str) -> Quirks {
    TABLE
        .iter()
        .filter(|row| {
            make_and_model
                .get(..row.prefix.len())
                .is_some_and(|start| start.eq_ignore_ascii_case(row.prefix))
        })
        .fold(Quirks::default(), |quirks, row| Quirks {
            retry_on_missing_first_page: quirks.retry_on_missing_first_page
                || row.quirks.retry_on_missing_first_page,
            status_before_load: quirks.status_before_load || row.quirks.status_before_load,
        })
}
