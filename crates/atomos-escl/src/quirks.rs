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
//!   M578): rows here, [`Quirks::localhost_as_host`]. sane-airscan
//!   takes it too from the header `Server: HP_Compact_Server` of the
//!   capabilities' answer, which this table, going by make and model, does
//!   not read; and leaves it off for a scanner at a literal loopback
//!   address -- IPP over USB, which names `localhost` itself (its issue
//!   116) -- an address the scan service's discovery passes over.
//! - `quirk_port_in_host` (Epson): a row here, [`Quirks::port_in_host`].
//!   Its condition -- a make and model beginning with `EPSON `, in any
//!   case -- stands for Epson's devices, as sane-airscan is said to take
//!   them; its own condition was not read from its source, which no network
//!   reached where this was written, so a device of Epson's whose
//!   capabilities name it otherwise is not matched. The HTTP standard leaves the scheme's port out of `Host`
//!   (RFC 9110, 7.2), as the one HTTPS client writes it; these devices
//!   want it written.
//! - `quirk_next_load_delay` (Brother, from a feeder): a row here,
//!   [`Quirks::pause_between_feeder_pages`].
//!
//! The two quirks of `Host` are sane-airscan's one choice of `Host` for
//! every request after the capabilities -- which are read before the
//! quirks are known, from the model they name: `localhost` where the
//! scanner's quirks say so, otherwise its address with its port where they
//! say that; where both apply, `localhost`.

/// What a scanner needs beyond the protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each a quirk of its own a row switches on, none a state of another's"
)]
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
    /// Every request after the capabilities -- the job's, its pages', its
    /// cancel, the status -- names `localhost` as its `Host`, whatever the
    /// scanner's address: the device refuses a job otherwise, 409
    /// (sane-airscan's `quirk_localhost`). The capabilities' request names
    /// its address. Where [`Quirks::port_in_host`] applies too, this wins.
    pub localhost_as_host: bool,
    /// Every request after the capabilities names the scanner's address
    /// with its port in `Host`, the port written even where it is the
    /// scheme's -- `192.0.2.7:443` -- which the one HTTPS client leaves out
    /// (sane-airscan's `quirk_port_in_host`).
    pub port_in_host: bool,
    /// Each page of a job from the feeder is asked for a second after the
    /// page before arrived at the earliest: asked sooner, the device says
    /// its feeder is empty and the job ends a page short (sane-airscan's
    /// `quirk_next_load_delay`).
    pub pause_between_feeder_pages: bool,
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
            localhost_as_host: false,
            port_in_host: false,
            pause_between_feeder_pages: false,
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
            localhost_as_host: false,
            port_in_host: false,
            pause_between_feeder_pages: false,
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
            localhost_as_host: false,
            port_in_host: false,
            pause_between_feeder_pages: false,
        },
        why: "Ricoh's devices leave a job pending unless their status is read before each \
              page (sane-airscan's quirk_status_before_load)",
    },
    Row {
        prefix: "HP LaserJet MFP M630",
        quirks: Quirks {
            retry_on_missing_first_page: false,
            status_before_load: false,
            localhost_as_host: true,
            port_in_host: false,
            pause_between_feeder_pages: false,
        },
        why: "the HP LaserJet MFP M630 refuses a job whose request names another Host than \
              localhost (sane-airscan's quirk_localhost)",
    },
    Row {
        prefix: "HP Color LaserJet FlowMFP M578",
        quirks: Quirks {
            retry_on_missing_first_page: false,
            status_before_load: false,
            localhost_as_host: true,
            port_in_host: false,
            pause_between_feeder_pages: false,
        },
        why: "the HP Color LaserJet FlowMFP M578 refuses a job whose request names another \
              Host than localhost (sane-airscan's quirk_localhost)",
    },
    Row {
        prefix: "EPSON ",
        quirks: Quirks {
            retry_on_missing_first_page: false,
            status_before_load: false,
            localhost_as_host: false,
            port_in_host: true,
            pause_between_feeder_pages: false,
        },
        why: "Epson's devices want the port written in Host even where it is the scheme's \
              (sane-airscan's quirk_port_in_host); matched by a model beginning EPSON -- \
              sane-airscan's own condition was not read from its source",
    },
    Row {
        prefix: "Brother ",
        quirks: Quirks {
            retry_on_missing_first_page: false,
            status_before_load: false,
            localhost_as_host: false,
            port_in_host: false,
            pause_between_feeder_pages: true,
        },
        why: "Brother's devices, asked for a page from the feeder at once after the last, say \
              the feeder is empty (sane-airscan's quirk_next_load_delay)",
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
            localhost_as_host: quirks.localhost_as_host || row.quirks.localhost_as_host,
            port_in_host: quirks.port_in_host || row.quirks.port_in_host,
            pause_between_feeder_pages: quirks.pause_between_feeder_pages
                || row.quirks.pause_between_feeder_pages,
        })
}
