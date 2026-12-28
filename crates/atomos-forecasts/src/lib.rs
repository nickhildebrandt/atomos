// SPDX-License-Identifier: Apache-2.0

//! The weather forecasts of the atomos Desktop's Weather app (decision
//! 0206): MET Norway's, fetched for a cell of about 2 km by the one process
//! with the network for them, kept as long as MET says they are current, and
//! served over Varlink to the Weather app and its search -- as a library its
//! program runs and its tests and fuzz targets hold to their rules.
//!
//! - [`cell`]: the cell a position falls in, the one place MET is asked for.
//! - [`time`]: MET's moments and HTTP's dates, read.
//! - [`symbol`]: the form of MET's symbols, and no list of them.
//! - [`forecast`]: a forecast as the service holds and answers it.
//! - [`answer`]: MET's answer, read.
//! - [`interface`]: `de.ts13.atomos.Forecasts`, its calls read and its replies
//!   written.
//! - [`accounts`]: the machine's accounts, whose persons forecasts are held
//!   for.
//! - [`cache`]: the forecasts held, one file a cell.
//! - [`state`]: what the service keeps of its own beside them.
//! - [`fetch`]: MET asked over HTTPS.
//! - [`service`]: when MET is asked, and what is answered to whom.
//! - [`journal`]: the lines the service says.
//! - [`program`]: the socket, a thread for each connection, and the end once
//!   idle.
//! - [`command_line`]: its command line's tree, by which the program reads
//!   its words.

#![forbid(unsafe_code)]

pub mod accounts;
pub mod answer;
pub mod cache;
pub mod cell;
pub mod command_line;
pub mod fetch;
pub mod forecast;
pub mod interface;
pub mod journal;
pub mod program;
pub mod service;
pub mod state;
pub mod symbol;
pub mod time;

/// How it introduces itself to MET, as MET's terms ask: the client and
/// where it is described, and nothing of the machine or a person.
pub const USER_AGENT: &str = concat!(
    "atomos-forecasts/",
    env!("CARGO_PKG_VERSION"),
    " +https://atomos.ts13.de"
);
