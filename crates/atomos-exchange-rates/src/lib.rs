// SPDX-License-Identifier: Apache-2.0

//! The exchange rates of a desktop machine (decision 0369): the European
//! Central Bank's euro foreign exchange reference rates, the one source
//! the owner chose (Q-601) -- official, free, without a key, some thirty
//! currencies, published on TARGET working days at about 16:00 in
//! Frankfurt -- fetched by one system service for every person's apps,
//! so that the Calculator and the central search reach no network for
//! them (F5).
//!
//! The service is two processes of one program, each with one job and
//! only the rights it needs:
//!
//! - **the fetcher** (`atomos-exchange-rates fetch`), which its timer
//!   alone starts: it has the network and no caller, asks the ECB only
//!   where the rates held are older than the newest published, and keeps
//!   the ECB's document whole ([`renewal`]);
//! - **the answerer** (`atomos-exchange-rates answer`), a process for each
//!   connection on the socket every person's apps may reach: it has no
//!   network, reads the rates held and answers them over Varlink,
//!   `de.ts13.atomos.ExchangeRates` ([`answering`]).
//!
//! So nothing a person does makes the machine ask the ECB, and whether it
//! has asked says nothing of who used the rates.
//!
//! - [`calendar`]: the days the ECB publishes on and the moment it
//!   publishes at.
//! - [`rates`]: the reference rates, and the one reader of the ECB's
//!   document.
//! - [`fetch`]: the ECB asked over HTTPS.
//! - [`cache`]: the document held.
//! - [`renewal`]: a run of the fetcher.
//! - [`interface`]: `de.ts13.atomos.ExchangeRates`, its calls read and
//!   its replies written.
//! - [`answering`]: one connection answered.
//! - [`program`]: the two runs, as the program's units start them, and
//!   what they say; the messages more than one of their places says, each
//!   by one function of the module `journal`.
//!
//! The program is `src/main.rs`; this library is what it, the integration
//! tests and the fuzz target `read_reference_rates` link.

#![forbid(unsafe_code)]

pub mod answering;
pub mod cache;
pub mod calendar;
pub mod fetch;
pub mod interface;
pub mod journal;
pub mod program;
pub mod rates;
pub mod renewal;
