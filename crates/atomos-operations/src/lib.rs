// SPDX-License-Identifier: Apache-2.0

//! The operations service of the atomos Desktop: the long work of every
//! app of a person's -- work whose inputs are files -- run in one service
//! of the person's, beyond the app's process, each job in a helper
//! confined to the folders the app handed over, journaled, so that it
//! survives the app's crash, the service's own and the machine's restart
//! (decision 0335; the owner's Q-602, Q-629 and D-20261224-0145-2;
//! roadmap M12.88).
//!
//! - [`work`]: the work an app hands over, described, never a closure;
//! - [`journal`]: each piece of work's journal, its records and its reader;
//! - [`journal_store`]: the service's folder of journals;
//! - [`recovery`]: what a journal says, and what the service does with it
//!   at its start;
//! - [`storage`]: what the work does to files, beneath the folders it was
//!   handed;
//! - [`copying`]: the one kind built, a copy of files and folders, staged
//!   and published;
//! - [`executor`]: which work runs when, a queue for each device;
//! - [`running`]: how a job runs, in its confined helper;
//! - [`interface`]: the service's interface on the session bus;
//! - [`proof`]: what an app proves of the folders it hands, and what the
//!   service reads from that;
//! - [`service`] and [`serving`]: the service itself, and on the bus.
//!
//! The library is there for the program, its tests and its fuzz targets
//! (§5d rule 4), and for the kit, which speaks to the service in the
//! interface's words (roadmap M12.88's next step).

#![forbid(unsafe_code)]

pub mod copying;
pub mod executor;
pub mod interface;
pub mod journal;
pub mod journal_store;
pub mod proof;
pub mod recovery;
pub mod running;
pub mod service;
pub mod serving;
pub mod storage;
pub mod work;
