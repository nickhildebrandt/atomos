// SPDX-License-Identifier: Apache-2.0

//! What a machine says of itself, as a model ([decision
//! 0302](../../../docs/decisions/0302-what-a-machine-says-of-itself.md),
//! roadmap M17.43): the one model `atomos status`, Settings' About, the
//! attested report and the fleet's verdicts are rendered from.
//!
//! - **Items** have stable identifiers from one table ([`table`]): each
//!   row's category, headline and the least [`Tier`] that sees its value
//!   are the table's, and the documentation's table of items is generated
//!   from it.
//! - **A reading** ([`Reading`]) is read, unreadable or absent; it becomes
//!   a verdict only by [`judge`], which gives `unknown` to whatever was not
//!   read within its rule's bounds. The verdicts and the categories are the
//!   catalogue's (`atomos_catalogue::status`), so that a runtime check, this
//!   model and `lshardware` say them alike.
//! - **Two tiers**: every verdict is anyone's; a value is its tier's.
//! - **The summary** ([`Summary`]) says "All well." exactly where the agent
//!   answered and everything this machine can know was read and judged
//!   fine or notice, and gives the exit code of decision 0302.
//! - **A deviation** from the plan has one type, [`Deviation`].
//! - **The pages and the JSON** of `atomos status` render it
//!   ([`first_page`], [`category_page`], [`item_page`], [`json`]).
//! - **The cold-start card** ([`card`]): how a site comes back when
//!   everything was off and where a person is needed, one text, which the
//!   manual's page and its paper show.
//!
//! It reads nothing: the agent, `atomos-node`, reads, and hands this model
//! its readings. It writes no threshold, and no explanation but the
//! cold-start card's: the thresholds and the explanations of the checks are
//! the runtime catalogue's.
//!
//! ```
//! use std::time::Duration;
//!
//! use atomos_status::{
//!     Agent, Fact, Freshness, Item, Reading, Stated, Status, Summary, Tier, Timestamp, Value,
//!     Via, first_page, judge, table,
//! };
//! use atomos_status::table::ItemId;
//!
//! let now = Timestamp::from_second(1_798_293_720).expect("a moment");
//! let read = Reading::Read {
//!     value: vec![Fact {
//!         term: "version".into(),
//!         value: Value::Name("20261223t0130z".to_owned()),
//!     }],
//!     at: now,
//!     as_of: None,
//! };
//! let rule = Stated { freshness: Freshness { read_within: Duration::from_mins(1), told_within: None } };
//! let image = Item::new(ItemId::of(&table::IMAGE).expect("one item"), judge(&read, &rule, now));
//! let status = Status {
//!     machine: "laptop".to_owned(),
//!     version: "20261223t0130z".to_owned(),
//!     tier: Tier::Anyone,
//!     at: now,
//!     via: Via::Here,
//!     agent: Agent::Answered,
//!     items: vec![image],
//! };
//! assert!(Summary::of(&status).all_well());
//! assert_eq!(Summary::of(&status).exit_code(), 0);
//! assert!(first_page(&status, 80).contains("All well."));
//! ```

#![forbid(unsafe_code)]

pub mod card;
mod deviation;
mod item;
mod json;
mod reading;
mod status;
pub mod table;
mod text;
mod value;
pub mod wire;

pub use deviation::{Deviation, Origin, Subject, SubjectKind};
pub use item::{Dependents, Item, Tier};
pub use json::json;
pub use reading::{
    Absence, Assessment, Cause, Freshness, Judged, Reading, Rule, Stated, Unreadable, judge,
};
pub use status::{Agent, Status, Summary, Via};
pub use text::{SHORT_FORM, category_page, first_page, item_page};
pub use value::{Detail, Fact, Facts, Value};
// A moment: when a value was read and as of when a told fact holds, which
// every reading carries and every status is read at.
pub use jiff::Timestamp;
