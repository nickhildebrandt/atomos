// SPDX-License-Identifier: Apache-2.0

//! An update's rollout across a project's machines in waves (Q-385, M9.20,
//! M9.64; decision 0359).
//!
//! A version is carried out by a **plan**, derived as data -- one pure
//! function, [`plan::plan`], from the version, the fleet as the attested
//! inventory and the project say it ([`fleet`]) and the profile
//! ([`profile`]) -- whose text ([`text`]) is written one way alone, so
//! that the same inputs give the same plan byte for byte, and its digest
//! names it where it is signed with the version. The plan is then carried
//! out ([`rollout`]): its waves pushed in order, each observed for its
//! window, and the whole halted at any deviation from it -- a machine
//! fallen back, a claim that fails where it held, a machine not seen
//! before its wave or that did not arrive after it, or one on a version
//! the plan does not name -- which is said and
//! never repaired (D-20261223-0423-2). Nothing here pushes, reads or
//! waits: its drivers do, `atomos publish` where the project has no Management Plane and
//! the executor of `atomos-migrate` with one.
//!
//! ```
//! use std::collections::BTreeSet;
//!
//! use atomos_rollout::fleet::{Change, Fleet, Member, Model, Presence, Version};
//! use atomos_rollout::plan::{Stage, plan};
//! use atomos_rollout::profile::Profile;
//! use atomos_rollout::rollout::{Observation, Rollout, Step};
//!
//! let desk = |machine: &str, presence| Member {
//!     machine: machine.to_owned(),
//!     runs: "20261201t0000z".to_owned(),
//!     image: "desks".to_owned(),
//!     model: Model {
//!         vendor: "LENOVO".to_owned(),
//!         product: "21HM0042GE".to_owned(),
//!     },
//!     site: "berlin".to_owned(),
//!     cluster: None,
//!     roles: BTreeSet::new(),
//!     presence,
//!     plane: false,
//! };
//! let fleet = Fleet {
//!     sites: vec!["berlin".to_owned()],
//!     members: vec![desk("desk-1", Presence::InUse), desk("desk-2", Presence::Idle)],
//! };
//! let version = Version {
//!     name: "20261225t0600z".to_owned(),
//!     change: Change::Patch,
//!     firmware: BTreeSet::new(),
//! };
//! let planned = plan(&version, &fleet, Profile::Normal)?;
//! assert_eq!(planned.waves()[0].stage, Stage::Canary);
//! assert_eq!(planned.waves()[0].machines[0].machine, "desk-1");
//!
//! // Its deadline two days after it began.
//! let mut rollout = Rollout::new(planned, 0, 2 * 86_400);
//! // The canary is seen on the version before, then pushed.
//! assert!(matches!(rollout.step(), Step::Observe { wave: 1, .. }));
//! let before = Observation::Runs {
//!     version: "20261201t0000z".to_owned(),
//!     settled: true,
//!     failing: BTreeSet::new(),
//!     fell_back_from: None,
//! };
//! rollout.observed("desk-1", &before, 10)?;
//! assert!(matches!(rollout.step(), Step::Push { wave: 1, .. }));
//! rollout.pushed(20)?;
//! // It falls back: the rollout halts before its second wave.
//! rollout.observed("desk-1", &Observation::Unreached, 60)?;
//! let fallen = Observation::Runs {
//!     version: "20261201t0000z".to_owned(),
//!     settled: true,
//!     failing: BTreeSet::new(),
//!     fell_back_from: Some("20261225t0600z".to_owned()),
//! };
//! rollout.observed("desk-1", &fallen, 600)?;
//! assert!(matches!(rollout.step(), Step::Halted(deviations) if deviations.len() == 1));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

pub mod fleet;
pub mod plan;
pub mod profile;
pub mod record;
pub mod rollout;
pub mod text;
