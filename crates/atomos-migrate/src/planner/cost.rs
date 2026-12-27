// SPDX-License-Identifier: Apache-2.0

//! What each instance of a plan takes, in time: a range, never a point it
//! cannot defend, and what the range rests on (atomos-migrations §2.9,
//! "cost models, not guesses"; roadmap M16.2).
//!
//! A range's first source is the machine's own ledger ([`Source::Ledger`]:
//! a node's isolated window as its hops took it, [`Estimate::isolated`]); then
//! this project's rehearsal of the plan on its restored backup (roadmap
//! M16.3, M10.23); then atomos's stage 3, by the claim that measured it; a
//! migration's declared cost model where its module marks it modelled; and
//! where nothing was measured, the limits the plan bounds each wait by
//! (decision 0051) -- an upper bound, from nothing up, and said so
//! ([`Source::Declared`]).
//!
//! A schedule plans by a range's most, so that a deadline it meets is met
//! whatever the range holds; a service's impact shows the whole range.

use std::collections::BTreeMap;

use atomos_modulekit::migration::declaration::{Basis, CostModel};
use atomos_modulekit::migration::names::Name;

use crate::contract::{Limits, Unit};
use crate::planner::Declared;
use crate::planner::path::MigrationName;
use crate::planner::plan::{Act, Instance, Subject};

/// What a range rests on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Source {
    /// Measured on the machine itself: its ledger's hops.
    Ledger,
    /// Measured in this project's rehearsal of the plan (roadmap M16.3).
    Rehearsal,
    /// Measured in atomos's stage 3, by the claim named.
    Stage3 {
        /// The claim.
        claim: Name,
    },
    /// Modelled by the module that declares it, not yet measured.
    Modelled,
    /// Measured by nothing: the limit the plan bounds the wait by
    /// (decision 0051), an upper bound alone.
    Declared,
}

/// A range of seconds, and what it rests on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Estimate {
    /// The fewest seconds.
    least: u64,
    /// The most seconds.
    most: u64,
    /// What it rests on.
    source: Source,
}

impl Estimate {
    /// From `least` to `most` seconds, resting on `source`; none where
    /// `least` is past `most`.
    #[must_use]
    pub fn new(least: u64, most: u64, source: Source) -> Option<Self> {
        (least <= most).then_some(Self {
            least,
            most,
            source,
        })
    }

    /// Up to `most` seconds by the plan's limits: from nothing up.
    #[must_use]
    pub fn declared(most: u64) -> Self {
        Self {
            least: 0,
            most,
            source: Source::Declared,
        }
    }

    /// The range a module declares for a pause or an outage.
    #[must_use]
    pub fn of(model: CostModel) -> Self {
        let source = match model.basis() {
            Basis::Modelled => Source::Modelled,
            Basis::Measured { claim } => Source::Stage3 { claim },
        };
        Self {
            least: model.least(),
            most: model.most(),
            source,
        }
    }

    /// The range of `samples`, each a time measured, resting on `source`;
    /// none where there is no sample.
    #[must_use]
    pub fn measured(samples: impl IntoIterator<Item = u64>, source: Source) -> Option<Self> {
        let mut samples = samples.into_iter();
        let first = samples.next()?;
        let (least, most) = samples.fold((first, first), |(least, most), sample| {
            (least.min(sample), most.max(sample))
        });
        Some(Self {
            least,
            most,
            source,
        })
    }

    /// The range of the isolated windows a machine's `hops` took, as its
    /// own ledger records them -- from leaving service to the blessing --
    /// resting on [`Source::Ledger`]; none where no hop recorded both.
    #[must_use]
    pub fn isolated(hops: &[atomos_machine_ledger::Hop]) -> Option<Self> {
        Self::measured(
            atomos_machine_ledger::isolated_windows(hops),
            Source::Ledger,
        )
    }

    /// The fewest seconds.
    #[must_use]
    pub fn least(self) -> u64 {
        self.least
    }

    /// The most seconds.
    #[must_use]
    pub fn most(self) -> u64 {
        self.most
    }

    /// What it rests on.
    #[must_use]
    pub fn source(self) -> Source {
        self.source
    }
}

/// What the instances of a plan take: the plan's limits, and every range
/// measured or modelled beside them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Costs {
    /// The limits every wait is bounded by.
    limits: Limits,
    /// Each unit's isolated window, the trial included.
    windows: BTreeMap<Unit, Estimate>,
    /// Each unit's repair: what a failed hop takes to put right.
    repairs: BTreeMap<Unit, Estimate>,
    /// Each migration's run.
    migrations: BTreeMap<MigrationName, Estimate>,
}

impl Costs {
    /// Nothing measured: every wait up to its limit, and every declared
    /// migration up to the sum of its steps' limits.
    #[must_use]
    pub fn declared(limits: Limits, declared: Declared<'_>) -> Self {
        let migrations = declared
            .components()
            .into_values()
            .flat_map(atomos_modulekit::migration::Component::migrations)
            .map(|migration| {
                let declaration = migration.declaration();
                let most = declaration
                    .steps
                    .iter()
                    .map(|step| step.limit.duration().as_secs())
                    .fold(0, u64::saturating_add);
                let name = MigrationName {
                    component: migration.component(),
                    from: declaration.from,
                    to: declaration.to,
                    name: declaration.name,
                };
                (name, Estimate::declared(most))
            })
            .collect();
        Self {
            limits,
            windows: BTreeMap::new(),
            repairs: BTreeMap::new(),
            migrations,
        }
    }

    /// The same, `unit`'s isolated window measured as `estimate`.
    #[must_use]
    pub fn with_window(mut self, unit: Unit, estimate: Estimate) -> Self {
        self.windows.insert(unit, estimate);
        self
    }

    /// The same, `unit`'s repair measured as `estimate`.
    #[must_use]
    pub fn with_repair(mut self, unit: Unit, estimate: Estimate) -> Self {
        self.repairs.insert(unit, estimate);
        self
    }

    /// The same, `migration`'s run measured as `estimate`.
    #[must_use]
    pub fn with_migration(mut self, migration: MigrationName, estimate: Estimate) -> Self {
        self.migrations.insert(migration, estimate);
        self
    }

    /// `unit`'s isolated window, the trial included: measured, or up to
    /// the limits of its isolation, hop, trial and rejoining.
    #[must_use]
    pub fn window(&self, unit: Unit) -> Estimate {
        self.windows.get(&unit).copied().unwrap_or_else(|| {
            let limits = self.limits;
            Estimate::declared(
                [limits.isolation, limits.hop, limits.trial, limits.rejoin]
                    .iter()
                    .map(|limit| limit.duration().as_secs())
                    .fold(0, u64::saturating_add),
            )
        })
    }

    /// `unit`'s repair: measured, or up to the repair's limit.
    #[must_use]
    pub fn repair(&self, unit: Unit) -> Estimate {
        self.repairs
            .get(&unit)
            .copied()
            .unwrap_or_else(|| Estimate::declared(seconds(self.limits.repair)))
    }

    /// What `instance` takes.
    #[must_use]
    pub fn of(&self, instance: &Instance) -> Estimate {
        let limits = self.limits;
        match (&instance.act, &instance.subject) {
            (Act::Hop { .. }, Subject::Unit(unit)) => self.window(*unit),
            (
                Act::Expand(migration)
                | Act::Contract(migration)
                | Act::Convert(migration)
                | Act::Background(migration),
                _,
            ) => self
                .migrations
                .get(migration)
                .copied()
                .unwrap_or_else(|| Estimate::declared(seconds(limits.admission))),
            // The observation window after a group's last member, before
            // its finalisation (Q-582): a wait the plan declares, whole.
            (Act::Finalise { .. }, _) => Estimate {
                least: seconds(limits.window),
                most: seconds(limits.window),
                source: Source::Declared,
            },
            (Act::Stop | Act::Switchover | Act::Snapshot { .. }, _) => {
                Estimate::declared(seconds(limits.isolation))
            }
            (Act::Start, _) => Estimate::declared(seconds(limits.rejoin)),
            (Act::Replace { .. } | Act::Hop { .. }, _) => {
                Estimate::declared(seconds(limits.admission))
            }
            (Act::Wave, _) => Estimate::declared(0),
        }
    }
}

/// A limit's whole seconds.
fn seconds(limit: atomos_modulekit::limit::Limit) -> u64 {
    limit.duration().as_secs()
}
