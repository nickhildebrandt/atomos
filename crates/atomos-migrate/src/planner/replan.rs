// SPDX-License-Identifier: Apache-2.0

//! Whether a re-plan may be taken at once or holds the rollout for a new
//! approval (Q-604; atomos-migrations §2.5, "Re-planning").
//!
//! The administrators approved a plan by signing its digest, its impact on
//! every service shown (Q-358, Q-480). When the executor re-plans in the
//! middle of a rollout -- a server failed, a precondition stopped holding
//! -- the new plan's impacts are held to the approved ones: where any
//! service's class got worse, or a new outage appears, the rollout holds
//! and asks; reordering within the same class goes on. The hold itself,
//! and the asking, are the executor's (roadmap M16.7).

use atomos_modulekit::migration::declaration::ImpactClass;

use crate::planner::impact::{Impacts, Service};

/// A service the re-plan makes worse.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Worsened {
    /// The service.
    pub service: Service,
    /// Its class in the approved plan.
    pub before: ImpactClass,
    /// Its class in the re-plan.
    pub after: ImpactClass,
    /// Its outages in the approved plan.
    pub outages_before: u32,
    /// Its outages in the re-plan.
    pub outages_after: u32,
}

/// What a re-plan means for the rollout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Comparison {
    /// No service gets worse: the re-plan is taken at once.
    Proceed,
    /// The services that get worse, in order: the rollout holds for a new
    /// approval.
    Hold(Vec<Worsened>),
}

/// The re-plan whose impacts are `replanned`, held to the approved plan's
/// `approved`.
#[must_use]
pub fn compare(approved: &Impacts, replanned: &Impacts) -> Comparison {
    let worsened: Vec<Worsened> = replanned
        .iter()
        .filter_map(|(service, after)| {
            let before = approved.of(service);
            (after.class > before.class || after.outages > before.outages).then(|| Worsened {
                service: service.clone(),
                before: before.class,
                after: after.class,
                outages_before: before.outages,
                outages_after: after.outages,
            })
        })
        .collect();
    if worsened.is_empty() {
        Comparison::Proceed
    } else {
        Comparison::Hold(worsened)
    }
}

#[cfg(test)]
mod tests {
    use atomos_modulekit::migration::declaration::ImpactClass;

    use super::{Comparison, Worsened, compare};
    use crate::contract::Group;
    use crate::planner::cost::{Estimate, Source};
    use crate::planner::impact::{Impact, Impacts, Service};

    /// An impact of `class`, with `outages`.
    fn of(class: ImpactClass, outages: u32) -> Impact {
        Impact {
            class,
            estimate: (class != ImpactClass::Invisible)
                .then(|| Estimate::new(10, 60, Source::Rehearsal))
                .flatten(),
            outages,
        }
    }

    /// The impacts of one group, `impact`, or none.
    fn one(impact: Option<Impact>) -> Impacts {
        impact
            .map(|impact| (Service::Group(Group(0)), impact))
            .into_iter()
            .collect()
    }

    /// Verifies: REQ-MIGRATIONS-70. Technique: combinatorial. Oracle: specification.
    #[test]
    fn a_worse_class_or_a_new_outage_holds_and_anything_else_goes_on() {
        // Q-604 over every pair of classes, the approved plan's absent
        // service counting as invisible: hold exactly where the class got
        // worse.
        let classes = [
            ImpactClass::Invisible,
            ImpactClass::Pause,
            ImpactClass::Outage,
        ];
        let outages = |class| u32::from(class == ImpactClass::Outage);
        for before in std::iter::once(None).chain(classes.map(Some)) {
            for after in classes {
                let approved = one(before.map(|class| of(class, outages(class))));
                let replanned = one(Some(of(after, outages(after))));
                let was = before.unwrap_or(ImpactClass::Invisible);
                let expected = if after > was {
                    Comparison::Hold(vec![Worsened {
                        service: Service::Group(Group(0)),
                        before: was,
                        after,
                        outages_before: outages(was),
                        outages_after: outages(after),
                    }])
                } else {
                    Comparison::Proceed
                };
                assert_eq!(
                    compare(&approved, &replanned),
                    expected,
                    "{before:?} to {after:?}"
                );
            }
        }
    }

    /// Verifies: REQ-MIGRATIONS-70. Technique: partition. Oracle: specification.
    #[test]
    fn a_second_outage_of_one_service_holds_and_a_service_gone_from_the_plan_goes_on() {
        // A new outage appears within the same class.
        let approved = one(Some(of(ImpactClass::Outage, 1)));
        let replanned = one(Some(of(ImpactClass::Outage, 2)));
        assert!(
            matches!(compare(&approved, &replanned), Comparison::Hold(worse) if worse.len() == 1)
        );
        // Reordered within its class, a longer pause among it: goes on.
        let longer = Impact {
            estimate: Estimate::new(10, 600, Source::Rehearsal),
            ..of(ImpactClass::Pause, 0)
        };
        assert_eq!(
            compare(&one(Some(of(ImpactClass::Pause, 0))), &one(Some(longer))),
            Comparison::Proceed
        );
        // A service the re-plan no longer disrupts.
        assert_eq!(
            compare(&one(Some(of(ImpactClass::Outage, 1))), &one(None)),
            Comparison::Proceed
        );
        // Two impacts of one service together: the worse, both outages.
        let together: Impacts = [
            (
                Service::Application("wiki".to_owned()),
                of(ImpactClass::Pause, 0),
            ),
            (
                Service::Application("wiki".to_owned()),
                of(ImpactClass::Outage, 1),
            ),
            (
                Service::Application("wiki".to_owned()),
                of(ImpactClass::Outage, 1),
            ),
            (
                Service::Application("wiki".to_owned()),
                of(ImpactClass::Invisible, 0),
            ),
        ]
        .into_iter()
        .collect();
        assert_eq!(
            together.of(&Service::Application("wiki".to_owned())),
            of(ImpactClass::Outage, 2)
        );
    }
}
