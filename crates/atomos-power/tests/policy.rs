// SPDX-License-Identifier: Apache-2.0

//! Which profile is in force, over every sequence of choices, holds,
//! releases and supplies proptest makes (P-5, Q-631, decision 0202):
//! power-saver held wins over performance held, a choice ends every hold,
//! the low battery's hold is placed at 20 % or less on battery and never
//! held on mains, and nothing the hardware does not offer is ever in force.

use atomos_power::policy::{Battery, Hold, Policy};
use atomos_power::supply::{Battery as Charge, Supply};
use atomos_power_interface::Refusal;
use atomos_power_interface::profile::Profile;
use proptest::prelude::*;

/// One thing that happens to the policy.
#[derive(Debug, Clone)]
enum Event {
    Choose(Profile),
    Hold(u64, Profile),
    Release(u64),
    Supplied(Supply),
}

fn profile() -> impl Strategy<Value = Profile> {
    prop_oneof![
        Just(Profile::PowerSaver),
        Just(Profile::Balanced),
        Just(Profile::Performance)
    ]
}

fn supply() -> impl Strategy<Value = Supply> {
    prop_oneof![
        Just(Supply::MAINS),
        (
            any::<bool>(),
            any::<bool>(),
            proptest::option::of(0_u8..=100),
            any::<bool>()
        )
            .prop_map(|(mains, outside, percent, charging)| Supply {
                mains,
                outside,
                battery: Some(Charge { percent, charging }),
            }),
    ]
}

fn event() -> impl Strategy<Value = Event> {
    prop_oneof![
        profile().prop_map(Event::Choose),
        (0_u64..4, profile()).prop_map(|(call, profile)| Event::Hold(call, profile)),
        (0_u64..4).prop_map(Event::Release),
        supply().prop_map(Event::Supplied),
    ]
}

fn offered() -> impl Strategy<Value = Vec<Profile>> {
    prop_oneof![
        Just(Profile::ALL.to_vec()),
        Just(vec![Profile::PowerSaver, Profile::Balanced]),
        Just(Vec::new()),
    ]
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn the_profile_in_force_holds_to_its_rules_through_every_sequence(
        offered in offered(),
        chosen in profile(),
        start in supply(),
        events in proptest::collection::vec(event(), 0..40),
    ) {
        let mut policy = Policy::new(chosen, offered.clone(), start);
        for event in events {
            match event {
                Event::Choose(profile) => match policy.choose(profile) {
                    Ok(_) => {
                        prop_assert_eq!(policy.holds().len(), 0);
                        prop_assert_ne!(policy.battery(), Battery::Held);
                        prop_assert_eq!(policy.chosen(), profile);
                    }
                    Err(refused) => prop_assert_eq!(refused, Refusal::NotOffered(profile)),
                },
                Event::Hold(call, profile) => {
                    let placed = policy.hold(call, Hold {
                        profile,
                        application: "org.example.Program".to_owned(),
                        reason: "a test".to_owned(),
                        uid: 1000,
                    });
                    prop_assert_eq!(
                        placed.is_ok(),
                        profile != Profile::Balanced && offered.contains(&profile)
                    );
                }
                Event::Release(call) => {
                    let had = policy.holds().contains_key(&call);
                    prop_assert_eq!(policy.release(call), had);
                }
                Event::Supplied(supply) => {
                    policy.supplied(supply);
                    if supply.mains {
                        prop_assert_eq!(policy.battery(), Battery::Clear);
                    }
                }
            }
            let active = policy.active();
            prop_assert!(offered.contains(&active) || active == Profile::Balanced);
            let saving_held = policy.battery() == Battery::Held
                || policy.holds().values().any(|hold| hold.profile == Profile::PowerSaver);
            if saving_held && offered.contains(&Profile::PowerSaver) {
                prop_assert_eq!(active, Profile::PowerSaver);
            }
            // Only a choice made while low leaves the hold unplaced, and
            // that is Declined, never Clear.
            prop_assert!(
                !(policy.supply().low() && policy.battery() == Battery::Clear),
                "a low battery with no hold placed or declined"
            );
        }
    }
}
