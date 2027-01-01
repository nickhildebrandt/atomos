// SPDX-License-Identifier: Apache-2.0

//! Which profile is in force, decided and nothing done (decision 0202):
//! the profile a person chose, the holds programs place, and the hold a
//! low battery places (P-5, Q-631).
//!
//! - **Holds.** A program may hold `power-saver` or `performance` while
//!   it runs -- a game, a build, a presentation -- and `power-saver` wins
//!   over `performance`, as with power-profiles-daemon: saving is never
//!   overruled by a wish for speed.
//! - **A choice cancels every hold.** A person who switches profiles means
//!   that profile now; the holds end, and their holders are told.
//! - **A low battery.** On battery at 20 % or less, the service holds
//!   `power-saver` itself and the shell says so; on mains the hold ends.
//!   A person who then chooses another profile is obeyed at once, and the
//!   battery's hold is not placed again until the machine has been on
//!   mains.
//! - **What is offered.** A profile the hardware does not offer is never
//!   in force: a hold or a choice of it is refused, and a chosen profile
//!   the hardware no longer offers falls back to `balanced`.

use std::collections::BTreeMap;

use crate::profile::Profile;
use crate::supply::Supply;

/// A program's hold of a profile.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Hold {
    /// The profile held.
    pub profile: Profile,
    /// The program, as it names itself -- an application id.
    pub application: String,
    /// Why, as it says it to the person.
    pub reason: String,
    /// The user it runs as, as the kernel says it.
    pub uid: u32,
}

/// Where the low battery's hold stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Battery {
    /// Not placed.
    Clear,
    /// Placed: the battery is low.
    Held,
    /// Ended by a person's choice while the battery is low, and not placed
    /// again until the machine has been on mains.
    Declined,
}

atomos_error::error! {
    /// Why a choice or a hold is refused.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Refused {
        /// The hardware does not offer the profile.
        #[error("this machine offers no {0} profile")]
        NotOffered(Profile),
        /// `balanced` held: it is what no hold means.
        #[error("{0} cannot be held, only power-saver and performance")]
        NotHeld(Profile),
    }
}

/// What changed when the supply changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Turn {
    /// Nothing the person is told of.
    None,
    /// The low battery's hold was placed.
    Placed,
    /// It ended, the machine on mains again.
    Ended,
}

/// The decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    chosen: Profile,
    offered: Vec<Profile>,
    holds: BTreeMap<u64, Hold>,
    battery: Battery,
    supply: Supply,
}

impl Policy {
    /// A policy with `chosen` as the person's profile, `offered` by the
    /// hardware, and the machine supplied as `supply`; a low battery holds
    /// at once.
    #[must_use]
    pub fn new(chosen: Profile, offered: Vec<Profile>, supply: Supply) -> Self {
        let mut policy = Self {
            chosen,
            offered,
            holds: BTreeMap::new(),
            battery: Battery::Clear,
            supply: Supply::MAINS,
        };
        policy.supplied(supply);
        policy
    }

    /// The profile in force.
    #[must_use]
    pub fn active(&self) -> Profile {
        let held = self
            .holds
            .values()
            .map(|hold| hold.profile)
            .chain((self.battery == Battery::Held).then_some(Profile::PowerSaver));
        // Power-saver over performance: the least power held wins.
        let wanted = held.min().unwrap_or(self.chosen);
        if self.offered.contains(&wanted) {
            wanted
        } else {
            Profile::Balanced
        }
    }

    /// The profile the person chose.
    #[must_use]
    pub fn chosen(&self) -> Profile {
        self.chosen
    }

    /// The profiles the hardware offers.
    #[must_use]
    pub fn offered(&self) -> &[Profile] {
        &self.offered
    }

    /// The programs' holds, by the call that placed each.
    #[must_use]
    pub fn holds(&self) -> &BTreeMap<u64, Hold> {
        &self.holds
    }

    /// Where the low battery's hold stands.
    #[must_use]
    pub fn battery(&self) -> Battery {
        self.battery
    }

    /// What supplies the machine.
    #[must_use]
    pub fn supply(&self) -> Supply {
        self.supply
    }

    /// `profile` chosen by a person: every hold ends, the low battery's
    /// among them; the calls whose holds ended.
    ///
    /// # Errors
    ///
    /// [`Refused::NotOffered`], where the hardware does not offer it.
    pub fn choose(&mut self, profile: Profile) -> Result<Vec<u64>, Refused> {
        if !self.offered.contains(&profile) {
            return Err(Refused::NotOffered(profile));
        }
        self.chosen = profile;
        if self.battery == Battery::Held {
            self.battery = Battery::Declined;
        }
        Ok(std::mem::take(&mut self.holds).into_keys().collect())
    }

    /// `hold` placed by call `call`.
    ///
    /// # Errors
    ///
    /// [`Refused`], where its profile is `balanced` or not offered.
    pub fn hold(&mut self, call: u64, hold: Hold) -> Result<(), Refused> {
        if hold.profile == Profile::Balanced {
            return Err(Refused::NotHeld(hold.profile));
        }
        if !self.offered.contains(&hold.profile) {
            return Err(Refused::NotOffered(hold.profile));
        }
        self.holds.insert(call, hold);
        Ok(())
    }

    /// The hold of call `call` ended; whether there was one.
    pub fn release(&mut self, call: u64) -> bool {
        self.holds.remove(&call).is_some()
    }

    /// The machine now supplied as `supply`: the low battery's hold placed
    /// or ended.
    pub fn supplied(&mut self, supply: Supply) -> Turn {
        self.supply = supply;
        match self.battery {
            Battery::Clear if supply.low() => {
                self.battery = Battery::Held;
                Turn::Placed
            }
            Battery::Held if supply.mains => {
                self.battery = Battery::Clear;
                Turn::Ended
            }
            Battery::Declined if supply.mains => {
                self.battery = Battery::Clear;
                Turn::None
            }
            _ => Turn::None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Battery, Hold, Policy, Refused, Turn};
    use crate::profile::Profile;
    use crate::supply::{Battery as Charge, Supply};

    fn draining(percent: u8) -> Supply {
        Supply {
            mains: false,
            outside: false,
            battery: Some(Charge {
                percent: Some(percent),
                charging: false,
            }),
        }
    }

    fn held(profile: Profile) -> Hold {
        Hold {
            profile,
            application: "org.example.Game".to_owned(),
            reason: "a game runs".to_owned(),
            uid: 1000,
        }
    }

    #[test]
    fn a_machine_that_starts_low_holds_power_saver_at_once() {
        let policy = Policy::new(Profile::Performance, Profile::ALL.to_vec(), draining(12));
        assert_eq!(policy.battery(), Battery::Held);
        assert_eq!(policy.active(), Profile::PowerSaver);
        assert_eq!(policy.chosen(), Profile::Performance);
    }

    #[test]
    fn power_saver_held_wins_over_performance_held() {
        let mut policy = Policy::new(Profile::Balanced, Profile::ALL.to_vec(), Supply::MAINS);
        assert_eq!(policy.hold(1, held(Profile::Performance)), Ok(()));
        assert_eq!(policy.active(), Profile::Performance);
        assert_eq!(policy.hold(2, held(Profile::PowerSaver)), Ok(()));
        assert_eq!(policy.active(), Profile::PowerSaver);
        assert!(policy.release(2));
        assert!(!policy.release(2));
        assert_eq!(policy.active(), Profile::Performance);
        assert_eq!(policy.holds().len(), 1);
    }

    #[test]
    fn balanced_and_what_is_not_offered_are_never_held() {
        let mut policy = Policy::new(
            Profile::Balanced,
            vec![Profile::PowerSaver, Profile::Balanced],
            Supply::MAINS,
        );
        assert_eq!(
            policy.hold(1, held(Profile::Balanced)),
            Err(Refused::NotHeld(Profile::Balanced))
        );
        assert_eq!(
            policy.hold(1, held(Profile::Performance)),
            Err(Refused::NotOffered(Profile::Performance))
        );
        assert_eq!(
            policy.choose(Profile::Performance),
            Err(Refused::NotOffered(Profile::Performance))
        );
        assert_eq!(policy.offered(), [Profile::PowerSaver, Profile::Balanced]);
    }

    #[test]
    fn a_chosen_profile_no_longer_offered_falls_back_to_balanced() {
        let policy = Policy::new(
            Profile::Performance,
            vec![Profile::PowerSaver, Profile::Balanced],
            Supply::MAINS,
        );
        assert_eq!(policy.active(), Profile::Balanced);
    }

    #[test]
    fn a_choice_while_low_is_obeyed_until_the_machine_was_on_mains() {
        let mut policy = Policy::new(Profile::Balanced, Profile::ALL.to_vec(), draining(30));
        policy.hold(7, held(Profile::Performance)).expect("held");
        assert_eq!(policy.supplied(draining(20)), Turn::Placed);
        assert_eq!(policy.active(), Profile::PowerSaver);
        assert_eq!(policy.choose(Profile::Performance), Ok(vec![7]));
        assert_eq!(policy.battery(), Battery::Declined);
        assert_eq!(policy.active(), Profile::Performance);
        assert_eq!(policy.supplied(draining(5)), Turn::None);
        assert_eq!(policy.active(), Profile::Performance);
        assert_eq!(policy.supplied(Supply::MAINS), Turn::None);
        assert_eq!(policy.battery(), Battery::Clear);
        assert_eq!(policy.supplied(draining(19)), Turn::Placed);
        assert_eq!(policy.supplied(Supply::MAINS), Turn::Ended);
        assert_eq!(policy.active(), Profile::Performance);
        assert_eq!(policy.supply(), Supply::MAINS);
    }
}
