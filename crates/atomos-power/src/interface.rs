// SPDX-License-Identifier: Apache-2.0

//! The service's side of `de.ts13.atomos.Power` (decision 0202): the state
//! it says, made from its policy and what it read of the machine
//! ([`state`]). Its policy's refusals are the interface's own
//! ([`atomos_power_interface::Refusal`]), and the interface itself -- its
//! description, its calls read, the state's form written and read -- is
//! `atomos-power-interface`'s, which every reader shares (CONTRIBUTING §5d
//! rule 4).

use atomos_power_interface::state::{Degraded, Hold, State, Unmet};

use crate::policy::{Battery as Held, Policy};
use crate::row::{Applied, Outcome};

/// The state of `policy`, with what holds performance back and the
/// settings last written, `applied`, that did not read back as written;
/// `defaults` where the machine's own settings stand, as the service found
/// them: on mains, nothing kept or held; `powering_off` where the empty
/// battery's action is under way ([`crate::critical`]), which the session
/// warns of.
///
/// A hold is told by its profile, application and reason, not by its
/// holder's user: anyone may read the state, as anyone may read
/// power-profiles-daemon's, which tells no user either.
#[must_use]
pub fn state(
    policy: &Policy,
    degraded: &[Degraded],
    applied: &[Applied],
    defaults: bool,
    powering_off: bool,
) -> State {
    let supply = policy.supply();
    State {
        defaults,
        profile: policy.active(),
        chosen: policy.chosen(),
        profiles: policy.offered().to_vec(),
        holds: policy
            .holds()
            .values()
            .map(|hold| Hold {
                profile: hold.profile,
                application: hold.application.clone(),
                reason: hold.reason.clone(),
            })
            .collect(),
        low_battery: policy.battery() == Held::Held,
        powering_off,
        degraded: degraded.to_vec(),
        mains: supply.mains,
        battery: supply.battery,
        unmet: applied
            .iter()
            .filter(|applied| !applied.met())
            .map(|applied| Unmet {
                place: applied.setting.place.display().to_string(),
                wanted: applied.setting.value.clone(),
                read: match &applied.outcome {
                    Outcome::Unmet(read) => Some(read.clone()),
                    Outcome::Met | Outcome::Failed(_) => None,
                },
            })
            .collect(),
    }
}
