// SPDX-License-Identifier: Apache-2.0

//! Who may ask the broker (rulebook R22.35, decision 0138): the alarm
//! service of a person who is logged in, and nobody else -- [`RULES`]: a
//! process of [`UNIT`], the one unit it allows, judged as every system
//! service judges who connected (`atomos_peer`'s one admission rule,
//! decision 0216).
//!
//! What that holds, and what it does not, is `atomos_peer`'s to say: within
//! one user the alarm service's group is a hurdle, not a boundary, and what
//! a process of the person that passes it gains is what the person may ask
//! anyway -- a wake at a time of their choosing, one at a time, at most
//! eight days ahead (decision 0138, "What it costs").

use atomos_peer::{Rule, UserUnit};

/// The one unit the broker answers.
pub const SERVICE: &str = "atomos-clocks-alarms.service";

/// The slice of the person's service manager the unit runs in: the
/// desktop's infrastructure (rulebook R22.46).
pub const SLICE: &str = "session.slice";

/// The one unit of a person's own service manager the broker allows to ask:
/// [`SERVICE`] in [`SLICE`].
pub const UNIT: UserUnit<'static> = UserUnit {
    slice: SLICE,
    name: SERVICE,
};

/// Who may ask the broker: a process of [`UNIT`], its person logged in.
pub const RULES: [Rule<'static>; 1] = [Rule::PersonUnit(UNIT)];

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_error::said;
    use atomos_peer::{Roots, group_of, judged_process};
    use atomos_testkit::peers::written;

    use super::{RULES, UNIT};

    /// Roots of a test: a person `1000` logged in, and each group of
    /// `groups` with process `42`.
    fn rooted(at: &Path, groups: &[&str]) -> Roots {
        let written = written(at, (1000, 42), groups, Some("active"));
        Roots {
            groups: written.groups,
            users: written.users,
            sessions: written.sessions,
        }
    }

    #[test]
    fn the_alarm_service_in_the_desktop_s_slice_of_the_person_may_ask() {
        assert_eq!(
            group_of(1000, &UNIT),
            "/user.slice/user-1000.slice/user@1000.service/session.slice/atomos-clocks-alarms.service"
        );
        let at = tempfile::tempdir().expect("a directory");
        let roots = rooted(at.path(), &[&group_of(1000, &UNIT)]);
        assert!(matches!(judged_process(1000, 42, &roots, &RULES), Ok(0)));
    }

    #[test]
    fn a_process_outside_the_person_s_alarm_service_is_refused() {
        let at = tempfile::tempdir().expect("a directory");
        let at = at.path().join("roots");
        // Process 42 in every other group, and none in the alarm service's
        // of user 1000.
        let roots = rooted(
            &at,
            &[
                "/user.slice/user-1000.slice/user@1000.service/app.slice/atomos-clocks-alarms.service",
                "/user.slice/user-1000.slice/user@1000.service/session.slice/impostor.service",
                "/user.slice/user-1001.slice/user@1001.service/session.slice/atomos-clocks-alarms.service",
                "/user.slice/user-1000.slice/session-3.scope",
                "/system.slice/atomos-clocks-alarms.service",
            ],
        );
        assert_eq!(
            judged_process(1000, 42, &roots, &RULES).map_err(|refusal| said(&refusal)),
            Err(
                "process 42 of user 1000 is admitted by none of the rules: not in \
                 atomos-clocks-alarms.service"
                    .to_owned()
            )
        );
    }
}
