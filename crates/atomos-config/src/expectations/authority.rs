// SPDX-License-Identifier: Apache-2.0

//! The claims about atomos's own polkit every image has (decision 0297
//! point 4; roadmap M4.125): polkit's name on the system bus is answered,
//! and by atomos's authority -- asked over the bus, as logind and systemd
//! ask it.

use super::{Breaker, Check, Expectation, Level, Origin, Outcome};

/// The authority's unit, which the bus starts for its name's first call.
pub(crate) const AUTHORITY_UNIT: &str = "atomos-authority.service";

/// What breaks `authority:answers`: a drop-in for the run that lets the unit
/// start only as another unit's dependency, which it is of none, and the
/// unit stopped. systemd refuses the bus's start of such a unit at once
/// (`org.freedesktop.systemd1.OnlyByDependency`), so polkit's name has
/// nobody behind it. A runtime mask would not do: it lies in
/// `/run/systemd/system`, which the unit's own file in `/etc/systemd/system`
/// outranks, while a drop-in is read from every directory.
pub const BREAKS: &str = "mkdir -p /run/systemd/system/atomos-authority.service.d && printf      '[Unit]\nRefuseManualStart=yes\n' >      /run/systemd/system/atomos-authority.service.d/50-refused.conf && systemctl daemon-reload      && systemctl stop atomos-authority.service";

/// What mends it: the drop-in gone, so that the bus starts the authority for
/// the next check.
pub const MENDS: &str = "rm /run/systemd/system/atomos-authority.service.d/50-refused.conf &&      rmdir /run/systemd/system/atomos-authority.service.d && systemctl daemon-reload";

/// What every image claims about its authority.
pub(super) fn derive() -> Vec<Expectation> {
    vec![Expectation {
        // Its start refused for the run, the bus cannot start it, and
        // polkit's name has nobody behind it: every mechanism's check fails,
        // and the claim's own check is answered otherwise, with an error for
        // the property asked.
        breaker: Breaker::Commands {
            breaks: BREAKS.to_owned(),
            mends: MENDS.to_owned(),
            outcome: Outcome::Otherwise,
        },
        id: "authority:answers".to_owned(),
        level: Level::Three,
        origin: Origin::defaulted("authority"),
        // Its backend's name, asked of polkit's name: only atomos's
        // authority says it, and only an answer prints it. Within five
        // seconds in all, as the bus's own claim is asked.
        check: Check::CommandOutputContains {
            argv: [
                "timeout",
                "5",
                "busctl",
                "--system",
                "--timeout=3",
                "get-property",
                "org.freedesktop.PolicyKit1",
                "/org/freedesktop/PolicyKit1/Authority",
                "org.freedesktop.PolicyKit1.Authority",
                "BackendName",
            ]
            .map(str::to_owned)
            .to_vec(),
            needle: "s \"atomos-authority\"".to_owned(),
        },
    }]
}
