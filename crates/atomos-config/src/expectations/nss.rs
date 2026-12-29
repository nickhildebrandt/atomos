// SPDX-License-Identifier: Apache-2.0

//! The claims about how every image finds an account (Q-232, decision 0317):
//! the package that answers by name for the accounts systemd makes up, the
//! machine's way of finding accounts asking it, and systemd's user database
//! answering every atomos program that asks it for a record -- its daemon
//! held to the confinement systemd ships it with (decision 0317 point 6).

use atomos_test_world::claim::Argv;

use super::{Breaker, Check, Expectation, Level, Origin, Why};

/// The user database's multiplexer, which every atomos program asks.
const MULTIPLEXER: &str = "/run/systemd/userdb/io.systemd.Multiplexer";

/// The daemon that answers on the multiplexer.
const DAEMON: &str = "systemd-userdbd.service";

/// The highest exposure `systemd-analyze security` may give the daemon, in
/// tenths: 2.3 as systemd 257 ships it, measured on a booted image
/// (decision 0317 point 6).
const DAEMON_EXPOSURE: u32 = 23;

/// What the daemon may hold of root's capabilities, and nothing more: to
/// read the accounts' files and to raise its own limit of open files, as
/// systemd ships it.
const DAEMON_CAPABILITIES: &str = "CapabilityBoundingSet=cap_dac_read_search cap_sys_resource\n";

/// Why the daemon's claims are not broken: it is stood on.
const STOOD_ON: &str = "the database every atomos program finds an account in: restarted \
                        unconfined to break the claim, every lookup made meanwhile would fail \
                        with it";

/// What every image claims about finding its made-up accounts.
pub(super) fn derive() -> Vec<Expectation> {
    vec![
        Expectation {
            breaker: super::off_the_list("libnss-systemd"),
            id: "nss:installed".to_owned(),
            level: Level::Two,
            origin: Origin::defaulted("nss"),
            check: super::installed("libnss-systemd"),
        },
        Expectation {
            // The word taken out of the line, and the file put back as it
            // was: a machine that no longer asks systemd finds no account
            // of a service's by its name.
            breaker: Breaker::Commands {
                breaks: "cp /etc/nsswitch.conf /run/atomos-nsswitch.kept && sed -i \
                         '/^passwd:/s/ systemd//' /etc/nsswitch.conf"
                    .to_owned(),
                mends: "cp /run/atomos-nsswitch.kept /etc/nsswitch.conf".to_owned(),
            },
            id: "nss:asked".to_owned(),
            level: Level::Two,
            origin: Origin::defaulted("nss"),
            // Debian's package writes the word into the line when it is
            // installed; this asks that it is there.
            check: Check::CommandSucceeds {
                argv: Argv::new(
                    "grep".to_owned(),
                    vec![
                        "-qE".to_owned(),
                        "^passwd:.*[[:space:]]systemd([[:space:]]|$)".to_owned(),
                        "/etc/nsswitch.conf".to_owned(),
                    ],
                ),
            },
        },
        Expectation {
            breaker: Breaker::Unbreakable(
                Why::StoodOn,
                "the database every atomos program finds an account in: stopped to break the \
                 claim, the System Monitor, the login daemon and the claims about owners would \
                 lose it with it",
            ),
            id: "nss:multiplexer".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("nss"),
            // root's record, asked over the multiplexer's socket as atomos's
            // programs ask, by systemd's own client: within five seconds in
            // all, and printed whole on one line, where nothing but an
            // answer names root as `userName`.
            check: Check::CommandOutputContains {
                argv: Argv::from([
                    "timeout",
                    "5",
                    "varlinkctl",
                    "--json=short",
                    "call",
                    MULTIPLEXER,
                    "io.systemd.UserDatabase.GetUserRecord",
                    r#"{"userName":"root","service":"io.systemd.Multiplexer"}"#,
                ]),
                needle: r#""userName":"root""#.to_owned(),
            },
        },
        Expectation {
            breaker: Breaker::Unbreakable(Why::StoodOn, STOOD_ON),
            id: "nss:multiplexer_confined".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("nss"),
            check: Check::CommandSucceeds {
                argv: Argv::new(
                    "systemd-analyze".to_owned(),
                    vec![
                        "security".to_owned(),
                        format!("--threshold={DAEMON_EXPOSURE}"),
                        DAEMON.to_owned(),
                    ],
                ),
            },
        },
        Expectation {
            breaker: Breaker::Unbreakable(Why::StoodOn, STOOD_ON),
            id: "nss:multiplexer_capabilities".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("nss"),
            check: Check::CommandOutputContains {
                argv: Argv::from([
                    "systemctl",
                    "show",
                    "--property=CapabilityBoundingSet",
                    DAEMON,
                ]),
                needle: DAEMON_CAPABILITIES.to_owned(),
            },
        },
    ]
}
