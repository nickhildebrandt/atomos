// SPDX-License-Identifier: Apache-2.0

//! The claims about how every image finds an account (Q-232, decision 0317):
//! the package that answers by name for the accounts systemd makes up, the
//! machine's way of finding accounts asking it, and systemd's user database
//! answering every atomos program that asks it for a record -- its daemon
//! held to the capabilities systemd ships it with (decision 0317 point 6);
//! its exposure is held as every `systemd-*` service run as shipped is
//! (`hardening`'s `AS_SHIPPED`).

use super::{BROKEN_DROP_IN, Breaker, Check, DropIn, Expectation, Level, Origin, Outcome, Section};

/// The user database's multiplexer, which every atomos program asks.
const MULTIPLEXER: &str = "/run/systemd/userdb/io.systemd.Multiplexer";

/// The daemon that answers on the multiplexer.
const DAEMON: &str = "systemd-userdbd.service";

/// The socket unit that listens on the multiplexer and starts [`DAEMON`].
const SOCKET: &str = "systemd-userdbd.socket";

/// What the daemon may hold of root's capabilities, and nothing more: to
/// read the accounts' files and to raise its own limit of open files, as
/// systemd ships it.
const DAEMON_CAPABILITIES: &str = "CapabilityBoundingSet=cap_dac_read_search cap_sys_resource\n";

/// A capability the daemon is never given, which its claim's breaker adds
/// to the bounding set its unit holds it to.
const WIDENED: &str = "CapabilityBoundingSet=cap_sys_admin";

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
                outcome: Outcome::Otherwise,
            },
            id: "nss:asked".to_owned(),
            level: Level::Two,
            origin: Origin::defaulted("nss"),
            // Debian's package writes the word into the line when it is
            // installed; this asks that it is there.
            check: Check::CommandSucceeds {
                argv: vec![
                    "grep".to_owned(),
                    "-qE".to_owned(),
                    "^passwd:.*[[:space:]]systemd([[:space:]]|$)".to_owned(),
                    "/etc/nsswitch.conf".to_owned(),
                ],
            },
        },
        Expectation {
            // The database stopped and kept from starting, its socket and
            // its daemon masked for the boot, as a machine whose socket unit
            // is no longer enabled has it; and started again. Every atomos
            // program lives through it (decision 0317 point 4): a lookup
            // then says the database did not answer, and asks anew.
            breaker: multiplexer_stopped(),
            id: "nss:multiplexer".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("nss"),
            // root's record, asked over the multiplexer's socket as atomos's
            // programs ask, by systemd's own client: within five seconds in
            // all, and printed whole on one line, where nothing but an
            // answer names root as `userName`.
            check: Check::CommandOutputContains {
                argv: [
                    "timeout",
                    "5",
                    "varlinkctl",
                    "--json=short",
                    "call",
                    MULTIPLEXER,
                    "io.systemd.UserDatabase.GetUserRecord",
                    r#"{"userName":"root","service":"io.systemd.Multiplexer"}"#,
                ]
                .map(str::to_owned)
                .to_vec(),
                needle: r#""userName":"root""#.to_owned(),
            },
        },
        Expectation {
            // A drop-in that widens the bounding set, as a later drop-in of
            // a package's could, the manager told to read it; and taken
            // away. The claim reads what the manager holds the unit to for
            // its next start, so no restart is needed to make it untrue.
            breaker: capabilities_widened(),
            id: "nss:multiplexer_capabilities".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("nss"),
            check: Check::CommandOutputContains {
                argv: [
                    "systemctl",
                    "show",
                    "--property=CapabilityBoundingSet",
                    DAEMON,
                ]
                .map(str::to_owned)
                .to_vec(),
                needle: DAEMON_CAPABILITIES.to_owned(),
            },
        },
    ]
}

/// The breaker of `nss:multiplexer`: the multiplexer's socket and daemon
/// stopped and masked at runtime, then unmasked and the socket started --
/// the claim's command failing while they are.
fn multiplexer_stopped() -> Breaker {
    Breaker::Commands {
        breaks: format!("systemctl mask --runtime --now {SOCKET} {DAEMON}"),
        mends: format!("systemctl unmask --runtime {SOCKET} {DAEMON} && systemctl start {SOCKET}"),
        // Its socket gone, systemd's client fails, as the claim's command
        // does: another answer than the one the claim holds.
        outcome: Outcome::Otherwise,
    }
}

/// The breaker of `nss:multiplexer_capabilities`: a runtime drop-in over the
/// daemon that adds [`WIDENED`] to its bounding set, and taken away -- the
/// claim answered another set while it is.
fn capabilities_widened() -> Breaker {
    let drop_in = DropIn::new(DAEMON, BROKEN_DROP_IN);
    Breaker::Commands {
        breaks: drop_in.laid(&[(Section::Service, WIDENED)]),
        mends: drop_in.taken(),
        outcome: Outcome::Otherwise,
    }
}

#[cfg(test)]
mod tests {
    use super::{DAEMON, DAEMON_CAPABILITIES, Outcome, SOCKET, WIDENED, derive};
    use crate::expectations::Breaker;

    /// The breaker of the claim `id`, as [`derive`] gives it.
    fn breaker_of(id: &str) -> Breaker {
        derive()
            .into_iter()
            .find(|claim| claim.id == id)
            .map_or_else(|| panic!("no claim {id}"), |claim| claim.breaker)
    }

    /// Requirement: decision 0317 point 6 -- each claim about the user
    /// database is broken in the breaking run, never passed over: the
    /// multiplexer stopped and started again, the daemon's bounding set
    /// widened and narrowed again. Technique: one case for each claim.
    /// Oracle: what each breaker runs, as the QEMU breaking run runs it.
    #[test]
    fn the_user_database_s_claims_are_broken_and_mended() {
        let Breaker::Commands {
            breaks,
            mends,
            outcome,
        } = breaker_of("nss:multiplexer")
        else {
            panic!("nss:multiplexer is not broken by commands");
        };
        assert_eq!(
            breaks,
            format!("systemctl mask --runtime --now {SOCKET} {DAEMON}")
        );
        assert!(mends.starts_with(&format!("systemctl unmask --runtime {SOCKET} {DAEMON}")));
        assert!(mends.ends_with(&format!("systemctl start {SOCKET}")));
        assert_eq!(outcome, Outcome::Otherwise);
        let Breaker::Commands {
            breaks,
            mends,
            outcome,
        } = breaker_of("nss:multiplexer_capabilities")
        else {
            panic!("nss:multiplexer_capabilities is not broken by commands");
        };
        assert!(breaks.contains(WIDENED), "{breaks}");
        assert!(breaks.contains(&format!("{DAEMON}.d/")), "{breaks}");
        assert!(breaks.ends_with("systemctl daemon-reload"), "{breaks}");
        assert!(mends.starts_with("rm "), "{mends}");
        assert!(mends.ends_with("systemctl daemon-reload"), "{mends}");
        assert_eq!(outcome, Outcome::Otherwise);
        // The widened set is not the one the claim holds the daemon to.
        assert!(!DAEMON_CAPABILITIES.contains("cap_sys_admin"));
    }
}
