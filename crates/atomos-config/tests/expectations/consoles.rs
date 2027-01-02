// SPDX-License-Identifier: Apache-2.0

//! The declared consoles (REQ-LOGIN-169): each names its unit as its writer
//! names it -- a session's holder after its session, a template's after
//! its template --, runs what it says and no getty or login, and the
//! sessions on a console are of their kinds.

use std::collections::BTreeSet;

/// Requirement: REQ-LOGIN-169 -- the declared consoles name the units as
/// their writers name them. Technique: equivalence partitioning of the
/// declared set -- systemd's own, every image's, the holders of the
/// sessions' consoles and the keyring's agent, a module's. Oracle: the
/// keyring's program name and the sessions' units, the constants both
/// read.
#[test]
fn the_declared_consoles_name_their_units_and_what_each_carries() {
    use atomos_config::expectations::{
        CONSOLE_HOLDER_RUNS, CONSOLE_SESSIONS, CONSOLES, SERIAL_PASSWORD_AGENT,
    };
    // The sessions on a console are the kiosk's, the desktop's and the
    // login screen's compositor's alone, each of its kind.
    use atomos_config::expectations::{SessionKind, console_session, holder_of};

    let agent = format!("{SERIAL_PASSWORD_AGENT}.service");
    // A session's holder is named after its session, as the unit builder
    // names it -- an instance's after its template, the same instance of
    // the holder's template (decision 0293 rule 2) -- and runs the init's
    // holding of the console.
    let holders: Vec<String> = CONSOLE_SESSIONS
        .iter()
        .map(|session| {
            format!(
                "{}.service",
                holder_of(session.unit.trim_end_matches(".service"))
            )
        })
        .collect();
    assert_eq!(
        holders,
        [
            "atomos-kiosk-console.service",
            "atomos-desktop-console@.service",
            "atomos-greeter-session-console.service",
        ]
    );
    let of_a_module: Vec<&str> = CONSOLES
        .iter()
        .filter(|console| !console.every_image)
        .map(|console| console.unit)
        .collect();
    let mut expected: Vec<&str> = holders.iter().map(String::as_str).collect();
    expected.push(agent.as_str());
    // And Setup's install program, which reads the machine's name typed out
    // at the console to erase what a disk holds (roadmap M8.50).
    expected.push("atomos-setup.service");
    assert_eq!(of_a_module, expected);
    for holder in &holders {
        let console = CONSOLES
            .iter()
            .find(|console| console.unit == holder.as_str())
            .unwrap_or_else(|| panic!("{holder} declared"));
        // The login screen's holder brings its console to the front as well.
        let runs = if holder.starts_with("atomos-greeter-session") {
            atomos_config::expectations::GREETER_HOLDER_RUNS
        } else {
            CONSOLE_HOLDER_RUNS
        };
        assert_eq!(console.runs, runs, "{holder}");
    }
    for console in CONSOLES {
        // A template's name holds its `@` alone, before its kind: an
        // instance is never declared, its template is.
        assert!(
            console.unit.ends_with(".service")
                && (!console.unit.contains('@') || console.unit.ends_with("@.service")),
            "{console:?}"
        );
        assert!(console.carries.len() > 20, "{console:?}");
        // What it runs is a program and its words, none of them a getty
        // or a login.
        let program = console.runs.first().copied().unwrap_or_default();
        let program = program.trim_start_matches('-');
        let name = program.rsplit('/').next().unwrap_or(program);
        assert!(
            !name.is_empty() && !name.contains("getty") && name != "login",
            "{console:?}"
        );
    }
    let systemd_s: BTreeSet<&str> = CONSOLES
        .iter()
        .filter(|console| console.every_image)
        .map(|console| console.unit)
        .collect();
    assert_eq!(
        systemd_s,
        BTreeSet::from([
            "emergency.service",
            "rescue.service",
            "systemd-ask-password-console.service",
        ])
    );
    let kind = |unit: &str| console_session(unit).map(|session| session.kind);
    assert_eq!(
        kind(&format!("{}.service", atomos_config::schema::kiosk::UNIT)),
        Some(SessionKind::Kiosk)
    );
    assert_eq!(
        kind(atomos_config::expectations::GREETER_SESSION_UNIT),
        Some(SessionKind::Greeter)
    );
    assert_eq!(
        kind(&atomos_config::schema::desktop::session_unit("ada")),
        Some(SessionKind::Desktop)
    );
    assert_eq!(atomos_config::expectations::CONSOLE_SESSIONS.len(), 3);
}
