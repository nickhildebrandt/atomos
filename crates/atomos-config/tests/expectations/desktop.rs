// SPDX-License-Identifier: Apache-2.0

//! A desktop session: its pages of the manual, and the application a page
//! handed to the desktop opens in -- Chromium, the image's browser, or the
//! one a project's own list of defaults names (Q-528).

use atomos_config::expectations::{Breaker, Check};

use super::common::claims::claims;

/// Ada at a desktop, and `files` after her.
fn a_desktop_with(files: &str) -> String {
    format!(
        "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\n\
         desktop:\n  users: [ada]\n{files}"
    )
}

/// The claim of what `text/html` opens in, of `source`.
fn opens(source: &str) -> (Option<String>, Breaker) {
    let claim = claims(source)
        .into_iter()
        .find(|expectation| expectation.id == "desktop:opens/text/html")
        .unwrap_or_else(|| panic!("no claim of what text/html opens in"));
    let Check::DefaultApplication { media_type, entry } = claim.check else {
        panic!("a default application: {:?}", claim.check);
    };
    assert_eq!(media_type, "text/html");
    (entry, claim.breaker)
}

#[test]
fn a_page_opens_in_chromium_unless_the_project_lays_its_own_defaults() {
    let (entry, breaker) = opens(&a_desktop_with(""));
    assert_eq!(entry.as_deref(), Some("chromium.desktop"));
    // Every entry hidden, whichever the defaults name.
    assert!(
        matches!(&breaker, Breaker::Commands { breaks, mends }
            if breaks.contains("tmpfs") && breaks.ends_with("/usr/share/applications")
                && mends == "umount /usr/share/applications"),
        "{breaker:?}"
    );
    // A file elsewhere, or a list in a directory GIO does not read, leaves
    // Chromium the default.
    for to in ["/etc/thing", "/opt/mimeapps.list"] {
        let files = format!("files:\n  - from: ./f\n    to: {to}\n");
        assert_eq!(
            opens(&a_desktop_with(&files)).0.as_deref(),
            Some("chromium.desktop"),
            "{to}"
        );
    }
    // The project's own list, a desktop's own, or a tree copied where GIO
    // reads lists: any application installed there will do.
    for to in [
        "/etc/xdg/mimeapps.list",
        "/etc/xdg/gnome-mimeapps.list",
        "/usr/local/share/applications/mimeapps.list",
        "/etc/xdg\n    recursive: true\n    dot_files: false",
    ] {
        let files = format!("files:\n  - from: ./f\n    to: {to}\n");
        assert_eq!(opens(&a_desktop_with(&files)).0, None, "{to}");
    }
}

#[test]
fn a_machine_without_a_desktop_session_claims_neither() {
    assert!(
        !claims("")
            .iter()
            .any(|expectation| expectation.id.starts_with("desktop:"))
    );
}

/// Requirement: a desktop machine's scan service is measured under its
/// ceiling, within SC-18's 2.0, and -- started by its socket, never at boot
/// -- claimed by its socket listening at its path as a stream, never by
/// running (decision 0224, roadmap M22.96). Technique: equivalence
/// partitioning, a desktop machine and one without a desktop. Oracle:
/// systemd-analyze(1)'s `security --threshold=` in tenths, and the
/// `Listen=` and `ActiveState=` systemd shows of a socket unit (systemd
/// 257: `<path> (Stream)`, and `active` while it listens or the unit it
/// started runs).
#[test]
fn a_desktop_machine_s_scan_service_is_measured_and_its_socket_claimed_listening() {
    let desktop = claims(&a_desktop_with(""));
    let measured = desktop
        .iter()
        .find(|claim| claim.id == "hardening:confined/atomos-scand.service")
        .expect("measured");
    assert_eq!(
        measured.check,
        Check::CommandSucceeds {
            argv: [
                "systemd-analyze",
                "security",
                &format!("--threshold={}", atomos_config::expectations::SCAN_EXPOSURE),
                "atomos-scand.service",
            ]
            .map(str::to_owned)
            .to_vec()
        }
    );
    assert!(
        !desktop
            .iter()
            .any(|claim| claim.id == "hardening:running/atomos-scand.service"),
        "started by its socket, and not at boot"
    );
    // Its socket active, and listening at its path as a stream: two claims,
    // each one property, and no shell (Technique: partition, the two
    // properties; Oracle: specification, systemctl show's lines).
    let claim = |id: &str| {
        desktop
            .iter()
            .find(|claim| claim.id == id)
            .unwrap_or_else(|| panic!("{id} claimed"))
    };
    let listening = claim("hardening:listening/atomos-scand.socket");
    assert_eq!(
        listening.check,
        Check::CommandOutputContains {
            argv: [
                "systemctl",
                "show",
                "--property=ActiveState",
                "atomos-scand.socket"
            ]
            .map(str::to_owned)
            .to_vec(),
            needle: "ActiveState=active".to_owned(),
        }
    );
    assert_eq!(
        listening.breaker,
        Breaker::Commands {
            breaks: "systemctl stop 'atomos-scand.socket'".to_owned(),
            mends: "systemctl start 'atomos-scand.socket'".to_owned(),
        }
    );
    let at = claim("hardening:listening_at/atomos-scand.socket");
    assert_eq!(
        at.check,
        Check::CommandOutputContains {
            argv: [
                "systemctl",
                "show",
                "--property=Listen",
                "atomos-scand.socket"
            ]
            .map(str::to_owned)
            .to_vec(),
            needle: "Listen=/run/atomos-scand/org.atomos.Scanner (Stream)".to_owned(),
        }
    );
    let Breaker::Commands { breaks, mends } = &at.breaker else {
        panic!("{:?}", at.breaker);
    };
    assert!(
        breaks.contains(
            "[Socket]\nListenStream=\nListenStream=/run/atomos-scand/org.atomos.Scanner.elsewhere\n"
        ) && breaks.ends_with("systemctl daemon-reload"),
        "{breaks}"
    );
    assert!(mends.ends_with("systemctl daemon-reload"), "{mends}");
    // Neither claim is a shell's.
    for claim in [listening, at] {
        assert!(
            !matches!(&claim.check, Check::CommandSucceeds { argv } if argv.first().is_some_and(|program| program == "sh")),
            "{}",
            claim.id
        );
    }
    // Without a desktop, no scan service: neither claim.
    let bare = claims("");
    assert!(
        !bare.iter().any(|claim| claim.id.contains("atomos-scand")),
        "{:?}",
        bare.iter().map(|claim| &claim.id).collect::<Vec<_>>()
    );
}
