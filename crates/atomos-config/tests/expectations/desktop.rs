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

#[test]
fn a_desktop_s_machine_claims_it_has_no_kiosk_login_and_breaks_it_by_laying_one() {
    // The owner, 2026-12-22: a machine with a session for people never
    // carries the kiosk's autologin. systemd knows no such unit there.
    let claim = claims(&a_desktop_with(""))
        .into_iter()
        .find(|expectation| expectation.id == "desktop:no-kiosk")
        .unwrap_or_else(|| panic!("no claim that the kiosk's login is not there"));
    let Check::CommandOutputContains { argv, needle } = claim.check else {
        panic!("a command's output: {:?}", claim.check);
    };
    assert_eq!(
        argv,
        [
            "systemctl",
            "show",
            "--property=LoadState",
            "atomos-kiosk.service"
        ]
    );
    assert_eq!(needle, "LoadState=not-found");
    let Breaker::Commands { breaks, mends } = claim.breaker else {
        panic!("a breaker of commands: {:?}", claim.breaker);
    };
    assert_eq!(
        breaks,
        "printf '[Service]\\nExecStart=/bin/true\\n' > \
         /run/systemd/system/atomos-kiosk.service && systemctl daemon-reload"
    );
    assert_eq!(
        mends,
        "rm /run/systemd/system/atomos-kiosk.service && systemctl daemon-reload"
    );
}

/// Verifies: R18.4, R18.9. Technique: partition. Oracle: specification.
#[test]
fn a_desktop_s_machine_claims_the_person_s_devices_by_the_rules_it_writes() {
    // Held to what the rules must say, not to the function that writes
    // them (udev(7)): `uaccess` on the kernel's virtual machines and on a
    // USB serial adapter of either kind, in a file read before
    // 73-seat-late.rules turns the tag into the seat person's access. A
    // machine without a session claims none (above, by the namespace).
    let claim = claims(&a_desktop_with(""))
        .into_iter()
        .find(|expectation| expectation.id == "desktop:person_devices")
        .expect("the person's devices are claimed");
    let Check::FileEquals { path, content } = &claim.check else {
        panic!("a file claim: {:?}", claim.check);
    };
    assert_eq!(path, "/etc/udev/rules.d/70-atomos-person-devices.rules");
    let rules: Vec<&str> = content
        .lines()
        .filter(|line| !line.starts_with('#'))
        .collect();
    assert_eq!(
        rules,
        [
            "KERNEL==\"kvm\", TAG+=\"uaccess\"",
            "SUBSYSTEM==\"tty\", KERNEL==\"ttyUSB[0-9]*|ttyACM[0-9]*\", TAG+=\"uaccess\"",
        ]
    );
    assert_eq!(claim.breaker, Breaker::OfItsKind);
}
