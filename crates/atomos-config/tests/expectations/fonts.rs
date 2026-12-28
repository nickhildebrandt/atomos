// SPDX-License-Identifier: Apache-2.0

//! A project's own fonts, claimed on the running machine
//! (D-20261227-1526-29): each laid as the project's file holds it, and
//! named by fontconfig among the machine's fonts.

use atomos_config::expectations::{Breaker, Check, Level};
use atomos_test_world::answer::Outcome;

use super::common::claims::{claim, claims};

/// Verifies: REQ-IMAGE-362. Technique: partition. Oracle: specification.
#[test]
fn each_font_is_claimed_laid_as_its_file_and_found_by_fontconfig() {
    let source = "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  \
                  users: [ada]\n  fonts:\n    - file: fonts/Acme-Regular.otf\n      licence: \
                  OFL-1.1\n      embedding: installable\n    - file: Acme-Bold.otf\n      \
                  licence: OFL-1.1\n      embedding: editable\n";
    let derived = claims(source);
    for (name, file, line) in [
        ("Acme-Regular.otf", "fonts/Acme-Regular.otf", 8),
        ("Acme-Bold.otf", "Acme-Bold.otf", 11),
    ] {
        let path = format!("/usr/share/fonts/project/{name}");
        let laid = claim(&derived, &format!("desktop:font/{name}"));
        assert_eq!(
            laid.check,
            Check::FileMatchesSource {
                path: path.clone(),
                source: file.to_owned(),
            }
        );
        assert_eq!(laid.breaker, Breaker::OfItsKind);
        assert_eq!(laid.level, Level::One);
        assert_eq!(laid.origin.field(), "desktop.fonts.file");
        assert_eq!(laid.origin.line(), Some(line), "{name}");

        let found = claim(&derived, &format!("desktop:font_found/{name}"));
        assert_eq!(
            found.check,
            Check::CommandOutputContains {
                argv: vec!["fc-list".to_owned(), "--format=%{file}\\n".to_owned()],
                needle: format!("{path}\n"),
            }
        );
        assert_eq!(found.level, Level::Three);
        assert_eq!(
            found.breaker,
            Breaker::Commands {
                breaks: "mount -t tmpfs -o mode=0755 atomos-broken-project-fonts \
                         /usr/share/fonts/project"
                    .to_owned(),
                mends: "umount /usr/share/fonts/project".to_owned(),
                outcome: Outcome::Otherwise,
            }
        );
        assert_eq!(found.origin.field(), "desktop.fonts.file");
    }
}

/// Verifies: REQ-IMAGE-362. Technique: partition. Oracle: specification.
#[test]
fn a_kiosk_s_fonts_are_its_own_claims_and_a_machine_without_fonts_has_none() {
    let derived = claims(
        "users:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n  url: \
         https://example.com/\n  fonts:\n    - file: Sign.ttf\n      licence: \
         LicenseRef-Sign-EULA\n      embedding: restricted\n",
    );
    for id in ["kiosk:font/Sign.ttf", "kiosk:font_found/Sign.ttf"] {
        assert_eq!(
            claim(&derived, id).origin.field(),
            "kiosk.fonts.file",
            "{id}"
        );
    }
    let without = claims(
        "users:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n  url: https://example.com/\n",
    );
    assert!(
        !without
            .iter()
            .any(|claim| claim.id.contains(":font/") || claim.id.contains(":font_found/")),
        "a kiosk with no font of the project's claims none"
    );
}
