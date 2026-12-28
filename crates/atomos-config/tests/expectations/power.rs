// SPDX-License-Identifier: Apache-2.0

//! The power service: claimed on every machine, whatever its image
//! (decision 0202, roadmap M12.104), and claimed alike on each.

use atomos_config::expectations::{
    Breaker, Check, Expectation, Level, Origin, POWER_EXPOSURE, POWER_SOCKET, POWER_UNIT,
};
use atomos_test_world::answer::Outcome;

use super::common::claims::{claims, claims_on};
use super::{COHERENT, HOME};

/// A kiosk run by `kiosk`, showing a page.
const KIOSK: &str = "users:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n  url: \
                     \"https://example.com/lobby\"\n";

/// Ada at a desktop.
const DESKTOP: &str = "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  \
                       users: [ada]\n";

/// The claims of each image the power service is claimed on, by name: a
/// machine of no declaration, a kiosk, a desktop and a router.
fn every_image() -> [(&'static str, Vec<Expectation>); 4] {
    [
        ("no declaration", claims("")),
        ("a kiosk", claims(KIOSK)),
        ("a desktop", claims(DESKTOP)),
        ("a router", claims_on(HOME, COHERENT)),
    ]
}

/// The claim of `image`'s `claims` whose id is `id`.
fn claim<'a>(image: &str, claims: &'a [Expectation], id: &str) -> &'a Expectation {
    claims
        .iter()
        .find(|expectation| expectation.id == id)
        .unwrap_or_else(|| panic!("{image}: no claim {id}"))
}

#[test]
fn a_machine_of_no_declaration_claims_its_power_service_answers_on_its_socket() {
    // Equivalence class of the machine that declares nothing: the claim is
    // the default's, asked by systemd's own client on the socket systemd
    // holds, its answer the state's profile -- whatever the hardware's
    // state is -- and broken by the socket and the service stopped.
    let claims = claims("");
    let answers = claim("no declaration", &claims, "power:answers");
    assert_eq!(answers.level, Level::Three);
    assert_eq!(answers.origin, Origin::defaulted("power"));
    assert_eq!(
        answers.check,
        Check::CommandOutputContains {
            argv: [
                "varlinkctl",
                "call",
                POWER_SOCKET,
                "de.ts13.atomos.Power.GetState",
                "{}",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
            needle: "\"profile\"".to_owned(),
        }
    );
    assert_eq!(
        answers.breaker,
        Breaker::Commands {
            breaks: "systemctl stop atomos-power.socket atomos-power.service".to_owned(),
            mends: "systemctl start atomos-power.socket atomos-power.service".to_owned(),
            outcome: Outcome::Otherwise,
        }
    );
}

#[test]
fn every_image_claims_the_same_power_service_held_under_its_ceiling_and_running() {
    // Q-631: power is managed by what the hardware has, never by the
    // machine's role, so each image claims the one service alike -- its
    // answer, its unit under the ceiling the baseline audit measured, and
    // the unit running.
    let images = every_image();
    let (_, bare) = &images[0];
    let answers = claim("no declaration", bare, "power:answers");
    for (image, claims) in &images {
        assert_eq!(claim(image, claims, "power:answers"), answers, "{image}");
        let confined = claim(image, claims, &format!("hardening:confined/{POWER_UNIT}"));
        assert_eq!(
            confined.check,
            Check::CommandSucceeds {
                argv: vec![
                    "systemd-analyze".to_owned(),
                    "security".to_owned(),
                    format!("--threshold={POWER_EXPOSURE}"),
                    POWER_UNIT.to_owned(),
                ],
            },
            "{image}: the one ceiling"
        );
        claim(image, claims, &format!("hardening:running/{POWER_UNIT}"));
    }
}
