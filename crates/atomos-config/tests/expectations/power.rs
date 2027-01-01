// SPDX-License-Identifier: Apache-2.0

//! The power service: claimed on every machine, whatever its image
//! (decision 0202, roadmap M12.104), and claimed alike on each; and
//! Ctrl-Alt-Del, which ends no machine's run (D-20261229-2358-3).

use atomos_config::expectations::{
    Breaker, Check, Expectation, Level, Origin, POWER_SOCKET, POWER_UNIT, under_its_ceiling,
};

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
            outcome: atomos_test_world::answer::Outcome::Otherwise,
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
            under_its_ceiling(POWER_UNIT),
            "{image}: the one ceiling"
        );
        claim(image, claims, &format!("hardening:running/{POWER_UNIT}"));
    }
}

/// Verifies: REQ-POWER-25. Technique: partition. Oracle: specification.
///
/// No key on a console ends the machine's run (D-20261229-2358-3), held on
/// the running machine by three claims of every image: the restart
/// Ctrl-Alt-Del starts masked, and a burst of it doing nothing -- the
/// manager's file, and what the manager holds, read from it. The classes:
/// the file as the machine has it, the manager's own value, the unit's
/// mask; each with its breaker. The specification: systemd-system.conf(5)'s
/// `CtrlAltDelBurstAction=` (`none`, where systemd's own default is
/// `reboot-force`), read from `system.conf.d` again at a reload, and
/// systemctl(1)'s `LoadState=masked`.
#[test]
fn every_image_claims_ctrl_alt_del_starts_nothing_and_a_breaker_for_each() {
    use atomos_config::expectations::{
        CTRL_ALT_DEL_MANAGER, CTRL_ALT_DEL_MANAGER_SAYS, MASKED_UNITS,
    };
    use atomos_test_world::answer::Outcome;

    use super::common::claims::claim as claimed;
    assert_eq!(
        CTRL_ALT_DEL_MANAGER,
        "/etc/systemd/system.conf.d/90-atomos-ctrl-alt-del.conf"
    );
    assert_eq!(
        CTRL_ALT_DEL_MANAGER_SAYS,
        "[Manager]\nCtrlAltDelBurstAction=none\n"
    );
    let asked = claims("");
    let file = claimed(&asked, "hardening:consoles/ctrl-alt-del-file");
    assert_eq!(
        file.check,
        Check::FileContains {
            path: CTRL_ALT_DEL_MANAGER.to_owned(),
            needle: CTRL_ALT_DEL_MANAGER_SAYS.to_owned(),
        }
    );
    assert_eq!(
        (file.breaker.clone(), file.level),
        (Breaker::OfItsKind, Level::One)
    );
    let held = claimed(&asked, "hardening:consoles/ctrl-alt-del-burst");
    assert_eq!(
        held.check,
        Check::CommandOutputContains {
            argv: ["systemctl", "show", "--property=CtrlAltDelBurstAction"]
                .map(str::to_owned)
                .to_vec(),
            needle: "CtrlAltDelBurstAction=none".to_owned(),
        }
    );
    assert_eq!(held.level, Level::Three);
    assert_eq!(
        held.breaker,
        Breaker::Commands {
            breaks: format!(
                "mv {CTRL_ALT_DEL_MANAGER} /run/atomos-broken-ctrl-alt-del && systemctl \
                 daemon-reload"
            ),
            mends: format!(
                "mv /run/atomos-broken-ctrl-alt-del {CTRL_ALT_DEL_MANAGER} && systemctl \
                 daemon-reload"
            ),
            outcome: Outcome::Otherwise,
        }
    );
    let masked = claimed(&asked, "hardening:unit_masked/ctrl-alt-del.target");
    assert_eq!(
        masked.check,
        Check::CommandOutputContains {
            argv: [
                "systemctl",
                "show",
                "--property=LoadState",
                "ctrl-alt-del.target"
            ]
            .map(str::to_owned)
            .to_vec(),
            needle: "LoadState=masked".to_owned(),
        }
    );
    assert_eq!(
        masked.breaker,
        Breaker::Commands {
            breaks: "systemctl unmask --quiet 'ctrl-alt-del.target'".to_owned(),
            mends: "systemctl mask --quiet 'ctrl-alt-del.target'".to_owned(),
            outcome: Outcome::Otherwise,
        }
    );
    assert!(
        MASKED_UNITS
            .iter()
            .any(|(unit, why)| *unit == "ctrl-alt-del.target" && why.contains("D-20261229-2358-3"))
    );
}
