// SPDX-License-Identifier: GPL-3.0-or-later

//! The units the Console and its host service hold each other to (R22.35):
//! the one named, not transient, its file and every drop-in the image's,
//! of the person's own manager; the Console by the proof of an installed
//! app.

use atomos_console_model::unit::{self, Refusal};
use atomos_peer::unit::Placement;
use atomos_systemd_client::unit::{
    ActiveState, LoadState, Manager, NotGranted, NotInstalled, Unit,
};

/// The Console's own unit, as systemd's convention names an app's unit
/// (`app-<AppID>.service`) and the host service hands it.
const CONSOLE: &str = "app-de.ts13.atomos.Console.service";

/// The unit `id` as the image installs it, read from `fragment`.
fn installed(id: &str, fragment: &str) -> Unit {
    Unit {
        id: id.to_owned(),
        load_state: LoadState::Loaded,
        active_state: ActiveState::Active,
        sub_state: "running".to_owned(),
        transient: false,
        fragment: fragment.to_owned(),
        drop_ins: vec!["/usr/lib/systemd/user/service.d/10-timeout-abort.conf".to_owned()],
    }
}

fn host() -> Unit {
    installed(
        unit::HOST,
        "/usr/lib/systemd/user/atomos-console-host.service",
    )
}

fn console() -> Unit {
    installed(
        CONSOLE,
        "/usr/lib/systemd/user/app-de.ts13.atomos.Console.service",
    )
}

/// A process placed in `unit`, in `slice` of the person's manager.
fn placed(slice: &str, unit: &str) -> Placement {
    Placement {
        slices: vec![slice.to_owned()],
        unit: unit.to_owned(),
    }
}

#[test]
fn the_image_s_units_are_admitted_each_by_its_name() {
    assert_eq!(
        unit::host(&host()).map(|installed| installed.id().to_owned()),
        Ok(unit::HOST.to_owned())
    );
    assert_eq!(
        unit::console(&placed("app.slice", CONSOLE), &console())
            .map(|app| (app.app().to_string(), app.unit().id().to_owned())),
        Ok((unit::CONSOLE_ID.to_owned(), CONSOLE.to_owned()))
    );
    assert_eq!(
        unit::host(&console()),
        Err(Refusal::Other {
            found: "app-de.ts13.atomos.Console.service".to_owned(),
            expected: "the Console's host service",
        })
    );
    // Units in the apps' slice bearing the Console's name that are not its
    // own -- an instance of a template named so, which a person's own unit
    // file could make, a launcher's, a scope -- and names of no app: no
    // claim at all.
    for id in [
        "atomos-console-host.service.d",
        "app-de.ts13.atomos.Console@1.service",
        "app-atomos-de.ts13.atomos.Console@1.service",
        "app-de.ts13.atomos.Console-1.scope",
        "app-de.ts13.atomos.Console.service.d",
        "x.service",
    ] {
        let mut other = console();
        other.id = id.to_owned();
        assert!(
            matches!(
                unit::console(&placed("app.slice", id), &other),
                Err(Refusal::Unclaimed(_))
            ),
            "{id}"
        );
    }
    // Another app's own unit, and a unit of the session that is no app's:
    // claims of no Console.
    for (slice, id) in [
        ("app.slice", "app-de.ts13.atomos.Calculator.service"),
        ("session.slice", "x.service"),
    ] {
        let mut other = console();
        other.id = id.to_owned();
        assert_eq!(
            unit::console(&placed(slice, id), &other),
            Err(Refusal::Other {
                found: id.to_owned(),
                expected: "the Console's app unit",
            }),
            "{id}"
        );
    }
}

/// Verifies: R22.35, decision 0274. Technique: partition -- the
/// Console's claim, its unit described as made at run time, read from the
/// person's home, with a drop-in of the person's, gone in between, read
/// from the system manager's directory, and a description of another unit.
/// Oracle: specification -- the one proof of an installed app
/// (`atomos_systemd_client::unit::Unit::granted`), whose refusal the
/// Console's says.
#[test]
fn the_console_s_claim_is_granted_only_as_the_image_installed_its_unit() {
    let console_id: atomos_peer::unit::AppId = unit::CONSOLE_ID.parse().expect("an app's ID");
    let refused = |described: Unit, why: NotInstalled| {
        assert_eq!(
            unit::console(&placed("app.slice", CONSOLE), &described),
            Err(Refusal::NotGranted(NotGranted::NotInstalled {
                app: console_id.clone(),
                source: why,
            })),
            "{described:?}"
        );
    };
    refused(
        Unit {
            transient: true,
            ..console()
        },
        NotInstalled::Transient {
            unit: CONSOLE.to_owned(),
        },
    );
    let home = format!("/home/a/.config/systemd/user/{CONSOLE}");
    refused(
        Unit {
            fragment: home.clone(),
            ..console()
        },
        NotInstalled::Outside {
            unit: CONSOLE.to_owned(),
            path: home.clone(),
        },
    );
    let drop_in = format!("{home}.d/override.conf");
    refused(
        Unit {
            drop_ins: vec![drop_in.clone()],
            ..console()
        },
        NotInstalled::Outside {
            unit: CONSOLE.to_owned(),
            path: drop_in,
        },
    );
    refused(
        Unit {
            load_state: LoadState::NotFound,
            fragment: String::new(),
            drop_ins: Vec::new(),
            ..console()
        },
        NotInstalled::NotLoaded {
            unit: CONSOLE.to_owned(),
            state: LoadState::NotFound,
        },
    );
    assert_eq!(
        unit::console(
            &placed("app.slice", CONSOLE),
            &Unit {
                fragment: format!("/usr/lib/systemd/system/{CONSOLE}"),
                drop_ins: Vec::new(),
                ..console()
            }
        ),
        Err(Refusal::NotGranted(NotGranted::Manager {
            app: console_id.clone(),
            manager: Manager::System,
        }))
    );
    assert_eq!(
        unit::console(&placed("app.slice", CONSOLE), &host()),
        Err(Refusal::NotGranted(NotGranted::Described {
            app: console_id,
            unit: CONSOLE.to_owned(),
            described: unit::HOST.to_owned(),
        }))
    );
    assert_eq!(
        atomos_error::said(
            &unit::console(
                &placed("app.slice", CONSOLE),
                &Unit {
                    transient: true,
                    ..console()
                }
            )
            .expect_err("refused")
        ),
        "the app de.ts13.atomos.Console's own unit by its name is not as the image installed \
         it: the unit app-de.ts13.atomos.Console.service is transient: made at run time, not \
         installed"
    );
}

/// Verifies: R22.35. Technique: partition -- transient, a file of the
/// person's or of none, a unit gone in between, a drop-in of the person's
/// (a scope's and an instance's names are refused by name above). Oracle: specification
/// -- the one judgement of a unit the image installed, whose refusal the
/// Console's says under its own.
#[test]
fn a_unit_the_person_could_have_made_or_changed_is_refused() {
    let refused = |unit: Unit, why: NotInstalled| {
        assert_eq!(
            unit::host(&unit),
            Err(Refusal::NotInstalled(why)),
            "{unit:?}"
        );
    };
    refused(
        Unit {
            transient: true,
            ..host()
        },
        NotInstalled::Transient {
            unit: unit::HOST.to_owned(),
        },
    );
    for fragment in [
        "/home/a/.config/systemd/user/atomos-console-host.service",
        "/run/user/1000/systemd/transient/atomos-console-host.service",
        "",
    ] {
        refused(
            Unit {
                fragment: fragment.to_owned(),
                ..host()
            },
            NotInstalled::Outside {
                unit: unit::HOST.to_owned(),
                path: fragment.to_owned(),
            },
        );
    }
    // A unit gone in between: described as not found, of no file.
    refused(
        Unit {
            load_state: LoadState::NotFound,
            active_state: ActiveState::Inactive,
            fragment: String::new(),
            drop_ins: Vec::new(),
            ..host()
        },
        NotInstalled::NotLoaded {
            unit: unit::HOST.to_owned(),
            state: LoadState::NotFound,
        },
    );
    // A drop-in of the person's can set another ExecStart= on the image's
    // own unit file.
    let drop_in = "/home/a/.config/systemd/user/atomos-console-host.service.d/override.conf";
    let mut changed = host();
    changed.drop_ins.push(drop_in.to_owned());
    refused(
        changed,
        NotInstalled::Outside {
            unit: unit::HOST.to_owned(),
            path: drop_in.to_owned(),
        },
    );
    assert_eq!(
        atomos_error::said(&Refusal::NotInstalled(NotInstalled::Transient {
            unit: unit::HOST.to_owned(),
        })),
        "the unit is not the one the image installed: the unit atomos-console-host.service is \
         transient: made at run time, not installed"
    );
    assert_eq!(
        unit::console(&placed("session.slice", ""), &installed("", ""))
            .map_err(|refusal| refusal.to_string()),
        Err("the unit \"\" is not the Console's app unit".to_owned())
    );
    // The host's name read from the system manager's directory: no unit of
    // the person's own manager, which the Console asked.
    assert_eq!(
        unit::host(&Unit {
            fragment: "/usr/lib/systemd/system/atomos-console-host.service".to_owned(),
            drop_ins: Vec::new(),
            ..host()
        }),
        Err(Refusal::Manager {
            unit: unit::HOST.to_owned(),
            manager: Manager::System,
        })
    );
    assert_eq!(
        Refusal::Manager {
            unit: unit::HOST.to_owned(),
            manager: Manager::System,
        }
        .to_string(),
        "the unit atomos-console-host.service is installed as the system manager's, not the \
         person's own"
    );
}
