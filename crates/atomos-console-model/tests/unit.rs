// SPDX-License-Identifier: GPL-3.0-or-later

//! The units the Console and its host service hold each other to (R22.35):
//! the one named, not transient, its file and every drop-in the image's.

use atomos_console_model::unit::{self, Refusal};
use atomos_systemd_client::unit::{ActiveState, LoadState, Unit};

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

#[test]
fn the_image_s_units_are_admitted_each_by_its_name() {
    assert_eq!(unit::host(&host()), Ok(()));
    assert_eq!(unit::console(&console(), CONSOLE), Ok(()));
    assert_eq!(
        unit::host(&console()),
        Err(Refusal::Other {
            found: "app-de.ts13.atomos.Console.service".to_owned(),
            expected: "the Console's host service",
        })
    );
    for id in [
        "atomos-console-host.service.d",
        // An instance of a template named so, which a person's own unit
        // file could make, and a scope of the same name.
        "app-de.ts13.atomos.Console@1.service",
        "app-atomos-de.ts13.atomos.Console@1.service",
        "app-de.ts13.atomos.Console.scope",
        "app-de.ts13.atomos.Console.service.d",
        "app-de.ts13.atomos.Calculator.service",
        "x.service",
    ] {
        let mut other = console();
        other.id = id.to_owned();
        assert!(
            matches!(unit::console(&other, CONSOLE), Err(Refusal::Other { .. })),
            "{id}"
        );
    }
}

#[test]
fn a_unit_the_person_could_have_made_or_changed_is_refused() {
    let refused = |unit: Unit| {
        assert_eq!(
            unit::host(&unit),
            Err(Refusal::NotInstalled(unit::HOST.to_owned())),
            "{unit:?}"
        );
    };
    refused(Unit {
        transient: true,
        ..host()
    });
    for fragment in [
        "/home/a/.config/systemd/user/atomos-console-host.service",
        "/run/user/1000/systemd/transient/atomos-console-host.service",
        "/usr/../home/a/atomos-console-host.service",
        "/usr/./lib/atomos-console-host.service",
        "/usr//lib/atomos-console-host.service",
        "/usr/",
        "usr/lib/systemd/user/atomos-console-host.service",
        "",
    ] {
        refused(Unit {
            fragment: fragment.to_owned(),
            ..host()
        });
    }
    // A drop-in of the person's can set another ExecStart= on the image's
    // own unit file.
    let mut changed = host();
    changed.drop_ins.push(
        "/home/a/.config/systemd/user/atomos-console-host.service.d/override.conf".to_owned(),
    );
    refused(changed);
    assert_eq!(
        Refusal::NotInstalled(unit::HOST.to_owned()).to_string(),
        "the unit \"atomos-console-host.service\" is not the one the image installed"
    );
    assert_eq!(
        unit::console(&installed("", ""), CONSOLE).map_err(|refusal| refusal.to_string()),
        Err("the unit \"\" is not the Console's app unit".to_owned())
    );
}
