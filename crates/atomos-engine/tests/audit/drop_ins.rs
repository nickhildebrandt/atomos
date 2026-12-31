// SPDX-License-Identifier: Apache-2.0

//! A command a drop-in empties (systemd.service(5), "Command lines"): the
//! image starts what it has, and only what systemd would start, so a
//! package's command a module's drop-in clears is never asked of the unit.

use atomos_engine::audit;
use atomos_modulekit::rootfs::Rootfs;

use super::{packaged, starting};

#[test]
fn a_command_a_drop_in_empties_is_not_asked_of_the_unit_and_what_it_sets_after_is() {
    // Requirement: the image starts what it has -- and only what systemd
    // would start: a package's reload a module's drop-in clears is never
    // run, as smartmontools' `ExecReload=/bin/kill` in an image without
    // procps. Technique: decision table over the drop-in -- none, one that
    // empties the command, one that empties it and names another -- for a
    // unit written for the machine and a package's the machine enables.
    let refused = |tree: &Rootfs| match audit::fit_to_ship(tree) {
        Err(audit::Carries::Unstartable { unit, program, .. }) => Some((unit, program)),
        Ok(()) => None,
        Err(other) => panic!("refused for something else: {}", atomos_error::said(&other)),
    };
    let unit = "[Service]\nExecStart=/usr/bin/worker\nExecReload=/bin/kill -HUP $MAINPID\n";
    assert_eq!(
        refused(&starting(&[("smartd.service", unit)])),
        Some((
            "/etc/systemd/system/smartd.service".to_owned(),
            "/bin/kill".to_owned()
        ))
    );
    let emptied = "[Service]\nExecReload=\n";
    assert_eq!(
        refused(&starting(&[
            ("smartd.service", unit),
            ("smartd.service.d/90-atomos.conf", emptied)
        ])),
        None
    );
    // What a drop-in directory holds that is no drop-in -- a file not
    // named `.conf`, a directory named as one, and a file in it -- empties
    // nothing (systemd.unit(5), "Description").
    assert_eq!(
        refused(&starting(&[
            ("smartd.service", unit),
            ("smartd.service.d/90-atomos.conf.off", emptied),
            ("smartd.service.d/90-atomos.conf/10-in.conf", emptied)
        ])),
        Some((
            "/etc/systemd/system/smartd.service".to_owned(),
            "/bin/kill".to_owned()
        ))
    );
    assert_eq!(
        refused(&starting(&[
            ("smartd.service", unit),
            (
                "smartd.service.d/90-atomos.conf",
                "[Service]\nExecReload=\nExecReload=/usr/bin/gone\n"
            )
        ])),
        Some((
            "/etc/systemd/system/smartd.service.d/90-atomos.conf".to_owned(),
            "/usr/bin/gone".to_owned()
        ))
    );
    // A package's unit the machine enables, and the drop-in written for it.
    let enabled = |drop_in: Option<&str>| packaged("smartmontools.service", unit, drop_in);
    assert_eq!(
        refused(&enabled(None)),
        Some((
            "/usr/lib/systemd/system/smartmontools.service".to_owned(),
            "/bin/kill".to_owned()
        ))
    );
    assert_eq!(refused(&enabled(Some(emptied))), None);
}
