// SPDX-License-Identifier: Apache-2.0

//! A command a drop-in empties (systemd.service(5), "Command lines"): the
//! image starts what it has, and only what systemd would start, so a
//! package's command a module's drop-in clears is never asked of the unit.

use atomos_engine::audit;
use atomos_modulekit::rootfs::{Entry, Rootfs};

use super::starting;

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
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
    let packaged = |drop_in: Option<&str>| {
        let mut tree = starting(&[]);
        tree.put(
            "/etc/systemd/system/multi-user.target.wants",
            Entry::directory(0o755),
        )
        .expect("made");
        let mut laid = vec![
            (
                "usr/lib/systemd/system/smartmontools.service".to_owned(),
                Entry::file(unit, 0o644),
            ),
            (
                "etc/systemd/system/multi-user.target.wants/smartmontools.service".to_owned(),
                Entry::symlink("/usr/lib/systemd/system/smartmontools.service"),
            ),
        ];
        if let Some(drop_in) = drop_in {
            laid.push((
                "etc/systemd/system/smartmontools.service.d/90-atomos.conf".to_owned(),
                Entry::file(drop_in, 0o644),
            ));
        }
        tree.undergo(&[], laid).expect("laid as a package lays it");
        tree
    };
    assert_eq!(
        refused(&packaged(None)),
        Some((
            "/usr/lib/systemd/system/smartmontools.service".to_owned(),
            "/bin/kill".to_owned()
        ))
    );
    assert_eq!(refused(&packaged(Some(emptied))), None);
}
