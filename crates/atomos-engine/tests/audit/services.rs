// SPDX-License-Identifier: Apache-2.0

//! Each service as the audit reads it, its drop-ins over it: who it runs
//! as and the programs it starts.

use atomos_engine::audit;

use super::{SHIPPED, WRITTEN, unit_files};

/// Verifies: REQ-IMAGE-7. Technique: partition. Oracle: specification
/// (systemd.service(5): an empty `ExecStart=` drops the commands before
/// it; systemd.exec(5): no `User=` runs as root, `DynamicUser=yes` as a
/// user of the moment).
///
/// Each service as the audit reads it, its drop-ins over it, as the
/// differential holds it to `systemd --test`: a package's service of
/// root's whose drop-in starts another program, a unit of the machine's
/// own run as a user of the moment, and one whose command systemd does
/// not read as written (a quote left open), which names no program.
#[test]
fn the_audit_reads_each_service_s_identity_and_programs_with_its_drop_ins() {
    let read = audit::services_read(&unit_files(&[
        (
            &format!("{SHIPPED}/thing.service"),
            "[Service]\nExecStart=/usr/bin/thing --old\n",
        ),
        (
            &format!("{WRITTEN}/thing.service.d/a.conf"),
            "[Service]\nExecStart=\nExecStart=-/usr/bin/thing --new\n",
        ),
        (
            &format!("{WRITTEN}/site.service"),
            "[Service]\nDynamicUser=yes\nExecStart=/usr/lib/site/serve\n",
        ),
        (
            &format!("{WRITTEN}/open.service"),
            "[Service]\nUser=open\nExecStart=\"/usr/bin/open\n",
        ),
    ]));
    let read: Vec<(String, bool, bool, Vec<String>)> = read
        .into_iter()
        .map(|service| {
            (
                service.name,
                service.as_root,
                service.of_the_moment,
                service.programs,
            )
        })
        .collect();
    assert_eq!(
        read,
        [
            ("open.service".to_owned(), false, false, Vec::new()),
            (
                "site.service".to_owned(),
                false,
                true,
                vec!["/usr/lib/site/serve".to_owned()]
            ),
            (
                "thing.service".to_owned(),
                true,
                false,
                vec!["/usr/bin/thing".to_owned()]
            ),
        ]
    );
}
