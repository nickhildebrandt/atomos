// SPDX-License-Identifier: Apache-2.0

//! Each service as the audit reads it, its drop-ins over it: who it runs
//! as and the programs it starts.

use atomos_engine::audit;

use super::{SHIPPED, WRITTEN, unit_files, what_is_left_behind};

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

/// Verifies: a unit that says `DynamicUser=yes` runs as the account of the
/// name systemd gives it -- its `User=`, or the unit's own name -- where the
/// image's `/etc/passwd` defines one, so it is no user of the moment and may
/// write beside its own directories; where the image defines none it is one,
/// and refused as before. Technique: partition (by `User=`, by the unit's
/// name, either undefined; root by name). Oracle: systemd.exec(5),
/// `DynamicUser=`: "If a statically allocated user or group of the
/// configured name already exists, it is used and no dynamic user/group is
/// allocated".
#[test]
fn a_unit_run_as_an_account_the_image_defines_is_no_user_of_the_moment() {
    let passwd = "root:x:0:0:root:/root:/bin/bash\n\
                  ada:x:36398:36398:ada:/home/ada:/bin/bash\n\
                  site:x:120:120::/nonexistent:/usr/sbin/nologin\n";
    let named = format!("{WRITTEN}/overview.service");
    let by_name = format!("{WRITTEN}/site.service");
    let rooted = format!("{WRITTEN}/rooted.service");
    let named_unit = "[Service]\nUser=ada\nDynamicUser=yes\nStateDirectory=kept\n\
                      BindPaths=/run/user/36398:/run/kept\nExecStart=/usr/bin/overview\n";
    let by_name_unit = "[Service]\nDynamicUser=yes\nReadWritePaths=/srv\nExecStart=/usr/bin/site\n";
    let rooted_unit = "[Service]\nUser=root\nDynamicUser=yes\nExecStart=/usr/bin/rooted\n";
    let defined = [
        ("/etc/passwd", passwd),
        (named.as_str(), named_unit),
        (by_name.as_str(), by_name_unit),
    ];
    assert_eq!(what_is_left_behind(&defined), None);
    let read: Vec<(String, bool, bool)> = audit::services_read(&unit_files(
        &[defined.as_slice(), &[(&rooted, rooted_unit)]].concat(),
    ))
    .into_iter()
    .map(|service| (service.name, service.as_root, service.of_the_moment))
    .collect();
    assert_eq!(
        read,
        [
            ("overview.service".to_owned(), false, false),
            ("rooted.service".to_owned(), true, false),
            ("site.service".to_owned(), false, false),
        ]
    );
    // The breaker: the same units where the image defines neither account
    // run as users of the moment, and each is refused.
    let undefined = "root:x:0:0:root:/root:/bin/bash\n";
    assert_eq!(
        what_is_left_behind(&[("/etc/passwd", undefined), (&named, named_unit)]),
        Some((
            named.clone(),
            "may write /run/user/36398, beside its own directories".to_owned()
        ))
    );
    assert_eq!(
        what_is_left_behind(&[("/etc/passwd", undefined), (&by_name, by_name_unit)])
            .map(|(unit, _)| unit),
        Some(by_name)
    );
}
