// SPDX-License-Identifier: Apache-2.0

//! What sets a persistent place again at every start, refused or said by
//! the audit: a package's line of tmpfiles.d on a state place, systemd's own
//! lines, a line of the machine's masking a package's, a person's own lines
//! and a service's command that changes a persistent place (REQ-PERM-279).

use atomos_engine::audit;
use atomos_modulekit::rootfs::{Entry, Owner, Rootfs};

/// A tree with `files`, each at its key with its text, every directory
/// above them made.
fn tree_of(files: &[(&str, &str)]) -> Rootfs {
    let mut entries = std::collections::BTreeMap::new();
    for (path, contents) in files {
        let mut above = String::new();
        for component in path
            .split('/')
            .collect::<Vec<_>>()
            .split_last()
            .map_or(&[][..], |(_, above)| above)
        {
            if !above.is_empty() {
                above.push('/');
            }
            above.push_str(component);
            entries.insert(above.clone(), Entry::directory(0o755));
        }
        entries.insert((*path).to_owned(), Entry::file(*contents, 0o644));
    }
    Rootfs::seeded(entries).expect("a tree the image can hold")
}

/// The tree of `files` with each link of `links`, its path and its target.
fn linked(files: &[(&str, &str)], links: &[(&str, &str)]) -> Rootfs {
    let mut image = tree_of(files);
    for (path, target) in links {
        image.link(path, target).expect("a link the image can hold");
    }
    image
}

/// The persistent places of a pooled machine with Kea's place, the
/// journal's and a dataset at `/srv`.
fn pooled_places() -> Vec<atomos_engine::tmpfiles::reach::Persistent> {
    [
        ("/var/lib/kea", Some("tank/atomos-kea")),
        ("/var/log/journal", Some("tank/atomos-journal")),
        ("/srv", Some("tank/srv")),
        ("/efi", None),
    ]
    .into_iter()
    .map(
        |(path, dataset)| atomos_engine::tmpfiles::reach::Persistent {
            path: path.to_owned(),
            what: format!("the place at {path}"),
            dataset: dataset.map(str::to_owned),
        },
    )
    .collect()
}

/// Verifies: REQ-PERM-279. Technique: breaker -- a package's line on a
/// state place refuses the image, naming the file, the line and the place.
#[test]
fn a_package_s_line_on_a_state_place_refuses_the_image_naming_file_line_and_place() {
    let image = tree_of(&[(
        "usr/lib/tmpfiles.d/kea.conf",
        "# Kea's places\nd /run/kea 0750 _kea _kea -\nd /var/lib/kea 0755 u u -\n",
    )]);
    let Err(carries) =
        audit::nothing_set_again_at_start(&image, &pooled_places(), &audit::Own::default())
    else {
        panic!("a line on a state place is a repair at every start");
    };
    let audit::Carries::SetAgain {
        file, line, place, ..
    } = &carries
    else {
        panic!("{}", atomos_error::said(&carries));
    };
    assert_eq!(
        (file.as_str(), *line, place.as_str()),
        ("/usr/lib/tmpfiles.d/kea.conf", Some(3), "/var/lib/kea")
    );
    let said = atomos_error::said(&carries);
    assert!(said.contains("at line 3"), "{said}");
    assert!(said.contains("RepairDebt"), "{said}");
    assert!(said.contains("D-20261226-1659"), "{said}");
    // The same line on a machine where the place is in memory sets nothing
    // that outlives a start.
    assert_eq!(
        audit::nothing_set_again_at_start(&image, &[], &audit::Own::default()).ok(),
        Some(Vec::new())
    );
}

/// Verifies: REQ-PERM-279. Technique: partition -- the lines systemd
/// itself ships, read as an image of a pooled machine has them: those in
/// memory pass, those on the journal's dataset are the closed list's; an
/// age, `D`, `e` or `R` above a dataset cleans only its own mount and
/// passes, a recursive `Z`, `A`, `T` or `C` above one is a finding, and so
/// is `home.conf`, which the build leaves out and no debt covers.
#[test]
fn systemd_s_own_lines_are_in_memory_or_on_the_closed_list() {
    let systemd = "d /run/user 0755 root root -\n\
                   d$ /run/systemd/seats 0755 root root -\n\
                   Z /run/log/journal/%m ~2750 root systemd-journal - -\n\
                   z /var/log/journal 2755 root systemd-journal - -\n\
                   a+ /var/log/journal/%m - - - - d:group:adm:r-x,group:adm:r-x\n\
                   d /var/lib/systemd 0755 root root -\n\
                   d /var/lib/systemd/coredump 0755 root root 2w\n";
    let image = tree_of(&[
        ("usr/lib/tmpfiles.d/systemd.conf", systemd),
        (
            "usr/lib/tmpfiles.d/journal-nocow.conf",
            "h /var/log/journal - - - - +C\n",
        ),
        ("usr/lib/tmpfiles.d/tmp.conf", "q /tmp 1777 root root 10d\n"),
        ("usr/lib/tmpfiles.d/root.conf", "z / 555 - - -\n"),
    ]);
    assert_eq!(
        audit::nothing_set_again_at_start(&image, &pooled_places(), &audit::Own::default()).ok(),
        Some(Vec::new())
    );
    // An age, D, e and R on /var clean through systemd's dir_cleanup, which
    // skips every other mount: the datasets below are not reached.
    let image = tree_of(&[(
        "usr/lib/tmpfiles.d/var.conf",
        "d /var 0755 - - 30d\nD /var 0755 - - -\ne /var - - - 1d\nR /var/tmp-*\n",
    )]);
    assert_eq!(
        audit::nothing_set_again_at_start(&image, &pooled_places(), &audit::Own::default()).ok(),
        Some(Vec::new())
    );
    // A recursive walk (item_do) or a copy crosses into them.
    for line in [
        "Z /var 0755 root root -\n",
        "A /var - - - - u:x:r\n",
        "T /var - - - - user.x=1\n",
        "C /var - - - - /usr/share/var\n",
    ] {
        let image = tree_of(&[("usr/lib/tmpfiles.d/var.conf", line)]);
        let Err(audit::Carries::SetAgain { place, .. }) =
            audit::nothing_set_again_at_start(&image, &pooled_places(), &audit::Own::default())
        else {
            panic!("{line} crosses into the dataset below");
        };
        assert_eq!(place, "/var/lib/kea", "{line}");
    }
    // home.conf, which the systemd recipe leaves out, has no debt: were a
    // build to ship it, its line on /srv would refuse the image.
    let image = tree_of(&[(
        "usr/lib/tmpfiles.d/home.conf",
        "Q /home 0755 - - -\nq /srv 0755 - - -\n",
    )]);
    let Err(audit::Carries::SetAgain { file, place, .. }) =
        audit::nothing_set_again_at_start(&image, &pooled_places(), &audit::Own::default())
    else {
        panic!("home.conf is no debt");
    };
    assert_eq!(
        (file.as_str(), place.as_str()),
        ("/usr/lib/tmpfiles.d/home.conf", "/srv")
    );
    // A line that reaches a place its file's debt covers and one it does
    // not is a finding at the other, whichever is asked first.
    let image = tree_of(&[(
        "usr/lib/tmpfiles.d/systemd.conf",
        "Z /var 0755 root root -\n",
    )]);
    let mut places = pooled_places();
    places.reverse();
    assert_eq!(places[2].path, "/var/log/journal");
    let Err(audit::Carries::SetAgain { place, .. }) =
        audit::nothing_set_again_at_start(&image, &places, &audit::Own::default())
    else {
        panic!("a debt covers its places alone");
    };
    assert_eq!(place, "/var/lib/kea");
    // A line that keeps a path from being cleaned sets nothing.
    let image = tree_of(&[(
        "usr/lib/tmpfiles.d/keep.conf",
        "x /srv/keep\nX /var/lib/kea/*\n",
    )]);
    assert_eq!(
        audit::nothing_set_again_at_start(&image, &pooled_places(), &audit::Own::default()).ok(),
        Some(Vec::new())
    );
}

/// Verifies: REQ-PERM-279. Technique: state-transition -- a package's file
/// masked by the machine's own of its name, or by a link to `/dev/null`,
/// is not read; the machine's own is.
#[test]
fn a_file_of_the_machine_s_masks_a_package_s_of_its_name() {
    let line = "d /srv/x 0755 root root -\n";
    let mut image = tree_of(&[
        ("usr/lib/tmpfiles.d/a.conf", line),
        ("etc/tmpfiles.d/a.conf", "d /run/a\n"),
        ("usr/lib/tmpfiles.d/b.conf", line),
    ]);
    image
        .link("/etc/tmpfiles.d/b.conf", "/dev/null")
        .expect("a mask");
    // A directory of a file's name is no file; a link to a file is read as
    // the file it leads to.
    image
        .directory("/etc/tmpfiles.d/c.conf", 0o755, Owner::ROOT)
        .expect("a directory");
    assert_eq!(
        audit::nothing_set_again_at_start(&image, &pooled_places(), &audit::Own::default()).ok(),
        Some(Vec::new())
    );
    image
        .link("/etc/tmpfiles.d/d.conf", "../../usr/lib/tmpfiles.d/b.conf")
        .expect("a link");
    let Err(audit::Carries::SetAgain { file, .. }) =
        audit::nothing_set_again_at_start(&image, &pooled_places(), &audit::Own::default())
    else {
        panic!("a link is read as what it leads to");
    };
    assert_eq!(file, "/etc/tmpfiles.d/d.conf");
    let image = tree_of(&[
        ("etc/tmpfiles.d/a.conf", line),
        ("usr/lib/tmpfiles.d/a.conf", "d /run/a\n"),
    ]);
    let Err(audit::Carries::SetAgain { file, .. }) =
        audit::nothing_set_again_at_start(&image, &pooled_places(), &audit::Own::default())
    else {
        panic!("the machine's own file is read");
    };
    assert_eq!(file, "/etc/tmpfiles.d/a.conf");
    // A hidden name, and the image's /run, which a filesystem in memory
    // covers at a start, are not read.
    let image = tree_of(&[
        ("usr/lib/tmpfiles.d/.hidden.conf", line),
        ("run/tmpfiles.d/a.conf", line),
        ("usr/lib/tmpfiles.d/notes.txt", line),
    ]);
    assert_eq!(
        audit::nothing_set_again_at_start(&image, &pooled_places(), &audit::Own::default()).ok(),
        Some(Vec::new())
    );
    // A link that leads to no file is passed over and leaves the name to
    // the package's file of it.
    let mut image = tree_of(&[
        ("usr/lib/tmpfiles.d/e.conf", line),
        ("etc/tmpfiles.d/other.conf", "d /run/other\n"),
    ]);
    image
        .link("/etc/tmpfiles.d/e.conf", "/nowhere/e.conf")
        .expect("a link");
    let Err(audit::Carries::SetAgain { file, .. }) =
        audit::nothing_set_again_at_start(&image, &pooled_places(), &audit::Own::default())
    else {
        panic!("a link to nothing masks nothing");
    };
    assert_eq!(file, "/usr/lib/tmpfiles.d/e.conf");
    // A link that leads to no file -- a directory -- takes no name either.
    let mut image = tree_of(&[
        ("usr/lib/tmpfiles.d/g.conf", line),
        ("etc/tmpfiles.d/other.conf", "d /run/other\n"),
    ]);
    image
        .link("/etc/tmpfiles.d/g.conf", "/usr")
        .expect("a link");
    let Err(audit::Carries::SetAgain { file, .. }) =
        audit::nothing_set_again_at_start(&image, &pooled_places(), &audit::Own::default())
    else {
        panic!("a link to a directory masks nothing");
    };
    assert_eq!(file, "/usr/lib/tmpfiles.d/g.conf");
    // Another name for a file is read as the file.
    let mut entries = std::collections::BTreeMap::new();
    for directory in ["usr", "usr/lib", "usr/lib/tmpfiles.d", "usr/share"] {
        entries.insert(directory.to_owned(), Entry::directory(0o755));
    }
    entries.insert("usr/share/f.conf".to_owned(), Entry::file(line, 0o644));
    entries.insert(
        "usr/lib/tmpfiles.d/f.conf".to_owned(),
        Entry {
            content: atomos_modulekit::rootfs::Content::HardLink("usr/share/f.conf".to_owned()),
            ..Entry::file("", 0o644)
        },
    );
    let image = Rootfs::seeded(entries).expect("a tree the image can hold");
    let Err(audit::Carries::SetAgain { file, .. }) =
        audit::nothing_set_again_at_start(&image, &pooled_places(), &audit::Own::default())
    else {
        panic!("a hard link is read as its file");
    };
    assert_eq!(file, "/usr/lib/tmpfiles.d/f.conf");
}

/// Verifies: REQ-PERM-279. Technique: partition -- a person's own file and
/// service are said, once each; a line that does not read refuses.
#[test]
fn a_person_s_own_is_said_and_a_line_that_does_not_read_refuses() {
    let image = tree_of(&[
        (
            "etc/tmpfiles.d/releases.conf",
            "d /srv/releases 0755 root root -\nd /srv/cache 0755 root root -\n",
        ),
        (
            "etc/systemd/system/releases.service",
            "[Service]\nExecStartPre=/usr/bin/chown -R www-data /srv\nExecStart=/usr/sbin/nginx\n",
        ),
    ]);
    let own = audit::Own {
        files: vec!["/etc/tmpfiles.d/releases.conf".to_owned()],
        units: vec!["releases.service".to_owned()],
    };
    let said =
        audit::nothing_set_again_at_start(&image, &pooled_places(), &own).expect("a person's own");
    let files: Vec<&str> = said.iter().map(|one| one.file.as_str()).collect();
    assert_eq!(
        files,
        [
            "/etc/tmpfiles.d/releases.conf",
            "/etc/systemd/system/releases.service"
        ]
    );
    assert_eq!(said[0].line, Some(1));
    assert_eq!(said[1].line, None);
    assert!(
        said[1].said.contains("chown -R www-data /srv"),
        "{}",
        said[1].said
    );
    // A tree `files:` copies is the person's, each file below it; and a
    // file of theirs a package's unit hands systemd-tmpfiles is theirs too.
    let image = linked(
        &[
            ("etc/atomos/mine/places.conf", "d /srv/mine 0700 p p -\n"),
            (
                "usr/lib/systemd/system/places.service",
                "[Service]\nExecStart=/usr/bin/systemd-tmpfiles --create /etc/atomos/mine/places.conf\n",
            ),
        ],
        &[(
            "/etc/systemd/system/multi-user.target.wants/places.service",
            "/usr/lib/systemd/system/places.service",
        )],
    );
    let own = audit::Own {
        files: vec!["/etc/atomos/mine".to_owned()],
        units: Vec::new(),
    };
    let said =
        audit::nothing_set_again_at_start(&image, &pooled_places(), &own).expect("a person's own");
    assert_eq!(said.len(), 1);
    assert_eq!(said[0].file, "/usr/lib/systemd/system/places.service");
    assert_eq!(
        said[0].through.as_deref(),
        Some("/etc/atomos/mine/places.conf")
    );
    assert!(said[0].said.contains("line 1"), "{}", said[0].said);
    // Beside the tree, nothing is theirs.
    let beside = audit::Own {
        files: vec!["/etc/atomos/min".to_owned()],
        units: Vec::new(),
    };
    assert!(audit::nothing_set_again_at_start(&image, &pooled_places(), &beside).is_err());
    // Their own service handing it a file of nobody's: said, of the unit.
    let image = tree_of(&[
        ("etc/atomos/places.conf", "d /srv/mine 0700 p p -\n"),
        (
            "etc/systemd/system/places.service",
            "[Service]\nExecStart=/usr/bin/systemd-tmpfiles --create /etc/atomos/places.conf\n",
        ),
    ]);
    let theirs = audit::Own {
        files: Vec::new(),
        units: vec!["places.service".to_owned()],
    };
    let said = audit::nothing_set_again_at_start(&image, &pooled_places(), &theirs)
        .expect("a person's own");
    assert_eq!(said[0].file, "/etc/systemd/system/places.service");
    let image = tree_of(&[("usr/lib/tmpfiles.d/a.conf", "d run/a\n")]);
    let Err(carries) = audit::nothing_set_again_at_start(&image, &[], &audit::Own::default())
    else {
        panic!("a line that does not read is not taken for clean");
    };
    assert!(
        matches!(carries, audit::Carries::UnreadTmpfiles { .. }),
        "{}",
        atomos_error::said(&carries)
    );
    assert!(
        atomos_error::said(&carries).contains("line 1"),
        "{}",
        atomos_error::said(&carries)
    );
}

/// Verifies: REQ-PERM-279. Technique: partition -- each kind of state
/// changer a package's enabled service runs, on a persistent place and
/// beside it.
#[test]
fn a_service_s_command_that_changes_a_persistent_place_refuses_the_image() {
    let refused = |command: &str| {
        let unit = format!("[Service]\nExecStart={command}\n");
        let image = linked(
            &[
                ("usr/lib/systemd/system/a.service", unit.as_str()),
                ("etc/atomos/places.conf", "d /srv/places 0700 p p -\n"),
            ],
            &[(
                "/etc/systemd/system/multi-user.target.wants/a.service",
                "/usr/lib/systemd/system/a.service",
            )],
        );
        audit::nothing_set_again_at_start(&image, &pooled_places(), &audit::Own::default())
            .err()
            .map(|carries| match carries {
                audit::Carries::SetAgain { file, place, .. } => format!("{file} {place}"),
                other => other.to_string(),
            })
    };
    for command in [
        "/usr/bin/chown kea /var/lib/kea",
        "/usr/bin/chmod -R 0700 /var/lib",
        "/usr/bin/chgrp --recursive adm /var/log",
        "/usr/bin/setfacl -m g:adm:rx /var/log/journal",
        "/usr/bin/rm -rf /srv",
        "/usr/bin/install -d --target-directory=/srv/x",
        "/usr/bin/mkdir -p /srv/x",
        "/usr/sbin/zfs set compression=on tank/srv",
        "/usr/sbin/zfs destroy tank/srv@old",
        "/usr/sbin/zpool scrub tank",
        "/usr/bin/systemd-tmpfiles --create /etc/atomos/places.conf",
        // A pool's snapshot taken -r, and a property set on the pool, which
        // the datasets below inherit, reach them.
        "/usr/sbin/zfs snapshot -r tank@daily",
        "/usr/sbin/zfs set compression=on tank",
        "/usr/sbin/zfs bookmark tank/srv@old tank/srv#old",
        // What --reference reads is no place it changes; what it is given
        // still is.
        "/usr/bin/chmod --reference=/srv/x /var/lib/kea",
        "/usr/bin/chown --reference /run/x /srv/x",
    ] {
        let expected = if command.contains("zpool scrub") {
            None
        } else {
            Some(())
        };
        assert_eq!(refused(command).map(|_| ()), expected, "{command}");
    }
    // The line systemd-tmpfiles is given is said of the unit that gives it.
    assert_eq!(
        refused("/usr/bin/systemd-tmpfiles --create /etc/atomos/places.conf").as_deref(),
        Some("/usr/lib/systemd/system/a.service /srv")
    );
    // rm's recursion is either letter's, and reaches below what it is given.
    assert_eq!(
        refused("/usr/bin/rm -R /var").as_deref(),
        Some("/usr/lib/systemd/system/a.service /var/lib/kea")
    );
    assert_eq!(refused("/usr/bin/rm -f /var"), None);
    assert_eq!(
        refused("/usr/bin/chmod --reference=/srv/x /var/lib/kea").as_deref(),
        Some("/usr/lib/systemd/system/a.service /var/lib/kea")
    );
    for command in [
        "/usr/bin/chown kea /run/kea",
        "/usr/bin/chmod 0700 /var/lib",
        "/usr/bin/mkdir -p /var/lib",
        "/usr/sbin/zfs list tank/srv",
        "/usr/sbin/zfs set compression=on other/srv",
        "/usr/sbin/zfs destroy tank/srvx",
        "/usr/sbin/zfs snapshot -r other@daily",
        "/usr/sbin/zfs create tank/other",
        "/usr/bin/chown --reference=/srv/x kea /run/x",
        "/usr/bin/chmod --reference /srv/x 0700 /run/x",
        // A file systemd-tmpfiles is given that the image does not hold.
        "/usr/bin/systemd-tmpfiles --create /etc/atomos/missing.conf",
        "/usr/bin/cat /srv/x",
        "/bin/sh -c 'chown kea /var/lib/kea'",
        // What systemd does not read as written starts nothing.
        "/usr/bin/chown \"kea /srv",
        // `|` hands it to a shell, which is not read.
        "|/usr/bin/chown kea /srv",
    ] {
        assert_eq!(refused(command), None, "{command}");
    }
}

/// The first finding of the seventeenth rule over `image` on a pooled
/// machine, as `file place`; none where it passes, with nothing said.
fn finding(image: &Rootfs) -> Option<String> {
    match audit::nothing_set_again_at_start(image, &pooled_places(), &audit::Own::default()) {
        Ok(said) => {
            assert_eq!(said, Vec::new());
            None
        }
        Err(audit::Carries::SetAgain { file, place, .. }) => Some(format!("{file} {place}")),
        Err(other) => panic!("{}", atomos_error::said(&other)),
    }
}

/// Verifies: REQ-PERM-279. Technique: partition -- the services whose
/// commands are read: a package's that runs, named by a link of the
/// machine's or of the packages' own `.wants` (the static ones), with the
/// drop-ins the packages ship over it; atomos's own, such as the vault's
/// directory on the ESP, a package's that nothing starts, and one the
/// machine's own file of its name replaces are not read.
#[test]
fn the_commands_read_are_the_packages_services_that_run_and_a_person_s_own() {
    let chown = "[Service]\nExecStart=/usr/bin/chown -R x /var/lib/kea\n";
    // atomos's own unit, written for the machine and enabled there, that
    // makes the vault's directory on the ESP where it is missing.
    let vault = "[Unit]\nConditionPathIsDirectory=!/efi/EFI/atomos/vault\n\
                 [Service]\nType=oneshot\nExecStart=/usr/bin/mkdir /efi/EFI/atomos/vault\n";
    let image = linked(
        &[("etc/systemd/system/atomos-vault-directory.service", vault)],
        &[(
            "/etc/systemd/system/sysinit.target.wants/atomos-vault-directory.service",
            "/etc/systemd/system/atomos-vault-directory.service",
        )],
    );
    assert_eq!(finding(&image), None);
    // A package's that nothing starts.
    let image = tree_of(&[("usr/lib/systemd/system/k.service", chown)]);
    assert_eq!(finding(&image), None);
    // A package's that a static link of the packages' own starts.
    let image = linked(
        &[("usr/lib/systemd/system/k.service", chown)],
        &[(
            "/usr/lib/systemd/system/sysinit.target.wants/k.service",
            "../k.service",
        )],
    );
    assert_eq!(
        finding(&image).as_deref(),
        Some("/usr/lib/systemd/system/k.service /var/lib/kea")
    );
    // The machine's own file of the name is the one systemd loads, and it
    // is atomos's: not read.
    let image = linked(
        &[
            ("usr/lib/systemd/system/k.service", chown),
            (
                "etc/systemd/system/k.service",
                "[Service]\nExecStart=/usr/sbin/k\n",
            ),
        ],
        &[(
            "/usr/lib/systemd/system/sysinit.target.wants/k.service",
            "../k.service",
        )],
    );
    assert_eq!(finding(&image), None);
    // A drop-in the packages ship over a service that runs.
    let image = linked(
        &[
            (
                "usr/lib/systemd/system/k.service",
                "[Service]\nExecStart=/usr/sbin/k\n",
            ),
            (
                "usr/lib/systemd/system/k.service.d/owner.conf",
                "[Service]\nExecStartPre=/usr/bin/chown kea /var/lib/kea\n",
            ),
            // No drop-in: systemd reads `*.conf` there alone.
            ("usr/lib/systemd/system/k.service.d/README", chown),
            ("usr/lib/systemd/system/k.service.d/old/a.conf", chown),
        ],
        &[
            (
                "/etc/systemd/system/multi-user.target.wants/k.service",
                "/usr/lib/systemd/system/k.service",
            ),
            // A target, and a name with no kind, start no service.
            (
                "/etc/systemd/system/multi-user.target.wants/k.target",
                "/usr/lib/systemd/system/k.target",
            ),
            ("/etc/systemd/system/multi-user.target.wants/k", "/dev/null"),
        ],
    );
    assert_eq!(
        finding(&image).as_deref(),
        Some("/usr/lib/systemd/system/k.service.d/owner.conf /var/lib/kea")
    );
}

/// Verifies: REQ-PERM-279. Technique: partition -- what starts a
/// package's service: a timer by its `Unit=`, an accepting socket by its
/// template, an instance's link by the template; and a person's own of
/// `services:`, with a drop-in of theirs, said.
#[test]
fn a_package_s_service_is_read_through_what_starts_it() {
    let chown = "[Service]\nExecStart=/usr/bin/chown -R x /var/lib/kea\n";
    // A timer's service, by its Unit=, and an accepting socket's template.
    let image = linked(
        &[
            (
                "usr/lib/systemd/system/k.timer",
                "[Timer]\nOnCalendar=daily\nUnit=k-clean.service\n",
            ),
            ("usr/lib/systemd/system/k-clean.service", chown),
        ],
        &[
            (
                "/usr/lib/systemd/system/timers.target.wants/k.timer",
                "../k.timer",
            ),
            // A timer no file holds starts nothing.
            (
                "/usr/lib/systemd/system/timers.target.wants/gone.timer",
                "../gone.timer",
            ),
        ],
    );
    assert_eq!(
        finding(&image).as_deref(),
        Some("/usr/lib/systemd/system/k-clean.service /var/lib/kea")
    );
    let image = linked(
        &[
            (
                "usr/lib/systemd/system/k.socket",
                "[Socket]\nListenStream=/run/k.sock\nAccept=yes\n",
            ),
            ("usr/lib/systemd/system/k@.service", chown),
        ],
        &[(
            "/etc/systemd/system/sockets.target.wants/k.socket",
            "/usr/lib/systemd/system/k.socket",
        )],
    );
    assert_eq!(
        finding(&image).as_deref(),
        Some("/usr/lib/systemd/system/k@.service /var/lib/kea")
    );
    // An instance's link loads the package's template.
    let image = linked(
        &[("usr/lib/systemd/system/k@.service", chown)],
        &[(
            "/etc/systemd/system/multi-user.target.wants/k@one.service",
            "/usr/lib/systemd/system/k@.service",
        )],
    );
    assert_eq!(
        finding(&image).as_deref(),
        Some("/usr/lib/systemd/system/k@.service /var/lib/kea")
    );
    // A person's own service, and a drop-in of theirs, are said.
    let image = tree_of(&[
        ("etc/systemd/system/mine.service", chown),
        (
            "etc/systemd/system/mine.service.d/more.conf",
            "[Service]\nExecStartPost=/usr/bin/chmod 0700 /srv\n",
        ),
    ]);
    let own = audit::Own {
        files: Vec::new(),
        units: vec!["mine.service".to_owned()],
    };
    let said =
        audit::nothing_set_again_at_start(&image, &pooled_places(), &own).expect("a person's own");
    let files: Vec<&str> = said.iter().map(|one| one.file.as_str()).collect();
    assert_eq!(
        files,
        [
            "/etc/systemd/system/mine.service",
            "/etc/systemd/system/mine.service.d/more.conf"
        ]
    );
}

/// Verifies: REQ-PERM-279. Technique: partition -- what a machine declares
/// of its own: each file `files:` copies, by its place, and each service of
/// `services:`, by its unit.
#[test]
fn a_person_s_own_is_what_the_configuration_copies_and_runs() {
    let config = atomos_config::recommended::alone(
        "gw.atomos.yaml",
        "gw",
        "files:\n  - from: ./releases.conf\n    to: /etc/tmpfiles.d/releases.conf\n\
         services:\n  - name: releases\n    command: [/usr/sbin/nginx]\n",
    )
    .expect("the fixture reads");
    assert_eq!(
        audit::Own::of(&config),
        audit::Own {
            files: vec!["/etc/tmpfiles.d/releases.conf".to_owned()],
            units: vec!["releases.service".to_owned()],
        }
    );
}

/// Verifies: REQ-PERM-279. Technique: partition -- a person's own
/// `user-tmpfiles.d` file, read with their manager's specifiers: on a home
/// a dataset holds, a finding; in their runtime directory, none.
#[test]
fn a_person_s_tmpfiles_line_is_read_in_their_home() {
    let homes = [atomos_engine::tmpfiles::reach::Persistent {
        path: "/home/alice".to_owned(),
        what: "the dataset tank/home/alice".to_owned(),
        dataset: Some("tank/home/alice".to_owned()),
    }];
    let image = tree_of(&[
        ("usr/share/user-tmpfiles.d/a.conf", "d %t/a 0700 - - -\n"),
        ("etc/user-tmpfiles.d/b.conf", "d %h/.config/b 0700 - - -\n"),
    ]);
    let Err(audit::Carries::SetAgain { file, place, .. }) =
        audit::nothing_set_again_at_start(&image, &homes, &audit::Own::default())
    else {
        panic!("a person's line on their home is a repair at every start");
    };
    assert_eq!(
        (file.as_str(), place.as_str()),
        ("/etc/user-tmpfiles.d/b.conf", "/home/alice")
    );
    // A unit's systemd-tmpfiles --user reads its file as a person's.
    let image = linked(
        &[
            ("etc/atomos/u.conf", "d %h/u 0700 - - -\n"),
            (
                "usr/lib/systemd/system/u.service",
                "[Service]\nExecStart=/usr/bin/systemd-tmpfiles --user --create /etc/atomos/u.conf\n",
            ),
        ],
        &[(
            "/usr/lib/systemd/system/multi-user.target.wants/u.service",
            "../u.service",
        )],
    );
    let Err(audit::Carries::SetAgain { file, place, .. }) =
        audit::nothing_set_again_at_start(&image, &homes, &audit::Own::default())
    else {
        panic!("--user reads the file with a person's specifiers");
    };
    assert_eq!(
        (file.as_str(), place.as_str()),
        ("/usr/lib/systemd/system/u.service", "/home/alice")
    );
    // The system's file of the same name is another manager's: it masks
    // nothing of the person's, and %h is root's home there.
    let image = tree_of(&[
        ("etc/tmpfiles.d/b.conf", "d %h/.config/b 0700 - - -\n"),
        ("usr/share/user-tmpfiles.d/a.conf", "d %t/a 0700 - - -\n"),
    ]);
    assert_eq!(
        audit::nothing_set_again_at_start(&image, &homes, &audit::Own::default()).ok(),
        Some(Vec::new())
    );
}
