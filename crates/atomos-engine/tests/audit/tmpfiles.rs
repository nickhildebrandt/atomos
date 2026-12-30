// SPDX-License-Identifier: Apache-2.0

//! The rule of state set again at every start (D-20261226-1659,
//! D-20261226-1701): every `tmpfiles.d` file the finished image has and
//! every command of a service that runs that changes a place's state,
//! judged against the machine's persistent places, the closed list of
//! repairs and a person's own.

use atomos_engine::audit;
use atomos_engine::tmpfiles::set_again;
use atomos_modulekit::rootfs::{Entry, Owner, Rootfs};

use super::linked;

/// A tree with `files`, each at its key with its text, every directory
/// above them made.
fn tree_of(files: &[(&str, &str)]) -> Rootfs {
    linked(files, &[])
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
        set_again::nothing_set_again_at_start(&image, &pooled_places(), &set_again::Own::default())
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
        set_again::nothing_set_again_at_start(&image, &[], &set_again::Own::default()).ok(),
        Some(Vec::new())
    );
}

/// Verifies: REQ-PERM-279. Technique: breaker -- the homes' file of a
/// machine whose homes are below a dataset at `/home` and whose `bob` is a
/// dataset's top: a home below the top made only where it is not there
/// (`:`) is made once and passes, with no member; the top given at every
/// start is the closed list's `DatasetHomesGiven`; and the same line on the
/// home below without `:` sets it again at every start, which no member
/// covers, and refuses the image. Oracle: the coordinator's ruling on
/// tmpfilestyped (2026-12-30).
#[test]
fn a_home_made_once_passes_and_the_same_line_set_at_every_start_refuses() {
    let places: Vec<atomos_engine::tmpfiles::reach::Persistent> =
        [("/home", "tank/home"), ("/home/bob", "tank/bob")]
            .into_iter()
            .map(
                |(path, dataset)| atomos_engine::tmpfiles::reach::Persistent {
                    path: path.to_owned(),
                    what: format!("the dataset {dataset}"),
                    dataset: Some(dataset.to_owned()),
                },
            )
            .collect();
    let homes = atomos_config::schema::storage::HOMES_MADE.trim_start_matches('/');
    let made_once = tree_of(&[(
        homes,
        "d /home/alice :0700 :alice :alice -\nd /home/bob 0700 bob bob -\n",
    )]);
    assert_eq!(
        set_again::nothing_set_again_at_start(&made_once, &places, &set_again::Own::default()).ok(),
        Some(Vec::new())
    );
    let set_again = tree_of(&[(
        homes,
        "d /home/alice 0700 alice alice -\nd /home/bob 0700 bob bob -\n",
    )]);
    let Err(audit::Carries::SetAgain { line, place, .. }) =
        set_again::nothing_set_again_at_start(&set_again, &places, &set_again::Own::default())
    else {
        panic!("a home below a top given at every start is no member's");
    };
    assert_eq!((line, place.as_str()), (Some(1), "/home"));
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
        set_again::nothing_set_again_at_start(&image, &pooled_places(), &set_again::Own::default())
            .ok(),
        Some(Vec::new())
    );
    // An age, D, e and R on /var clean through systemd's dir_cleanup, which
    // skips every other mount: the datasets below are not reached.
    let image = tree_of(&[(
        "usr/lib/tmpfiles.d/var.conf",
        "d /var 0755 - - 30d\nD /var 0755 - - -\ne /var - - - 1d\nR /var/tmp-*\n",
    )]);
    assert_eq!(
        set_again::nothing_set_again_at_start(&image, &pooled_places(), &set_again::Own::default())
            .ok(),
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
        let Err(audit::Carries::SetAgain { place, .. }) = set_again::nothing_set_again_at_start(
            &image,
            &pooled_places(),
            &set_again::Own::default(),
        ) else {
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
        set_again::nothing_set_again_at_start(&image, &pooled_places(), &set_again::Own::default())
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
        set_again::nothing_set_again_at_start(&image, &places, &set_again::Own::default())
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
        set_again::nothing_set_again_at_start(&image, &pooled_places(), &set_again::Own::default())
            .ok(),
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
        set_again::nothing_set_again_at_start(&image, &pooled_places(), &set_again::Own::default())
            .ok(),
        Some(Vec::new())
    );
    image
        .link("/etc/tmpfiles.d/d.conf", "../../usr/lib/tmpfiles.d/b.conf")
        .expect("a link");
    let Err(audit::Carries::SetAgain { file, .. }) =
        set_again::nothing_set_again_at_start(&image, &pooled_places(), &set_again::Own::default())
    else {
        panic!("a link is read as what it leads to");
    };
    assert_eq!(file, "/etc/tmpfiles.d/d.conf");
    let image = tree_of(&[
        ("etc/tmpfiles.d/a.conf", line),
        ("usr/lib/tmpfiles.d/a.conf", "d /run/a\n"),
    ]);
    let Err(audit::Carries::SetAgain { file, .. }) =
        set_again::nothing_set_again_at_start(&image, &pooled_places(), &set_again::Own::default())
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
        set_again::nothing_set_again_at_start(&image, &pooled_places(), &set_again::Own::default())
            .ok(),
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
        set_again::nothing_set_again_at_start(&image, &pooled_places(), &set_again::Own::default())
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
        set_again::nothing_set_again_at_start(&image, &pooled_places(), &set_again::Own::default())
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
    let image = super::seeded(entries);
    let Err(audit::Carries::SetAgain { file, .. }) =
        set_again::nothing_set_again_at_start(&image, &pooled_places(), &set_again::Own::default())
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
    let own = set_again::Own {
        files: vec!["/etc/tmpfiles.d/releases.conf".to_owned()],
        units: vec!["releases.service".to_owned()],
    };
    let said = set_again::nothing_set_again_at_start(&image, &pooled_places(), &own)
        .expect("a person's own");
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
    let own = set_again::Own {
        files: vec!["/etc/atomos/mine".to_owned()],
        units: Vec::new(),
    };
    let said = set_again::nothing_set_again_at_start(&image, &pooled_places(), &own)
        .expect("a person's own");
    assert_eq!(said.len(), 1);
    assert_eq!(said[0].file, "/usr/lib/systemd/system/places.service");
    assert_eq!(
        said[0].through.as_deref(),
        Some("/etc/atomos/mine/places.conf")
    );
    assert!(said[0].said.contains("line 1"), "{}", said[0].said);
    // Beside the tree, nothing is theirs.
    let beside = set_again::Own {
        files: vec!["/etc/atomos/min".to_owned()],
        units: Vec::new(),
    };
    assert!(set_again::nothing_set_again_at_start(&image, &pooled_places(), &beside).is_err());
    // Their own service handing it a file of nobody's: said, of the unit.
    let image = tree_of(&[
        ("etc/atomos/places.conf", "d /srv/mine 0700 p p -\n"),
        (
            "etc/systemd/system/places.service",
            "[Service]\nExecStart=/usr/bin/systemd-tmpfiles --create /etc/atomos/places.conf\n",
        ),
    ]);
    let theirs = set_again::Own {
        files: Vec::new(),
        units: vec!["places.service".to_owned()],
    };
    let said = set_again::nothing_set_again_at_start(&image, &pooled_places(), &theirs)
        .expect("a person's own");
    assert_eq!(said[0].file, "/etc/systemd/system/places.service");
    let image = tree_of(&[("usr/lib/tmpfiles.d/a.conf", "d run/a\n")]);
    let Err(carries) =
        set_again::nothing_set_again_at_start(&image, &[], &set_again::Own::default())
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
        set_again::nothing_set_again_at_start(&image, &pooled_places(), &set_again::Own::default())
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
    match set_again::nothing_set_again_at_start(image, &pooled_places(), &set_again::Own::default())
    {
        Ok(said) => {
            assert_eq!(said, Vec::new());
            None
        }
        Err(audit::Carries::SetAgain { file, place, .. }) => Some(format!("{file} {place}")),
        Err(other) => panic!("{}", atomos_error::said(&other)),
    }
}

/// Verifies: REQ-PERM-279. Technique: partition -- the units whose
/// commands are read: every unit a package ships, whatever starts it --
/// one nothing starts, one a link starts, one the machine's own file of
/// its name replaces, a template, a socket, a person's manager's -- with
/// the packages' drop-ins over it and over every unit of a kind (`*.conf`
/// alone); atomos's own, such as one making a directory on the ESP, is not
/// read.
#[test]
fn every_unit_a_package_ships_is_read_whatever_starts_it_and_atomos_s_own_is_not() {
    let chown = "[Service]\nExecStart=/usr/bin/chown -R x /var/lib/kea\n";
    let read = |files: &[(&str, &str)], links: &[(&str, &str)]| finding(&linked(files, links));
    // atomos's own unit, written for the machine and enabled there, that
    // makes a directory on the ESP where it is missing.
    let own = "[Unit]\nConditionPathIsDirectory=!/efi/EFI/atomos/own\n\
               [Service]\nType=oneshot\nExecStart=/usr/bin/mkdir /efi/EFI/atomos/own\n";
    assert_eq!(
        read(
            &[("etc/systemd/system/atomos-own-directory.service", own)],
            &[(
                "/etc/systemd/system/sysinit.target.wants/atomos-own-directory.service",
                "/etc/systemd/system/atomos-own-directory.service",
            )],
        ),
        None
    );
    // Each of the packages', judged by what it would do.
    for (unit, links) in [
        // Nothing starts it today: another unit's Wants=, D-Bus or a person
        // may.
        ("usr/lib/systemd/system/k.service", &[][..]),
        // A static link of the packages' own starts it.
        (
            "usr/lib/systemd/system/k.service",
            &[(
                "/usr/lib/systemd/system/sysinit.target.wants/k.service",
                "../k.service",
            )][..],
        ),
        // A template, an instance of which anything may start.
        ("usr/lib/systemd/system/k@.service", &[][..]),
        // A person's manager's.
        ("usr/lib/systemd/user/k.service", &[][..]),
    ] {
        assert_eq!(
            read(&[(unit, chown)], links).as_deref(),
            Some(format!("/{unit} /var/lib/kea").as_str()),
            "{unit}"
        );
    }
    // A socket's own command.
    assert_eq!(
        read(
            &[(
                "usr/lib/systemd/system/k.socket",
                "[Socket]\nListenStream=/run/k.sock\nExecStartPre=/usr/bin/chown x /var/lib/kea\n",
            )],
            &[],
        )
        .as_deref(),
        Some("/usr/lib/systemd/system/k.socket /var/lib/kea")
    );
    // The machine's own file of the name, atomos's, is what systemd loads:
    // the package's is read all the same, and atomos's is not.
    assert_eq!(
        read(
            &[
                ("usr/lib/systemd/system/k.service", chown),
                (
                    "etc/systemd/system/k.service",
                    "[Service]\nExecStart=/usr/bin/chown x /var/lib/kea\n",
                ),
            ],
            &[],
        )
        .as_deref(),
        Some("/usr/lib/systemd/system/k.service /var/lib/kea")
    );
    // A drop-in the packages ship over one unit, and over every unit of a
    // kind; systemd reads `*.conf` there alone.
    let quiet = "[Service]\nExecStart=/usr/sbin/k\n";
    for drop_in in [
        "usr/lib/systemd/system/k.service.d/owner.conf",
        "usr/lib/systemd/system/service.d/owner.conf",
    ] {
        assert_eq!(
            read(
                &[
                    ("usr/lib/systemd/system/k.service", quiet),
                    (
                        drop_in,
                        "[Service]\nExecStartPre=/usr/bin/chown kea /var/lib/kea\n",
                    ),
                ],
                &[],
            )
            .as_deref(),
            Some(format!("/{drop_in} /var/lib/kea").as_str()),
            "{drop_in}"
        );
    }
    assert_eq!(
        read(
            &[
                ("usr/lib/systemd/system/k.service", quiet),
                ("usr/lib/systemd/system/k.service.d/README", chown),
                ("usr/lib/systemd/system/k.service.d/old/a.conf", chown),
                ("usr/lib/systemd/system/README", chown),
            ],
            // An alias, a link, is no file of its own.
            &[("/usr/lib/systemd/system/alias.service", "k.service")],
        ),
        None
    );
}

/// Verifies: REQ-PERM-279. Technique: partition -- a person's own of
/// `services:`, with a drop-in of theirs, said, not refused.
#[test]
fn a_person_s_own_service_and_its_drop_in_are_said() {
    let chown = "[Service]\nExecStart=/usr/bin/chown -R x /var/lib/kea\n";
    let image = tree_of(&[
        ("etc/systemd/system/mine.service", chown),
        (
            "etc/systemd/system/mine.service.d/more.conf",
            "[Service]\nExecStartPost=/usr/bin/chmod 0700 /srv\n",
        ),
    ]);
    let own = set_again::Own {
        files: Vec::new(),
        units: vec!["mine.service".to_owned()],
    };
    let said = set_again::nothing_set_again_at_start(&image, &pooled_places(), &own)
        .expect("a person's own");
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
        set_again::Own::of(&config),
        set_again::Own {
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
        set_again::nothing_set_again_at_start(&image, &homes, &set_again::Own::default())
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
        set_again::nothing_set_again_at_start(&image, &homes, &set_again::Own::default())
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
        set_again::nothing_set_again_at_start(&image, &homes, &set_again::Own::default()).ok(),
        Some(Vec::new())
    );
}
