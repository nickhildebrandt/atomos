// SPDX-License-Identifier: Apache-2.0

//! The one writer of `tmpfiles.d` lines (`atomos_modules::tmpfiles`): a
//! line is built for a place in memory, or for a repair the closed list
//! still names in that repair's own file, and nothing else writes into a
//! directory `systemd-tmpfiles` reads (D-20261226-1659, D-20261226-1701;
//! REQ-PERM-278).

mod common;

use std::collections::BTreeMap;

use atomos_config::repairs::RepairDebt;
use atomos_config::schema::{TMPFILES_DIRECTORIES, USER_TMPFILES_DIRECTORIES};
use atomos_engine::tmpfiles::Manager;
use atomos_modulekit::rootfs::{Reserved, Rootfs};
use atomos_modules::systemfile::{self, SystemFile, SystemLink};
use atomos_modules::tmpfiles::{self, Directory, File, Place, Setting, VOLATILE};
use proptest::prelude::{Strategy, prop_assert, proptest};

/// An empty tree with `/etc/tmpfiles.d` in it.
fn with_tmpfiles_directory() -> Rootfs {
    let mut image = Rootfs::new();
    for directory in ["/etc", "/etc/tmpfiles.d"] {
        image
            .directory(directory, 0o755, atomos_modulekit::rootfs::Owner::ROOT)
            .expect("a directory");
    }
    image
}

/// A directory's line at `place`, the person `p`'s, `0700`.
fn directory(place: Place, setting: Setting) -> Directory {
    Directory {
        place,
        mode: 0o700,
        user: "p".to_owned(),
        group: "p".to_owned(),
        setting,
    }
}

/// Verifies: REQ-PERM-278. Technique: partition -- below each place in
/// memory, a persistent place of each kind, and a path a line cannot carry.
#[test]
fn a_place_is_built_for_a_line_only_below_a_place_in_memory() {
    for path in [
        "/run/atomos",
        "/run",
        "/tmp/x",
        "/dev/shm/a",
        "/proc/sys/x",
        "/sys/fs/x",
    ] {
        assert_eq!(Place::volatile(path).expect(path).path(), path);
    }
    for path in [
        "/var/lib/kea",
        "/var/log/journal",
        "/home/p/.config",
        "/srv",
        "/efi/EFI",
        "/etc/x",
        "/runner",
        "/",
    ] {
        let refused = atomos_error::said(&Place::volatile(path).expect_err(path));
        assert!(
            refused.contains("no place in memory") || refused.contains("carries"),
            "{refused}"
        );
    }
    for path in [
        "run/x",
        "/run/../var/lib/kea",
        "/run/./x",
        "/run//x",
        "/run/a b",
        "/run/%m",
        "/run/a\\x20",
        "/run/\"x\"",
        "/run/",
    ] {
        let refused = atomos_error::said(&Place::volatile(path).expect_err(path));
        assert!(refused.contains("carries as it is"), "{refused}");
    }
    assert_eq!(VOLATILE, ["/run", "/tmp", "/dev", "/proc", "/sys"]);
}

/// Verifies: REQ-PERM-278. Technique: partition -- each directory
/// `systemd-tmpfiles` reads, refused to every way of the system-file
/// writer; the one writer lays its file there.
#[test]
fn nothing_but_the_one_writer_writes_where_systemd_tmpfiles_reads() {
    let mut image = with_tmpfiles_directory();
    for directory in TMPFILES_DIRECTORIES.iter().chain(USER_TMPFILES_DIRECTORIES) {
        let path = format!("{directory}/x.conf");
        let file = SystemFile {
            path: path.clone(),
            contents: "d /run/x\n".to_owned(),
            because: "a test".to_owned(),
        };
        let link = SystemLink {
            path: path.clone(),
            target: "/dev/null".to_owned(),
            because: "a test".to_owned(),
        };
        for refused in [
            systemfile::install(&mut image, &file),
            systemfile::install_value(&mut image, &file),
            systemfile::link(&mut image, &link),
            systemfile::replace(&mut image, &link),
        ] {
            let said = atomos_error::said(&refused.expect_err(&path));
            assert!(said.contains("systemd-tmpfiles reads"), "{said}");
            assert!(said.contains("atomos_modules::tmpfiles"), "{said}");
        }
        assert!(!image.exists(&path), "{path}");
    }
    let mut file = File::volatile("runtime", "a test's places").expect("a name");
    file.directory(directory(
        Place::volatile("/run/atomos").expect("in memory"),
        Setting::Always,
    ))
    .expect("a line for a place in memory");
    tmpfiles::install(&mut image, &file).expect("written");
    let written = String::from_utf8(
        image
            .read("/etc/tmpfiles.d/atomos-runtime.conf")
            .expect("the file")
            .to_vec(),
    )
    .expect("text");
    assert!(
        written.starts_with("# Written by atomos: a test's places.\n"),
        "{written}"
    );
    assert!(
        written.ends_with("\nd /run/atomos 0700 p p -\n"),
        "{written}"
    );
    assert!(File::volatile("Runtime", "x").is_err());
    assert!(File::volatile("", "x").is_err());
}

/// Verifies: REQ-PERM-278. Technique: state-transition -- a line added to
/// a file of places in memory, and to a repair's, each by its one way: a
/// place in memory by `directory`, a repair's place by `owed_directory` on
/// that repair's own file alone.
#[test]
fn a_line_stands_only_in_the_file_of_what_it_is_written_for() {
    let mut state = File::owed(RepairDebt::StatePlacesOwned, "state").expect("its file");
    assert_eq!(state.path(), "/etc/tmpfiles.d/atomos-state.conf");
    assert!(state.is_empty());
    state
        .owed_directory("/var/lib/kea", Setting::Always, (0o700, "p", "p"))
        .expect("the repair's own line");
    // A repair's file takes no line by `directory`, a place in memory's
    // neither: the one way onto it is `owed_directory`.
    let refused = state
        .directory(directory(
            Place::volatile("/run/x").expect("in memory"),
            Setting::Always,
        ))
        .expect_err("a place in memory in a repair's file");
    assert!(
        atomos_error::said(&refused)
            .contains("a repair's file takes its lines by owed_directory alone, each"),
        "{}",
        atomos_error::said(&refused)
    );
    assert!(
        atomos_error::said(&refused).contains("the file of StatePlacesOwned"),
        "{}",
        atomos_error::said(&refused)
    );
    // A repair whose files are a package's has no file of atomos's.
    assert!(File::owed(RepairDebt::JournalSetAgain, "x").is_err());
    assert_eq!(
        state.contents(),
        "d /var/lib/kea 0700 p p -\n",
        "a line set at every start"
    );
    let mut homes = File::owed(RepairDebt::DatasetHomesGiven, "x").expect("its file");
    homes
        .owed_directory("/home/p", Setting::OnCreation, (0o700, "p", "p"))
        .expect("the repair's own line");
    homes
        .owed_directory("/home/q", Setting::OnCreation, (0o700, "q", "q"))
        .expect("the file's own repair");
    assert_eq!(
        homes.contents(),
        "d /home/p :0700 :p :p -\nd /home/q :0700 :q :q -\n"
    );
    let refused = homes
        .owed_directory("/home/q/../r", Setting::Always, (0o700, "q", "q"))
        .expect_err("a path a line does not carry as it is");
    assert!(
        atomos_error::said(&refused).contains("carries as it is"),
        "{}",
        atomos_error::said(&refused)
    );
    let mut volatile = File::volatile("runtime", "x").expect("a name");
    let refused = volatile
        .owed_directory("/var/lib/kea", Setting::Always, (0o750, "kea", "kea"))
        .expect_err("a file of places in memory owes nothing");
    assert!(
        atomos_error::said(&refused).contains("a file of places in memory"),
        "{}",
        atomos_error::said(&refused)
    );
    assert!(volatile.is_empty());
}

/// Verifies: REQ-PERM-279. Technique: state-transition -- systemd's
/// `home.conf` as Debian ships it, on a machine with a dataset at `/srv`:
/// unmasked, the audit refuses it there; masked by the one writer, a link
/// of its name in `/etc/tmpfiles.d` that leads to `/dev/null`, it reads it
/// as no file, as `systemd-tmpfiles` does (`tmpfiles.d(5)`).
#[test]
fn every_image_masks_systemd_s_home_conf_and_the_audit_reads_it_as_no_file() {
    let mut image = with_tmpfiles_directory();
    for directory in ["/usr", "/usr/lib", "/usr/lib/tmpfiles.d"] {
        image
            .directory(directory, 0o755, atomos_modulekit::rootfs::Owner::ROOT)
            .expect("a directory");
    }
    image
        .write(
            "/usr/lib/tmpfiles.d/home.conf",
            b"Q /home 0755 - - -\nq /srv 0755 - - -\n",
            0o644,
        )
        .expect("Debian's file");
    let places = [atomos_engine::tmpfiles::reach::Persistent {
        path: "/srv".to_owned(),
        what: "the dataset tank/srv".to_owned(),
        dataset: Some("tank/srv".to_owned()),
    }];
    let own = atomos_engine::tmpfiles::set_again::Own::default();
    let Err(atomos_engine::audit::Carries::SetAgain { file, place, .. }) =
        atomos_engine::tmpfiles::set_again::nothing_set_again_at_start(&image, &places, &own)
    else {
        panic!("unmasked, home.conf sets /srv again at every start");
    };
    assert_eq!(
        (file.as_str(), place.as_str()),
        ("/usr/lib/tmpfiles.d/home.conf", "/srv")
    );
    tmpfiles::mask(&mut image).expect("masked");
    assert_eq!(
        image
            .entry("/etc/tmpfiles.d/home.conf")
            .map(|entry| &entry.content),
        Some(&atomos_modulekit::rootfs::Content::Symlink(
            "/dev/null".to_owned()
        ))
    );
    assert_eq!(
        atomos_engine::tmpfiles::set_again::nothing_set_again_at_start(&image, &places, &own).ok(),
        Some(Vec::new())
    );
    // The one file masked, until our own systemd, which leaves it out of its
    // build, is the images'.
    assert_eq!(
        tmpfiles::MASKED
            .iter()
            .map(|masked| (masked.name, masked.until))
            .collect::<Vec<_>>(),
        [("home.conf", "M24.4")]
    );
}

/// The files of `golden`, a module's golden image listing, below a
/// `tmpfiles.d` directory: each path with its text.
fn tmpfiles_files(golden: &str) -> Vec<(String, String)> {
    let mut files = Vec::new();
    let mut current: Option<(String, String)> = None;
    for line in golden.lines() {
        if let Some(head) = line.strip_prefix("== ") {
            files.extend(current.take());
            let path = head.split("  ").next().unwrap_or_default();
            if TMPFILES_DIRECTORIES
                .iter()
                .chain(USER_TMPFILES_DIRECTORIES)
                .any(|directory| path.starts_with(&format!("{directory}/")))
                && head.contains("  file,")
            {
                current = Some((path.to_owned(), String::new()));
            }
        } else if let Some((_, text)) = &mut current {
            text.push_str(line);
            text.push('\n');
        }
    }
    files.extend(current);
    files
}

/// Verifies: REQ-PERM-278. Technique: property -- over every module's
/// golden images, each line of a `tmpfiles.d` file stands on a place in
/// memory, or is a repair the closed list names in its own file.
#[test]
fn every_tmpfiles_line_the_modules_write_is_for_a_place_in_memory_or_a_named_repair() {
    let mut lines = 0;
    for (golden, text) in &common::goldens() {
        for (file, contents) in tmpfiles_files(text) {
            let manager = if USER_TMPFILES_DIRECTORIES
                .iter()
                .any(|directory| file.starts_with(&format!("{directory}/")))
            {
                Manager::User
            } else {
                Manager::System
            };
            for line in
                atomos_engine::tmpfiles::read(&contents, manager).unwrap_or_else(|refused| {
                    panic!("{golden}: {file}: {}", atomos_error::said(&refused))
                })
            {
                lines += 1;
                let volatile = VOLATILE
                    .iter()
                    .any(|root| line.path == *root || line.path.starts_with(&format!("{root}/")));
                assert!(
                    volatile || RepairDebt::covering(&file, &line.path).is_some(),
                    "{golden}: {file} line {}: {} is neither in memory nor a named repair",
                    line.number,
                    line.path
                );
            }
        }
    }
    // The storage module's goldens hold the state places' lines.
    assert!(lines > 0, "no tmpfiles.d line in any golden");
}

/// The tree a module's golden listing shows: each file with its text, each
/// link and directory, at its mode and owner, and the directories above
/// them, root's.
fn golden_tree(golden: &str) -> Rootfs {
    use atomos_modulekit::rootfs::{Content, Entry, Owner};
    let mut entries: BTreeMap<String, Entry> = BTreeMap::new();
    let mut text: Option<(String, String)> = None;
    for line in golden.lines() {
        let head = line
            .strip_prefix("== ")
            .and_then(|head| head.split_once("  "))
            .and_then(|(path, kind)| {
                let mut parts = kind.rsplitn(3, ", ");
                let (owner, mode, what) = (parts.next()?, parts.next()?, parts.next()?);
                let (uid, gid) = owner.split_once(':')?;
                let owner = Owner {
                    uid: uid.parse().ok()?,
                    gid: gid.parse().ok()?,
                };
                Some((path, what, u32::from_str_radix(mode, 8).ok()?, owner))
            });
        let Some((path, what, mode, owner)) = head else {
            if let Some((_, contents)) = &mut text {
                contents.push_str(line);
                contents.push('\n');
            }
            continue;
        };
        if let Some((path, contents)) = text.take() {
            entries
                .get_mut(&path)
                .expect("the file just listed")
                .content = Content::File(contents.into_bytes());
        }
        let key = path.trim_start_matches('/').to_owned();
        let content = if what == "file" {
            text = Some((key.clone(), String::new()));
            Content::File(Vec::new())
        } else if what == "directory" {
            Content::Directory
        } else {
            Content::Symlink(
                what.strip_prefix("link to ")
                    .unwrap_or_else(|| panic!("{line}: no file, link or directory"))
                    .to_owned(),
            )
        };
        entries.insert(
            key,
            Entry {
                content,
                mode,
                owner,
                xattrs: BTreeMap::new(),
            },
        );
    }
    if let Some((path, contents)) = text {
        entries
            .get_mut(&path)
            .expect("the file just listed")
            .content = Content::File(contents.into_bytes());
    }
    let above: Vec<String> = entries
        .keys()
        .flat_map(|key| {
            key.match_indices('/')
                .map(|(at, _)| key[..at].to_owned())
                .collect::<Vec<_>>()
        })
        .collect();
    for directory in above {
        entries
            .entry(directory)
            .or_insert_with(|| Entry::directory(0o755));
    }
    // Each entry by the writer the build lays it with: what is in
    // systemd's directories by the unit builder's grant, the rest by the
    // tree's checked writer, a directory before what is below it. A file
    // of the directories the kernel is set by is neither a `tmpfiles.d`
    // file nor a unit, nothing the seventeenth rule reads, and the grant
    // to lay one is the system file module's alone: it is left out.
    let mut image = Rootfs::new();
    for (key, entry) in entries {
        let path = format!("/{key}");
        if !matches!(entry.content, Content::Directory)
            && Reserved::of(&path) == Some(Reserved::Kernel)
        {
            continue;
        }
        let laid = if !matches!(entry.content, Content::Directory)
            && atomos_objects::in_systemd_s_directories(&path)
        {
            image.place_unit(&path, entry, common::granted())
        } else {
            image.put(&path, entry)
        };
        laid.unwrap_or_else(|why| panic!("{path}: {why}"));
    }
    image
}

/// The places every golden is judged against: the ESP, and a dataset at
/// each place one may be -- the homes, a person's home a dataset of its
/// own, `/srv`, the services' state and the journal's.
fn golden_places() -> Vec<atomos_engine::tmpfiles::reach::Persistent> {
    [
        ("/efi", None),
        ("/home", Some("tank/home")),
        // storage/a-person's dataset at the person's home (the storage
        // golden of a person, repairaudit): a dataset's top of its own.
        ("/home/ada", Some("data/ada")),
        ("/srv", Some("tank/srv")),
        ("/var/lib", Some("tank/atomos")),
        ("/var/log/journal", Some("tank/atomos-journal")),
    ]
    .into_iter()
    .map(
        |(path, dataset)| atomos_engine::tmpfiles::reach::Persistent {
            path: path.to_owned(),
            what: format!("the persistent place at {path}"),
            dataset: dataset.map(str::to_owned),
        },
    )
    .collect()
}

/// atomos's own units whose commands set a persistent place again at a
/// start, by the unit's file and the first place it reaches: SSH's on the
/// ESP where its host key is sealed to the TPM -- the directory made where
/// it is missing, and a sealing cut short taken away there -- the A-8
/// form, which the seventeenth rule does not read (the coordinator's ruling
/// 1 on the review of tmpfilestyped, 2026-12-27) and which is carried to
/// the study of repairs (repairaudit). The vault's two went with decision
/// 0258 as amended (D-20261223-0242). Any other is a finding of this
/// property, and a row no golden writes is one too.
const OWN_UNITS_ON_PERSISTENT_PLACES: &[(&str, &str)] = &[
    (
        "/etc/systemd/system/atomos-ssh-host-key-directory.service",
        "/efi",
    ),
    (
        "/etc/systemd/system/atomos-ssh-host-key-seal.service",
        "/efi",
    ),
];

/// `golden`'s tree, `image`, judged by the seventeenth rule as the build
/// judges it, and then with every unit it writes read as well: the rule
/// passes, and the units' commands on a persistent place are those of
/// [`OWN_UNITS_ON_PERSISTENT_PLACES`] alone.
fn set_again_judged(golden: &str, image: &Rootfs) -> Result<(), String> {
    let places = golden_places();
    atomos_engine::tmpfiles::set_again::nothing_set_again_at_start(
        image,
        &places,
        &atomos_engine::tmpfiles::set_again::Own::default(),
    )
    .map_err(|carries| format!("{golden}: {}", atomos_error::said(&carries)))?;
    let units: Vec<String> = image
        .entries()
        .keys()
        .filter_map(|key| key.strip_prefix("etc/systemd/system/"))
        .filter_map(|name| {
            let unit = name.split('/').next()?;
            let unit = unit.strip_suffix(".d").unwrap_or(unit);
            unit.contains('.').then(|| unit.to_owned())
        })
        .collect();
    let every = atomos_engine::tmpfiles::set_again::Own {
        files: Vec::new(),
        units,
    };
    let said =
        atomos_engine::tmpfiles::set_again::nothing_set_again_at_start(image, &places, &every)
            .map_err(|carries| format!("{golden}: {}", atomos_error::said(&carries)))?;
    let other: Vec<String> = said
        .iter()
        .filter(|one| {
            !OWN_UNITS_ON_PERSISTENT_PLACES.contains(&(one.file.as_str(), one.place.as_str()))
        })
        .map(|one| format!("{golden}: {} at {}: {}", one.file, one.place, one.said))
        .collect();
    if other.is_empty() {
        Ok(())
    } else {
        Err(other.join("\n"))
    }
}

/// Verifies: REQ-PERM-279. Technique: property -- over every module's
/// golden images, the whole output judged by the seventeenth rule against
/// the persistent places, the ESP among them: nothing is refused, and of
/// atomos's own units, which the rule does not read, only those listed for
/// the study of repairs set a persistent place at a start, each written by
/// a golden. Breakers: a
/// line on `/srv` added to a golden's tree, and a unit of atomos's that
/// makes another directory on the ESP, each fail it.
#[test]
fn every_module_s_whole_output_passes_the_seventeenth_rule() {
    let goldens = common::goldens();
    let mut listed: std::collections::BTreeSet<&(&str, &str)> = std::collections::BTreeSet::new();
    for (golden, text) in &goldens {
        let image = golden_tree(text);
        set_again_judged(golden, &image).unwrap_or_else(|why| panic!("{why}"));
        listed.extend(
            OWN_UNITS_ON_PERSISTENT_PLACES
                .iter()
                .filter(|(unit, _)| image.exists(unit)),
        );
    }
    // Each listed unit is one a golden writes: the list holds no stale row,
    // and the units it excepts are seen.
    assert_eq!(listed.len(), OWN_UNITS_ON_PERSISTENT_PLACES.len());
    let (golden, text) = goldens
        .iter()
        .find(|(golden, _)| golden.starts_with("keyring/"))
        .expect("a keyring golden");
    let mut image = golden_tree(text);
    image
        .write(
            "/etc/tmpfiles.d/atomos-extra.conf",
            b"d /srv/extra 0755 root root -\n",
            0o644,
        )
        .expect("written");
    let why = set_again_judged(golden, &image).expect_err("a line on /srv");
    assert!(why.contains("/srv"), "{why}");
    let mut image = golden_tree(text);
    image
        .place_unit(
            "/etc/systemd/system/atomos-extra.service",
            atomos_modulekit::rootfs::Entry::file(
                "[Service]\nExecStart=/usr/bin/mkdir /efi/EFI/atomos/extra\n",
                0o644,
            ),
            common::granted(),
        )
        .expect("placed");
    let why = set_again_judged(golden, &image).expect_err("another directory on the ESP");
    assert!(why.contains("atomos-extra.service at /efi"), "{why}");
}

/// A path below a place in memory, and the same below a persistent one.
fn paths() -> impl Strategy<Value = (String, String)> {
    (
        proptest::sample::select(&VOLATILE[..]),
        proptest::sample::select(&["/var/lib", "/home/p", "/srv", "/efi", "/etc"][..]),
        proptest::collection::vec("[a-z0-9][a-z0-9._@+-]{0,8}", 1..4),
    )
        .prop_map(|(volatile, persistent, rest)| {
            let rest = rest.join("/");
            (format!("{volatile}/{rest}"), format!("{persistent}/{rest}"))
        })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-PERM-278. Technique: property, metamorphic over the
    /// place -- the same components below a place in memory make a line,
    /// read back by the one reader as written, and below a persistent place
    /// make none.
    #[test]
    fn the_same_line_is_written_in_memory_and_never_on_a_persistent_place((volatile, persistent) in paths()) {
        let place = Place::volatile(&volatile).expect("in memory");
        let mut file = File::volatile("property", "a property").expect("a name");
        file.directory(directory(place, Setting::OnCreation)).expect("a line");
        let lines = atomos_engine::tmpfiles::read(&file.contents(), Manager::System).expect("read back");
        prop_assert!(lines.len() == 1 && lines[0].path == volatile);
        prop_assert!(lines[0].mode.is_some_and(|mode| mode.on_creation && mode.bits == 0o700));
        prop_assert!(Place::volatile(&persistent).is_err());
    }
}
