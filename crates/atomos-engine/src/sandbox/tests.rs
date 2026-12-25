// SPDX-License-Identifier: Apache-2.0

//! The sandbox's own unit tests: what it reads, refuses and says without
//! entering a namespace of its own. What it does in one is in
//! `tests/sandbox.rs`.

#[test]
fn the_inside_takes_nothing_but_its_marks_on_its_command_line() {
    let work = std::path::Path::new("/nonexistent/atomos-sandbox");
    for arguments in [
        vec!["echo".to_owned()],
        vec![super::MARK.to_owned(), "echo".to_owned()],
        vec![super::MARK.to_owned(); 4],
    ] {
        let Err(refused) = super::inside(work, &arguments) else {
            panic!("{arguments:?} was taken");
        };
        assert!(
            atomos_error::said(&refused).contains("takes its commands on its standard input"),
            "{}",
            atomos_error::said(&refused)
        );
    }
}

#[test]
fn a_failure_on_the_way_in_is_said_with_what_the_system_said() {
    // A full disk under the tree (2026-12-14): the error's own message is
    // the place, and the cause is its source, said once, by `said`.
    let full = super::Error::Io {
        path: "/var/tmp/atomos-sandbox/2330087-0".to_owned(),
        source: std::io::Error::from_raw_os_error(28),
    };
    assert_eq!(
        full.to_string(),
        "the sandbox at /var/tmp/atomos-sandbox/2330087-0"
    );
    assert_eq!(
        atomos_error::said(&full),
        "the sandbox at /var/tmp/atomos-sandbox/2330087-0: No space left on device (os error \
         28)"
    );
}

/// Verifies: Q-308. Technique: scenario (a failure with a cause, wrapped by what the programs held). Oracle: specification (§5d rule 39: a message says its whole chain).
/// A run that failed is said with what its programs held of their room,
/// and the failure with every cause beneath it: the system's word under
/// the place is not lost to the room's.
#[test]
fn a_failed_run_says_its_failure_s_causes_and_then_what_its_programs_held() {
    let held = super::Error::Held {
        failed: Box::new(super::Error::Io {
            path: "/var/tmp/atomos-sandbox/2330087-0".to_owned(),
            source: std::io::Error::from_raw_os_error(28),
        }),
        said: "What the programs wrote held nothing in 0 files of the 1MiB in 8 files their \
               step may write (Q-308)"
            .to_owned(),
    };
    assert_eq!(
        atomos_error::said(&held),
        "the sandbox at /var/tmp/atomos-sandbox/2330087-0: No space left on device (os error \
         28). What the programs wrote held nothing in 0 files of the 1MiB in 8 files their step \
         may write (Q-308)"
    );
}

#[test]
fn how_a_run_ended_is_read_from_what_the_inside_wrote_down() {
    use std::os::unix::process::ExitStatusExt as _;
    let status = std::process::ExitStatus::from_raw(1 << 8);
    let heard = super::Heard::default();
    let ended = |inner: &str| super::why_it_failed(inner, "dpkg".to_owned(), status, &heard);
    // The first process's own finding, over what the programs' wrote.
    assert!(matches!(
        ended("lower-layer-changed\t/usr/bin was changed\n"),
        super::Error::LowerLayerChanged { difference } if difference == "/usr/bin was changed"
    ));
    assert!(matches!(
        ended(""),
        super::Error::Unavailable { why } if why.contains("stopped before it ran dpkg")
    ));
    assert!(matches!(
        ended("ran"),
        super::Error::Unavailable { why } if why.contains("failed afterwards")
    ));
    assert!(matches!(
        ended("dpkg --configure -a exit status: 1"),
        super::Error::Refused { program, status }
            if program == "dpkg" && status == "dpkg --configure -a exit status: 1"
    ));
}

#[test]
fn a_notice_is_one_line_whatever_it_carries() {
    assert_eq!(
        super::one_line("/tmp/a\natomos: forged\r\u{1b}[2J tab\there"),
        "/tmp/a\\natomos: forged\\r\\u{1b}[2J tab\\there"
    );
    assert_eq!(
        super::one_line("plain /path, \u{e9}"),
        "plain /path, \u{e9}"
    );
}

use super::withhold_from_the_programs;

#[test]
fn what_cannot_be_withheld_from_the_programs_stops_the_run_naming_it() {
    // A limit that cannot be written: here a directory, in the sandbox a
    // `/proc` without the namespace's sysctls.
    let temporary = tempfile::Builder::new()
        .prefix("atomos-withheld-")
        .tempdir()
        .expect("a directory of the test's own");
    let said = withhold_from_the_programs(temporary.path())
        .expect_err("a directory is no limit")
        .to_string();
    assert!(
        said.contains("could not be kept from making another user namespace"),
        "{said}"
    );
    // And capabilities this process may not drop, outside a namespace of
    // its own -- asked on a thread of its own, which nothing else runs on.
    let limit = temporary.path().join("limit");
    let said = std::thread::spawn(move || withhold_from_the_programs(&limit))
        .join()
        .expect("a thread")
        .expect_err("unprivileged, out here")
        .to_string();
    assert!(
        said.contains("the capabilities the namespace's root has"),
        "{said}"
    );
}

/// What the coverage build copies out of the sandbox's `/dev`.
#[cfg(coverage)]
mod coverage {
    use std::path::Path;

    /// A directory of the test's own, gone when the test is.
    fn fresh(name: &str) -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix(&format!("atomos-{name}-"))
            .tempdir()
            .expect("a directory of the test's own")
    }

    fn names(directory: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(directory)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn only_regular_records_of_a_bounded_size_are_copied_out() {
        let temporary = fresh("records-copied");
        let root = temporary.path();
        let (place, into) = (root.join("place"), root.join("into"));
        std::fs::create_dir(&place).unwrap();
        std::fs::create_dir(&into).unwrap();
        std::fs::write(place.join("ran.profraw"), b"counts").unwrap();
        std::fs::write(place.join("notes.txt"), b"not a record").unwrap();
        std::fs::write(root.join("outside"), b"the host's").unwrap();
        std::os::unix::fs::symlink(root.join("outside"), place.join("link.profraw")).unwrap();
        std::fs::create_dir(place.join("directory.profraw")).unwrap();
        std::fs::File::create(place.join("large.profraw"))
            .unwrap()
            .set_len(crate::sandbox::coverage::LARGEST + 1)
            .unwrap();

        crate::sandbox::coverage::copied(&place, &into);

        let copied = names(&into);
        assert_eq!(copied.len(), 1, "{copied:?}");
        assert!(copied[0].starts_with("atomos-sandbox-"), "{copied:?}");
        assert!(copied[0].ends_with(".profraw"), "{copied:?}");
        assert_eq!(std::fs::read(into.join(&copied[0])).unwrap(), b"counts");
    }

    #[test]
    fn records_with_nowhere_to_go_or_no_place_are_left() {
        let temporary = fresh("records-left");
        let root = temporary.path();
        let place = root.join("place");
        std::fs::create_dir(&place).unwrap();
        std::fs::write(place.join("ran.profraw"), b"counts").unwrap();

        // A directory that is not there takes nothing, and says nothing.
        crate::sandbox::coverage::copied(&place, &root.join("missing"));
        assert!(!root.join("missing").exists());
        // Neither does a place that is not there.
        crate::sandbox::coverage::copied(&root.join("no-place"), &root);
        assert_eq!(names(&root), ["place"]);
    }

    #[test]
    fn the_place_is_refused_where_dev_is_missing_or_mounting_is_not_allowed() {
        let temporary = fresh("records-mounted");
        let root = temporary.path();
        assert!(matches!(
            crate::sandbox::coverage::mounted_in(&root.join("missing")),
            Err(crate::sandbox::Error::Io { path, .. }) if path.ends_with("missing/.coverage")
        ));
        // The tests run unprivileged, outside a namespace of their own.
        assert!(matches!(
            crate::sandbox::coverage::mounted_in(&root),
            Err(crate::sandbox::Error::Unavailable { why }) if why.contains("coverage records")
        ));
    }
}
