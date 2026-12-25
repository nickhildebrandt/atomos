// SPDX-License-Identifier: Apache-2.0

//! The sandbox's own pieces held to their words: its command line, how a
//! run ended, what it notices and says, and what the log says of a
//! recipe it built -- beside the real sandbox's tests in `tests/sandbox.rs`.

#![cfg(test)]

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
    // Typed by the step, as every failure after the mapping is: a part
    // that ended without saying its step is one inside the namespaces,
    // and a failure after the programs is the tree's handing back.
    assert!(matches!(
        ended(""),
        super::Error::SetUp { step: super::Step::Inside, errno: None, why }
            if why.contains("stopped before it ran dpkg")
    ));
    assert!(matches!(
        ended("ran"),
        super::Error::SetUp { step: super::Step::HandedBack, errno: None, why }
            if why.contains("failed afterwards")
    ));
    assert!(matches!(
        ended("dpkg --configure -a exit status: 1"),
        super::Error::Refused { program, status }
            if program == "dpkg" && status == "dpkg --configure -a exit status: 1"
    ));
}

/// Verifies: REQ-OUT-2. Technique: decision-table (a notice carrying a
/// line feed, a carriage return and ESC, one carrying none, and lines
/// that are no notice). Oracle: round trip (what the build reads back
/// is what the sandbox said).
/// Requirement: the log says of a recipe built in the sandbox each
/// command under the grant's holder, by name, then its outcome -- the
/// output handed back, or the refusal with what the programs said last
/// (CONTRIBUTING §15.11; roadmap M24.6; the coordinator's 2026-12-27
/// ruling (A') on grantdoorsthree's fold). Technique: one outcome of each
/// kind, as the sandbox makes them: an output tree, and the refusal
/// `why_it_failed` makes of a program that wrote on both its streams and
/// failed. Oracle: the whole logged text.
#[test]
fn a_recipe_s_build_is_said_under_its_holder_with_how_it_ended() {
    use std::os::unix::process::ExitStatusExt as _;
    const HOLDER: &str = "the build facility's grant (CONTRIBUTING §15.11)";
    let commands = [vec![
        "env".to_owned(),
        "-C".to_owned(),
        "/build".to_owned(),
        "clang-19".to_owned(),
        "-c".to_owned(),
        "s.c".to_owned(),
        "-o".to_owned(),
        "/out/s.o".to_owned(),
    ]];
    let took = std::time::Duration::from_millis(1200);
    let mut output = super::Rootfs::new();
    output
        .write("/s.o", b"\x7fELF", 0o644)
        .expect("a tree the image can hold");
    assert_eq!(
        super::recipe_said(&HOLDER, &commands, &Ok(output), took),
        [
            "in the recipe's sandbox, under the build facility's grant (CONTRIBUTING \
             §15.11): env -C /build clang-19 -c s.c -o /out/s.o",
            "the recipe's sandbox handed back its output, 1 path, in 1.2s",
        ]
    );
    // The inside writes down the command and how it ended; the
    // programs' standard output and error both reach the sandbox's, the
    // last of their lines kept.
    let heard = super::Heard {
        programs: [
            "s.c:1: written on standard output",
            "s.c:2: error: written on standard error",
        ]
        .map(str::to_owned)
        .into(),
        own: Vec::new(),
        failed: None,
    };
    let failed = super::why_it_failed(
        "env -C /build clang-19 -c s.c -o /out/s.o exit status: 1",
        "env".to_owned(),
        std::process::ExitStatus::from_raw(1 << 8),
        &heard,
    );
    assert_eq!(
        super::recipe_said(&HOLDER, &commands, &Err(failed), took),
        [
            "in the recipe's sandbox, under the build facility's grant (CONTRIBUTING \
             §15.11): env -C /build clang-19 -c s.c -o /out/s.o",
            "the recipe's sandbox refused in 1.2s: env in the sandbox: env -C /build clang-19 \
             -c s.c -o /out/s.o exit status: 1; the last the programs said:\n    s.c:1: \
             written on standard output\n    s.c:2: error: written on standard error",
        ]
    );
}

#[test]
fn a_notice_is_one_line_whatever_it_carries_and_read_back_as_it_was() {
    // The line as `notice` writes it.
    let noticed = |text: &str| {
        format!(
            "{}{}",
            super::NOTICE,
            atomos_terminal_text::Foreign::from(text).quoted()
        )
    };
    let forged = "/tmp/a\natomos: forged\r\u{1b}[2J tab\there";
    let line = noticed(forged);
    assert_eq!(
        line,
        "atomos: \"/tmp/a\\natomos: forged\\r\\x1b[2J tab\\there\""
    );
    assert_eq!(super::notice_of(&line).as_deref(), Some(forged.as_bytes()));
    let plain = noticed("plain /path, \u{e9}");
    assert_eq!(plain, "atomos: \"plain /path, \u{e9}\"");
    assert_eq!(super::notice_of("atomos: unquoted"), None);
    assert_eq!(super::notice_of("error: \"quoted\""), None);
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
    fn the_records_go_beside_the_profile_and_nowhere_without_one() {
        let temporary = fresh("records-out");
        let root = temporary.path();
        let (dev, into) = (root.join("dev"), root.join("into"));
        std::fs::create_dir_all(dev.join(".coverage")).unwrap();
        std::fs::create_dir(&into).unwrap();
        std::fs::write(dev.join(".coverage/ran.profraw"), b"counts").unwrap();

        // No record named: nothing is copied.
        crate::sandbox::coverage::copied_out(&dev, None);
        assert_eq!(names(&into), [] as [String; 0]);
        // Named: the record lands beside it.
        let profile = into.join("atomos-1-2.profraw");
        crate::sandbox::coverage::copied_out(&dev, Some(profile.as_os_str()));
        let copied = names(&into);
        assert_eq!(copied.len(), 1, "{copied:?}");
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

/// Verifies: REQ-PERM-192. Technique: boundary value analysis (a file
/// within the bound, one that reaches it inside a line, one that reaches
/// it with no whole line; one that cannot be read). Oracle: the record's
/// own rule -- read to the bound at most, to the last whole line within
/// it, and nothing where it cannot be read.
#[test]
fn what_was_left_is_read_to_its_bound_and_no_further_than_a_whole_line() {
    /// A file whose read fails.
    struct Unreadable;
    impl std::io::Read for Unreadable {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("unreadable"))
        }
    }
    assert_eq!(super::read_to_a_bound(&b"a\nb\n"[..], 8), b"a\nb\n");
    assert_eq!(super::read_to_a_bound(&b"a\nbcdefgh\n"[..], 4), b"a\n");
    assert_eq!(super::read_to_a_bound(&b"abcdefgh\n"[..], 4), b"");
    assert_eq!(super::read_to_a_bound(Unreadable, 4), b"");
}
