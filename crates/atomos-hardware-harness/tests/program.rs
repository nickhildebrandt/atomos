// SPDX-License-Identifier: Apache-2.0

//! What `atomos-hardware-harness` says to its command line, short of asking
//! a claim -- which would ask the machine the test runs on: to `--version`
//! the one line every atomos program says (decision 0068); to `list` its
//! claims; to a command line that does not read, why, with exit code 2.
//! And what it is linked against: the C library's own parts -- libc, its
//! maths library and GCC's unwinder -- and the two decompressors of
//! journald's fields, liblzma and libzstd, which every Debian 13 machine
//! has, dpkg pre-depending on them, so that the one file runs on any of
//! them it is copied to (decision 0263).

use atomos_testkit::run::Run;

const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-hardware-harness");

#[test]
fn the_program_says_its_version_and_the_commit_it_was_built_from() {
    let out = Run::new(PROGRAM)
        .args(["--version"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!(
            "{}\n",
            atomos_version::Identity::of("atomos-hardware-harness")
        )
    );
}

#[test]
fn the_program_lists_every_claim_a_line() {
    let out = Run::new(PROGRAM)
        .args(["list"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "suspend\npower\nthermal\ngpu\nrenderer\ncursor-plane\npointer-latency\ntouchpad-latency\noverview\nwindow-switcher\nfiles-resize\nfiles-resize-reference\nlid\ncamera\nsound\nwifi\nrollback-trial\nrollback\nidle-lit\nidle-blanked\nattack-surface\napp-memory\ncapture firmware\ncapture display\ncapture frames\ncapture input\ncapture power\ncapture kms\ncapture suspend\ncapture gestures\ncapture tpm\ncapture variables\ncapture sound\ncapture camera\ncapture wifi\ncapture bluetooth\ncapture devices\ncapture kdf\n"
    );
    assert_eq!(String::from_utf8_lossy(&out.stderr), "");
}

#[test]
fn the_program_writes_the_gestures_script_for_the_seconds_it_is_given() {
    let out = Run::new(PROGRAM)
        .args(["script", "--seconds", "60"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(out.status.success(), "{out:?}");
    let script = String::from_utf8_lossy(&out.stdout);
    assert!(
        script.starts_with("For 60 seconds from the moment the recording starts"),
        "{script}"
    );
    assert_eq!(script.lines().count(), 9, "{script}");
    assert_eq!(String::from_utf8_lossy(&out.stderr), "");
}

#[test]
fn a_command_line_that_does_not_read_ends_with_two_and_says_why() {
    let out = Run::new(PROGRAM)
        .args(["hibernate"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert_eq!(String::from_utf8_lossy(&out.stdout), "");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "atomos-hardware-harness: no claim is called \"hibernate\"\n"
    );
}

#[test]
fn the_program_links_the_c_library_s_own_parts_journald_s_decompressors_and_openssl() {
    // Debian's liblzma and libzstd for the `renderer` claim's journal
    // files, and OpenSSL for `capture kdf`'s Argon2id, through
    // atomos-cryptography (decision 0263, amended 2026-12-23): libcrypto
    // and the libssl the OpenSSL binding links beside it, one Debian
    // package (`libssl3t64`); nothing else a machine under test would have
    // to carry.
    let linked = atomos_testkit::linked::read(PROGRAM).expect("the program");
    assert_eq!(linked.loader.as_deref(), Some("ld-linux-x86-64.so.2"));
    assert_eq!(
        linked.libraries,
        [
            "libc.so.6",
            "libcrypto.so.3",
            "libgcc_s.so.1",
            "liblzma.so.5",
            "libm.so.6",
            "libssl.so.3",
            "libzstd.so.1"
        ]
    );
}

/// Verifies: the harness takes atomos-activation without its GIO half
/// (`default-features = false`), so that the program a person's app is
/// opened by links no GLib (decision 0263, D-20261226-2224). Cargo unifies
/// a crate's features over everything one build compiles, where another
/// member takes the GIO half, so the manifest's word proves nothing of the
/// program built: what it needs is read from the program itself.
/// Technique: inspection of the built program's dynamic section. Oracle:
/// the ELF specification's `DT_NEEDED` entries, as the loader reads them.
#[test]
fn the_program_built_links_no_gio_and_no_glib() {
    let linked = atomos_testkit::linked::read(PROGRAM).expect("the program");
    let glib: Vec<&String> = linked
        .libraries
        .iter()
        .filter(|library| {
            ["libgio-", "libglib-", "libgobject-", "libgmodule-"]
                .iter()
                .any(|prefix| library.starts_with(prefix))
        })
        .collect();
    assert_eq!(glib, Vec::<&String>::new(), "{:?}", linked.libraries);
}

#[test]
fn a_claim_asked_of_a_laid_out_machine_answers_its_record_and_says_the_journal_was_not_there() {
    // A machine with no camera at all: the claim fails, and says why.
    let directory = tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let out = Run::new(PROGRAM)
        .args(["camera", "--root"])
        .args([directory.path()])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let said = String::from_utf8_lossy(&out.stdout);
    let record: serde_json::Value = serde_json::from_str(said.trim_end()).expect("one JSON line");
    assert_eq!(record["claim"], "camera");
    assert_eq!(record["verdict"], "failed");
    assert!(said.ends_with("}\n") && said.lines().count() == 1, "{said}");
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .starts_with("atomos-hardware-harness: the record was not said to the journal: "),
        "{out:?}"
    );
}

#[test]
fn a_capture_asked_of_a_laid_out_machine_answers_its_record() {
    // A machine with no display: the capture has nothing to record, and
    // says so; no archive is written.
    let directory = tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let out = Run::new(PROGRAM)
        .args(["capture", "display", "--root"])
        .args([directory.path()])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let said = String::from_utf8_lossy(&out.stdout);
    let record: serde_json::Value = serde_json::from_str(said.trim_end()).expect("one JSON line");
    assert_eq!(record["claim"], "capture-display");
    assert_eq!(record["verdict"], "unmet");
    assert!(
        !directory
            .path()
            .join("run/atomos-hardware-harness/capture-display.tar")
            .exists()
    );
}

/// Verifies: what the program writes in its directory on a machine is
/// root's alone -- every file 0600, every directory 0700 -- so that the
/// directory's mode, 0711 as `cargo xtask hardware` makes it, opens nothing
/// to the person but the program by its exact path (decision 0263, the
/// coordinator's ruling of 2026-12-27). Technique: scenario -- a capture
/// that writes its archive there, the directory made as the controller
/// makes it -- and an invariant over every entry written. Oracle: the
/// modes stat(2) reads.
#[test]
fn every_file_the_program_writes_in_its_directory_is_root_s_alone() {
    use std::os::unix::fs::PermissionsExt as _;

    let directory = tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let root = directory.path();
    let place = root.join("run/atomos-hardware-harness");
    std::fs::create_dir_all(&place).expect("its directory");
    std::fs::set_permissions(&place, std::fs::Permissions::from_mode(0o711)).expect("its mode");
    for (path, text) in [
        ("proc/sys/kernel/hostname", "elitebook-7\n"),
        ("sys/class/thermal/thermal_zone0/type", "x86_pkg_temp\n"),
    ] {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("laid out");
        std::fs::write(path, text).expect("laid out");
    }
    let out = Run::new(PROGRAM)
        .args(["capture", "power", "--root"])
        .args([root])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let mode = |path: &std::path::Path| {
        std::fs::symlink_metadata(path)
            .expect("written")
            .permissions()
            .mode()
            & 0o7777
    };
    let mut open = vec![place.clone()];
    let mut written = Vec::new();
    while let Some(next) = open.pop() {
        for entry in std::fs::read_dir(&next).expect("its directory read") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                assert_eq!(mode(&path), 0o700, "{}", path.display());
                open.push(path.clone());
            } else {
                assert_eq!(mode(&path), 0o600, "{}", path.display());
            }
            written.push(path);
        }
    }
    assert_eq!(written, [place.join("capture-power.tar")]);
    assert_eq!(mode(&place), 0o711);
}
