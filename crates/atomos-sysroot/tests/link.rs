// SPDX-License-Identifier: Apache-2.0

//! What a build script says to cargo to link against the sysroot
//! (`atomos_sysroot::link`), and what the linker then takes.
//!
//! - **Pointed at the sysroot alone:** the linker's directory holds a link
//!   to each library of the sysroot and nothing else, and each library
//!   linked is named by its pinned file's SHA-256; the sysroot is held to
//!   its pins before the directory is made.
//! - **Refused in one sentence:** a sysroot missing or changed, a library
//!   no component lays, a build given no sysroot -- each ends the build
//!   with one line naming the command that lays it.
//! - **The real one:** the sysroot `.cargo/config.toml` names, laid by the
//!   CI's driver before any stage that compiles, is its pins byte for byte;
//!   and a program rustc links as cargo hands it a build script's lines is
//!   linked against the sysroot's library, never a library of the machine's
//!   of the same name searched before it (the breaker: the same link by the
//!   plain name takes the machine's).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use atomos_sysroot::laid::{self, Content, Made};
use atomos_sysroot::pin::Pin;
use atomos_sysroot::{
    LINKED, SETUP, Unlinkable, VARIABLE, components, directives, link, linked_name, said, verified,
};

/// A component of two libraries, a header and the links a linker and the
/// loader look for.
fn made() -> BTreeMap<String, Content> {
    let file = |bytes: &[u8], mode| Content::File {
        bytes: bytes.to_vec(),
        mode,
    };
    BTreeMap::from([
        (
            "usr/include/libzfs/libzfs.h".to_owned(),
            file(b"/* libzfs */\n", 0o644),
        ),
        (
            "usr/lib/x86_64-linux-gnu/libzfs.so".to_owned(),
            Content::Link("libzfs.so.7.0.0".to_owned()),
        ),
        (
            "usr/lib/x86_64-linux-gnu/libzfs.so.7".to_owned(),
            Content::Link("libzfs.so.7.0.0".to_owned()),
        ),
        (
            "usr/lib/x86_64-linux-gnu/libzfs.so.7.0.0".to_owned(),
            file(b"\x7fELF libzfs", 0o755),
        ),
        (
            "usr/lib/x86_64-linux-gnu/libnvpair.so".to_owned(),
            Content::Link("libnvpair.so.3.1.0".to_owned()),
        ),
        (
            "usr/lib/x86_64-linux-gnu/libnvpair.so.3.1.0".to_owned(),
            file(b"\x7fELF libnvpair", 0o755),
        ),
        (
            "usr/lib/x86_64-linux-gnu/pkgconfig/libzfs.pc".to_owned(),
            file(b"Name: libzfs\n", 0o644),
        ),
    ])
}

/// The component's pin, and a sysroot laid from it in `directory`.
fn laid(directory: &Path) -> (Pin, PathBuf) {
    let made = made();
    let entries = made
        .iter()
        .map(|(path, content)| (path.clone(), content.entry()))
        .collect();
    let pin = Pin::new("openzfs", "2.4.5", [0x2a; 32], entries);
    let root = directory.join("sysroot");
    laid::lay(
        &root,
        &[Made {
            pin: &pin,
            made: &made,
            step_address: pin.step_address,
        }],
    )
    .expect("laid");
    (pin, root)
}

#[test]
fn a_link_is_held_to_the_components_that_lay_its_libraries_alone() {
    // Requirement: a build that links libzfs neither waits for the
    // firmware's component nor follows its files (ovmfsipi's review,
    // finding 4). Technique: a sysroot laid with OpenZFS alone, the
    // firmware's pin beside it and none of its files laid. Oracle: the pins
    // -- the link is made, and no line names a file of the firmware's.
    let directory = tempfile::tempdir().expect("a directory");
    let (pin, root) = laid(directory.path());
    let firmware = Pin::new(
        "ovmf",
        "60c71ec6935d309e7fb85b0ec2342cc44046840a",
        [0x2b; 32],
        BTreeMap::from([(
            "usr/share/OVMF/OVMF_CODE_4M.secboot.fd".to_owned(),
            Content::File {
                bytes: b"firmware".to_vec(),
                mode: 0o644,
            }
            .entry(),
        )]),
    );
    let out = directory.path().join("out");
    let lines = directives(&[pin, firmware], &["zfs"], (&root, &out))
        .expect("linkable with the firmware not laid");
    assert!(lines.iter().all(|line| !line.contains("OVMF")), "{lines:?}");
    assert!(
        lines.iter().any(|line| line
            == &format!(
                "cargo:rerun-if-changed={}",
                root.join("usr/lib/x86_64-linux-gnu/libzfs.so.7.0.0")
                    .display()
            )),
        "{lines:?}"
    );
}

#[test]
fn the_linker_is_pointed_at_links_to_the_sysroot_s_libraries_and_nothing_else() {
    // Requirement: cargo links through the sysroot alone (zfssysroot, item
    // 3). Technique: the directives of a laid sysroot, read back. Oracle:
    // cargo's build script protocol, and the pin's library paths.
    let directory = tempfile::tempdir().expect("a directory");
    let (pin, root) = laid(directory.path());
    let out = directory.path().join("out");
    let lines = directives(
        std::slice::from_ref(&pin),
        &["zfs", "nvpair"],
        (&root, &out),
    )
    .expect("linkable");
    let view = out.join(LINKED);
    let sha256 = |file: &str| match &pin.entries[file] {
        atomos_sysroot::pin::Entry::File { sha256, .. } => *sha256,
        atomos_sysroot::pin::Entry::Link { .. } => panic!("{file} is a file"),
    };
    let libraries = root.join("usr/lib/x86_64-linux-gnu");
    let (zfs, nvpair) = (
        linked_name("zfs", &sha256("usr/lib/x86_64-linux-gnu/libzfs.so.7.0.0")),
        linked_name(
            "nvpair",
            &sha256("usr/lib/x86_64-linux-gnu/libnvpair.so.3.1.0"),
        ),
    );
    assert_eq!(
        zfs,
        format!(
            "libzfs-{}.so",
            atomos_hexadecimal::encode(sha256("usr/lib/x86_64-linux-gnu/libzfs.so.7.0.0"))
        )
    );
    assert_eq!(lines[0], format!("cargo:rerun-if-env-changed={VARIABLE}"));
    assert_eq!(
        lines[lines.len() - 3..],
        [
            format!("cargo:rustc-link-search=native={}", view.display()),
            format!("cargo:rustc-link-lib=dylib:+verbatim={zfs}"),
            format!("cargo:rustc-link-lib=dylib:+verbatim={nvpair}"),
        ],
        "the one directory the linker is pointed at, and each library by its file's own name"
    );
    assert_eq!(
        lines
            .iter()
            .filter(|line| line.starts_with("cargo:rustc-link-search="))
            .count(),
        1
    );
    for path in pin.entries.keys() {
        assert!(
            lines.contains(&format!(
                "cargo:rerun-if-changed={}",
                root.join(path).display()
            )),
            "{path}"
        );
    }
    let mut names: Vec<(String, PathBuf)> = std::fs::read_dir(&view)
        .expect("the directory")
        .map(|entry| {
            let entry = entry.expect("an entry");
            (
                entry.file_name().to_string_lossy().into_owned(),
                std::fs::read_link(entry.path()).expect("a link"),
            )
        })
        .collect();
    names.sort();
    let mut expected: Vec<(String, PathBuf)> = [
        "libnvpair.so",
        "libnvpair.so.3.1.0",
        "libzfs.so",
        "libzfs.so.7",
        "libzfs.so.7.0.0",
    ]
    .map(|name| (name.to_owned(), libraries.join(name)))
    .into_iter()
    .chain([
        (zfs.clone(), libraries.join("libzfs.so.7.0.0")),
        (nvpair, libraries.join("libnvpair.so.3.1.0")),
    ])
    .collect();
    expected.sort();
    assert_eq!(
        names, expected,
        "each library of the sysroot by the loader's names, each linked one by its file's, and no other file"
    );
    assert_eq!(
        std::fs::read(view.join(&zfs)).expect("through the link"),
        b"\x7fELF libzfs"
    );
    // Made anew each time: a second run finds the first's and replaces it.
    directives(std::slice::from_ref(&pin), &["zfs"], (&root, &out)).expect("again");
}

#[test]
fn a_library_a_component_lays_in_both_directories_is_linked_from_multiarch() {
    // Requirement: a component of the line's layout (`usr/lib`) beside
    // Debian's multiarch one is linked as the loader would find it, the
    // multiarch file first, and the directory is still made (roadmap M24.8,
    // amended 2026-12-30). Technique: one name laid in both directories.
    // Oracle: `Pin::library`, which takes multiarch's first.
    let directory = tempfile::tempdir().expect("a directory");
    let file = |bytes: &[u8]| Content::File {
        bytes: bytes.to_vec(),
        mode: 0o755,
    };
    let made = BTreeMap::from([
        ("usr/lib/libz.so.1".to_owned(), file(b"\x7fELF line")),
        (
            "usr/lib/libavutil.so".to_owned(),
            Content::Link("libavutil.so.61".to_owned()),
        ),
        (
            "usr/lib/libavutil.so.61".to_owned(),
            file(b"\x7fELF avutil"),
        ),
        (
            "usr/lib/x86_64-linux-gnu/libz.so.1".to_owned(),
            file(b"\x7fELF multiarch"),
        ),
    ]);
    let entries = made
        .iter()
        .map(|(path, content)| (path.clone(), content.entry()))
        .collect();
    let pin = Pin::new("ffmpeg", "9.1", [0x2b; 32], entries);
    let root = directory.path().join("sysroot");
    laid::lay(
        &root,
        &[Made {
            pin: &pin,
            made: &made,
            step_address: pin.step_address,
        }],
    )
    .expect("laid");
    let out = directory.path().join("out");
    directives(std::slice::from_ref(&pin), &["avutil"], (&root, &out)).expect("linkable");
    let view = out.join(LINKED);
    assert_eq!(
        std::fs::read_link(view.join("libz.so.1")).expect("a link"),
        root.join("usr/lib/x86_64-linux-gnu/libz.so.1")
    );
    assert_eq!(
        std::fs::read_link(view.join("libavutil.so.61")).expect("a link"),
        root.join("usr/lib/libavutil.so.61")
    );
}

#[test]
fn a_changed_sysroot_an_unknown_library_or_none_ends_the_build_in_one_sentence() {
    // Requirement: a missing or stale sysroot fails with one sentence
    // naming the command that lays it (zfssysroot, item 3). Technique: one
    // case per refusal. Oracle: cargo's `cargo::error=` directive, one line.
    let directory = tempfile::tempdir().expect("a directory");
    let (pin, root) = laid(directory.path());
    let out = directory.path().join("out");
    let pins = std::slice::from_ref(&pin);

    let unknown = directives(pins, &["zfs", "zpool"], (&root, &out)).expect_err("refused");
    assert!(matches!(&unknown, Unlinkable::Unknown(library) if library == "zpool"));

    std::fs::write(
        root.join("usr/lib/x86_64-linux-gnu/libzfs.so.7.0.0"),
        b"\x7fELF libzfX",
    )
    .expect("one byte changed");
    let stale = directives(pins, &["zfs"], (&root, &out)).expect_err("refused");
    assert!(matches!(stale, Unlinkable::Stale(_)), "{stale:?}");
    let lines = said(Err(stale));
    assert_eq!(lines.len(), 1, "{lines:?}");
    let line = &lines[0];
    assert!(line.starts_with("cargo::error=the sysroot cannot be linked against: "));
    assert!(line.contains("libzfs.so.7.0.0"), "{line}");
    assert!(line.ends_with(&format!("; `{SETUP}` lays it")), "{line}");
    assert!(!line.contains('\n'));

    let lines = said(Ok(vec!["cargo:rerun-if-env-changed=X".to_owned()]));
    assert_eq!(lines, ["cargo:rerun-if-env-changed=X"]);

    // A build given no sysroot, or no `OUT_DIR`, names the variable.
    let given = |names: &'static [&'static str], at: PathBuf| {
        move |variable: &'static str| {
            names
                .contains(&variable)
                .then(|| at.clone().into_os_string())
        }
    };
    for (names, unset) in [(&["OUT_DIR"][..], VARIABLE), (&[VARIABLE][..], "OUT_DIR")] {
        let lines = link(&["zfs"], given(names, out.clone()));
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].starts_with(&format!(
                "cargo::error=the sysroot cannot be linked against: {unset} is not set"
            )),
            "{lines:?}"
        );
    }
    // Both given: the pins this crate carries, held to a sysroot that is
    // none of theirs -- the first of them, FFmpeg's, refused.
    let lines = link(&["zfs"], given(&[VARIABLE, "OUT_DIR"], root.clone()));
    assert!(
        lines[0].starts_with("cargo::error=the sysroot cannot be linked against: ffmpeg's "),
        "{lines:?}"
    );
    // A test is no build script: cargo gives it no `OUT_DIR`.
    assert!(link(&["zfs"], std::env::var_os)[0].contains("OUT_DIR is not set"));

    // What the program says before anything compiles: no sysroot named,
    // one named empty, and one that is not its pins.
    assert!(matches!(
        verified(given(&[], root.clone())),
        Err(Unlinkable::Unnamed(VARIABLE))
    ));
    assert!(matches!(
        verified(|name| (name == VARIABLE).then(std::ffi::OsString::new)),
        Err(Unlinkable::Unnamed(VARIABLE))
    ));
    assert!(matches!(
        verified(given(&[VARIABLE], root.clone())),
        Err(Unlinkable::Stale(_))
    ));
}

#[test]
fn a_library_asked_for_twice_is_refused_by_its_link() {
    // Requirement: every failure says where. Technique: the one library
    // asked for twice, so that its two links collide (two components that
    // lay one library no longer do: the first lays it, and the link is held
    // to that one alone). Oracle: the link's path.
    let directory = tempfile::tempdir().expect("a directory");
    let (pin, root) = laid(directory.path());
    let out = directory.path().join("out");
    let refused = directives(&[pin], &["zfs", "zfs"], (&root, &out)).expect_err("refused");
    assert!(
        matches!(&refused, Unlinkable::Linked { path, .. } if *path == out.join(LINKED)),
        "{refused:?}"
    );
    assert!(said(Err(refused))[0].contains(&format!("making {}", out.join(LINKED).display())));
}

/// The sysroot `.cargo/config.toml` names, which cargo gives every program
/// it runs.
fn sysroot() -> PathBuf {
    PathBuf::from(std::env::var_os(VARIABLE).expect("cargo names the sysroot"))
}

#[test]
fn the_sysroot_laid_for_this_build_is_every_component_s_pin() {
    // Requirement: the sysroot is laid and verified before anything
    // compiles (zfssysroot, items 1 and 3). Technique: the real sysroot,
    // held to the real pins. Oracle: the pins, by every file's SHA-256.
    let laid = verified(std::env::var_os)
        .unwrap_or_else(|stale| panic!("{}; `{SETUP}` lays it", atomos_error::said(&stale)));
    assert_eq!(laid, sysroot());
}

/// `source`, compiled by the C compiler into `output`, with `arguments`
/// after: whether it linked.
#[expect(
    clippy::disallowed_macros,
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn compiled(directory: &Path, source: &str, output: &Path, arguments: &[&str]) -> bool {
    let file = directory.join(format!(
        "{}.c",
        output.file_name().expect("a name").to_string_lossy()
    ));
    std::fs::write(&file, source).expect("written");
    let ran = atomos_testkit::run::command("cc")
        .arg(&file)
        .arg("-o")
        .arg(output)
        .args(arguments)
        .output()
        .expect("the C compiler runs");
    if !ran.status.success() {
        eprintln!("{}", String::from_utf8_lossy(&ran.stderr));
    }
    ran.status.success()
}

/// What rustc is given for `lines`, a build script's: each search path and
/// each library, as cargo hands them on (`-L native=...`, `-l
/// dylib:+verbatim=...`).
fn handed(lines: &[String]) -> Vec<String> {
    lines
        .iter()
        .filter_map(|line| {
            let (option, value) = line
                .strip_prefix("cargo:rustc-link-search=")
                .map(|value| ("-L", value))
                .or_else(|| {
                    line.strip_prefix("cargo:rustc-link-lib=")
                        .map(|value| ("-l", value))
                })?;
            Some([option.to_owned(), value.to_owned()])
        })
        .flatten()
        .collect()
}

/// A program calling `libzfs_core_init`, compiled and linked by rustc --
/// with the linker cargo links with -- into `output`, searching `first`
/// before what `lines` say, and linking as they say or, `by_name`, by the
/// plain name instead: the sonames it needs, as its ELF says them.
fn linked(
    work: &Path,
    output: &Path,
    first: &Path,
    (lines, by_name): (&[String], bool),
) -> Vec<String> {
    let source = work.join("probe.rs");
    std::fs::write(
        &source,
        "unsafe extern \"C\" {\n    safe fn libzfs_core_init() -> i32;\n}\n\n\
         fn main() {\n    std::process::exit(libzfs_core_init());\n}\n",
    )
    .expect("written");
    let arguments = handed(lines).into_iter().map(|argument| {
        if by_name && argument.starts_with("dylib:+verbatim=") {
            "dylib=zfs_core".to_owned()
        } else {
            argument
        }
    });
    let ran = atomos_testkit::run::command("rustc")
        .args(["--edition", "2024", "--crate-type", "bin", "-o"])
        .arg(output)
        .arg(&source)
        .arg("-L")
        .arg(format!("native={}", first.display()))
        .args(arguments)
        .output()
        .expect("rustc runs");
    assert!(
        ran.status.success(),
        "{}",
        String::from_utf8_lossy(&ran.stderr)
    );
    atomos_elf::read(&std::fs::read(output).expect("linked"))
        .expect("a program")
        .needed
}

#[test]
fn a_program_links_the_sysroot_s_library_and_never_the_machine_s_of_the_same_name() {
    // Requirement: host packages of the same name are never used
    // (zfssysroot, Tests: the breaker). Technique: a library of the very
    // file name the linker looks for, `libzfs_core.so`, with another
    // soname, in a directory searched *before* the sysroot's -- as the
    // machine's own are where another crate's build script names them.
    // Oracle: rustc, linking as cargo has it link from what `directives`
    // says, and the program's DT_NEEDED as its ELF says it.
    let directory = tempfile::tempdir().expect("a directory");
    let work = directory.path();
    let host = work.join("host");
    std::fs::create_dir_all(&host).expect("made");
    assert!(compiled(
        work,
        "int libzfs_core_init(void) { return 1; }\n",
        &host.join("libzfs_core.so"),
        &["-shared", "-fPIC", "-Wl,-soname,libzfs_core.so.1"],
    ));
    let lines = directives(
        &components().expect("the pins read"),
        &["zfs_core"],
        (&sysroot(), &work.join("out")),
    )
    .expect("linkable");
    let needed = linked(work, &work.join("linked"), &host, (&lines, false));
    assert!(
        needed.contains(&"libzfs_core.so.3".to_owned()),
        "the sysroot's libzfs_core: {needed:?}"
    );
    // The breaker: the same link by the library's plain name takes the
    // machine's, searched first -- so the check above can see it.
    let breaker = linked(work, &work.join("breaker"), &host, (&lines, true));
    assert!(
        breaker.contains(&"libzfs_core.so.1".to_owned()),
        "{breaker:?}"
    );
}

/// Verifies: REQ-BUILD-704. Technique: the real sysroot -- FFmpeg's
/// component, built by the base line's recipes in one root and pinned
/// (brief 00-oneinputroot, item 5). Oracle: rustc, linking as cargo has it
/// link from what `directives` says for the four libraries a program of
/// atomos's links, and each ELF's `DT_NEEDED` as it says it: the program
/// needs each library by its soname, and FFmpeg's libavcodec needs the
/// Vorbis encoder's library it found through pkg-config in the line's
/// directories, and libvorbis' own library, which it declares too.
#[test]
fn a_program_links_ffmpeg_s_libraries_from_the_sysroot() {
    let directory = tempfile::tempdir().expect("a directory");
    let work = directory.path();
    let lines = directives(
        &components().expect("the pins read"),
        &["avcodec", "avformat", "avutil", "swresample"],
        (&sysroot(), &work.join("out")),
    )
    .expect("linkable");
    let source = work.join("versions.rs");
    std::fs::write(
        &source,
        "unsafe extern \"C\" {\n    safe fn avcodec_version() -> u32;\n    \
         safe fn avformat_version() -> u32;\n    safe fn avutil_version() -> u32;\n    \
         safe fn swresample_version() -> u32;\n}\n\n\
         fn main() {\n    let versions = [avcodec_version(), avformat_version(), \
         avutil_version(), swresample_version()];\n    \
         std::process::exit(i32::from(versions.contains(&0)));\n}\n",
    )
    .expect("written");
    let output = work.join("versions");
    let ran = atomos_testkit::run::command("rustc")
        .args(["--edition", "2024", "--crate-type", "bin", "-o"])
        .arg(&output)
        .arg(&source)
        .args(handed(&lines))
        .output()
        .expect("rustc runs");
    assert!(
        ran.status.success(),
        "{}",
        String::from_utf8_lossy(&ran.stderr)
    );
    let needed = atomos_elf::read(&std::fs::read(&output).expect("linked"))
        .expect("a program")
        .needed;
    for soname in [
        "libavcodec.so.63",
        "libavformat.so.63",
        "libavutil.so.61",
        "libswresample.so.7",
    ] {
        assert!(needed.contains(&soname.to_owned()), "{soname}: {needed:?}");
    }
    let libavcodec = atomos_elf::read(
        &std::fs::read(sysroot().join("usr/lib/libavcodec.so.63")).expect("FFmpeg's libavcodec"),
    )
    .expect("a library")
    .needed;
    for soname in ["libvorbisenc.so.2", "libvorbis.so.0"] {
        assert!(
            libavcodec.contains(&soname.to_owned()),
            "{soname}: {libavcodec:?}"
        );
    }
}
