// SPDX-License-Identifier: Apache-2.0

//! A plan carried out below a directory of the test's own, every program
//! started by a door that records what it was asked and answers as the test
//! says: the steps the runner takes itself, in Rust, and what it asks of
//! the sandbox's door for a program.

use std::cell::RefCell;
use std::path::{Path, PathBuf};

use atomos_archive::tar::{Format, Header, Kind, Writer};
use atomos_archive_encoder::Method;
use atomos_archive_methods::{Bzip2, Gzip, Xz, Zstd};
use atomos_recipe::plan::{Removal, SOURCE, Step};
use atomos_recipe::system::Fragment;
use atomos_recipe::value::{Sha256, Word};
use atomos_recipe_runner::{
    Cause, Ended, Failed, HOME, Order, Output, PATH, Program, RELEASES, carry_out, variables,
};
use proptest::prelude::*;

/// What the door was asked: each program's directory, command, variables
/// and where its output goes.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Asked {
    directory: String,
    command: Vec<String>,
    variables: Vec<(String, String)>,
    into: Option<PathBuf>,
}

/// A gzip-compressed tar of `members`, each a path and what it is.
fn released(members: &[(&str, Member<'_>)]) -> Vec<u8> {
    gzipped(&tar_of(members))
}

/// `tar`, compressed by gzip.
fn gzipped(tar: &[u8]) -> Vec<u8> {
    compressed(Gzip(1), tar)
}

/// `tar`, compressed by `method` by the workspace's one encoder.
fn compressed(method: impl Method, tar: &[u8]) -> Vec<u8> {
    atomos_archive_encoder::compressed(method, tar).expect("the tar is compressed")
}

/// A tar of `members`, each a path and what it is, uncompressed.
fn tar_of(members: &[(&str, Member<'_>)]) -> Vec<u8> {
    let mut writer = Writer::new(Vec::new(), Format::Pax);
    for (name, member) in members {
        let (header, mut data): (Header<'_>, &[u8]) = match member {
            Member::Directory(mode) => (
                Header {
                    mode: *mode,
                    mtime: 1_700_000_000,
                    ..Header::directory(name.as_bytes())
                },
                &[],
            ),
            Member::File(mode, bytes) => (
                Header {
                    mode: *mode,
                    mtime: 1_600_000_000,
                    ..Header::file(name.as_bytes(), bytes.len() as u64)
                },
                bytes,
            ),
            Member::Symlink(target) => (Header::symlink(name.as_bytes(), target.as_bytes()), &[]),
            Member::HardLink(original) => {
                (Header::hard_link(name.as_bytes(), original.as_bytes()), &[])
            }
            Member::Fifo => (
                Header {
                    kind: Kind::Fifo,
                    ..Header::directory(name.as_bytes())
                },
                &[],
            ),
            Member::Device(kind) => (
                Header {
                    kind: *kind,
                    device: (1, 3),
                    ..Header::file(name.as_bytes(), 0)
                },
                &[],
            ),
        };
        writer.put(&header, &mut data).expect("a member is written");
    }
    writer.finish().expect("the tar is finished")
}

/// One ustar header block naming `name`, of the type flag `flag`, with
/// `size` bytes of data after it: for the kinds the workspace's writer
/// refuses to write -- a pax global header, a type no format defines.
fn raw_header(name: &str, flag: u8, size: u64) -> Vec<u8> {
    let mut block = vec![0u8; 512];
    block[..name.len()].copy_from_slice(name.as_bytes());
    block[100..108].copy_from_slice(b"0000644\0");
    block[108..116].copy_from_slice(b"0000000\0");
    block[116..124].copy_from_slice(b"0000000\0");
    block[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
    block[136..148].copy_from_slice(b"00000000000\0");
    block[148..156].copy_from_slice(b"        ");
    block[156] = flag;
    block[257..263].copy_from_slice(b"ustar\0");
    block[263..265].copy_from_slice(b"00");
    let sum: u32 = block.iter().map(|byte| u32::from(*byte)).sum();
    block[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    block
}

/// A member of a test's release.
enum Member<'a> {
    Directory(u32),
    File(u32, &'a [u8]),
    Symlink(&'a str),
    HardLink(&'a str),
    Fifo,
    Device(Kind),
}

/// A root of the test's own with `releases` laid under [`RELEASES`].
fn root(releases: &[(&str, Vec<u8>)]) -> tempfile::TempDir {
    let root = tempfile::tempdir().expect("a test directory");
    let laid = below(root.path(), RELEASES);
    std::fs::create_dir_all(&laid).expect("the releases' directory");
    for (file, bytes) in releases {
        std::fs::write(laid.join(file), bytes).expect("a release is laid");
    }
    root
}

/// `path`, absolute in the plan, below `root`.
fn below(root: &Path, path: &str) -> PathBuf {
    root.join(path.trim_start_matches('/'))
}

/// `order` carried out below `root`, every program answered by `answer`;
/// what the door was asked, and how it ended.
fn carried(
    root: &Path,
    order: &Order<'_>,
    answer: impl Fn(&Program<'_>) -> Ended,
) -> (Vec<Asked>, Result<(), Failed>) {
    let asked = RefCell::new(Vec::new());
    let mut start = |program: Program<'_>| -> Result<Ended, std::io::Error> {
        asked.borrow_mut().push(Asked {
            directory: program.directory.to_owned(),
            command: program.command.to_vec(),
            variables: program.variables.to_vec(),
            into: match program.output {
                Output::Logged => None,
                Output::Into(path) => Some(path.to_path_buf()),
            },
        });
        Ok(answer(&program))
    };
    let ended = carry_out(root, order, &mut start);
    (asked.into_inner(), ended)
}

fn succeeded(_: &Program<'_>) -> Ended {
    Ended {
        success: true,
        status: "exit status: 0".to_owned(),
    }
}

/// A step, and what its refusal must be.
type Refusing = (Step, fn(&Cause) -> bool);

fn words(words: &[&str]) -> Vec<String> {
    words.iter().map(|word| (*word).to_owned()).collect()
}

fn order<'a>(release: Option<&'a str>, steps: &'a [Step]) -> Order<'a> {
    Order {
        release,
        certificate: None,
        variables: &[],
        steps,
    }
}

/// Requirement: the release is unpacked into the source directory with its
/// one top directory stripped, every member as the archive has it -- a
/// file's permission bits without set-ID bits, its modification time, a
/// directory's time set after what is below it, a symbolic link's target
/// as written, a hard link to the member before it (roadmap M24.4: a build
/// whose rules compare times sees the release as its project made it).
/// Technique: example-based, one release holding every kind laid.
/// Oracle: the file system's own account of what was laid.
#[test]
fn a_release_is_laid_as_its_archive_has_it() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    let release = released(&[
        ("zlib-1.0/", Member::Directory(0o755)),
        ("zlib-1.0/src/", Member::Directory(0o750)),
        (
            "zlib-1.0/src/configure",
            Member::File(0o4755, b"#!/bin/sh\n"),
        ),
        ("zlib-1.0/src/zlib.h", Member::File(0o644, b"/* zlib */\n")),
        (
            "zlib-1.0/src/zconf.h",
            Member::HardLink("zlib-1.0/src/zlib.h"),
        ),
        ("zlib-1.0/latest", Member::Symlink("src")),
    ]);
    let root = root(&[("zlib-1.0.tar.gz", release)]);
    let (asked, ended) = carried(root.path(), &order(Some("zlib-1.0.tar.gz"), &[]), succeeded);
    ended.expect("the release is laid");
    assert!(asked.is_empty(), "no program is started for it");
    let source = below(root.path(), SOURCE);
    let configure = std::fs::metadata(source.join("src/configure")).expect("configure is laid");
    assert_eq!(
        configure.permissions().mode() & 0o7777,
        0o755,
        "no set-ID bit"
    );
    assert_eq!(configure.mtime(), 1_600_000_000);
    let header = std::fs::metadata(source.join("src/zlib.h")).expect("zlib.h is laid");
    let linked = std::fs::metadata(source.join("src/zconf.h")).expect("zconf.h is laid");
    assert_eq!(header.ino(), linked.ino(), "a hard link is one file");
    assert_eq!(
        std::fs::read_link(source.join("latest")).expect("a link"),
        PathBuf::from("src")
    );
    let directory = std::fs::metadata(source.join("src")).expect("src is laid");
    assert_eq!(directory.mtime(), 1_700_000_000, "set after what it holds");
    assert_eq!(directory.permissions().mode() & 0o777, 0o750);
}

/// Requirement: what no release holds is refused, naming its member --
/// a member outside the one top directory, a path with a `..` part, a
/// path below a link the release made, a hard link to nothing laid before
/// it, a pipe, a member named twice, a directory laid where a link of its
/// name was, a stream compressed otherwise than the line's releases are
/// (roadmap M24.4; the classic ways out of the directory unpacked into).
/// Technique: equivalence partitioning, one release per class of refusal.
/// Oracle: the refusal's kind, and nothing laid outside the root.
#[test]
fn what_no_release_holds_is_refused() {
    use atomos_archive::name::Refusal;
    use atomos_recipe_runner::unpack::Refused;
    type Expected = fn(&Refused) -> bool;
    let cases: Vec<(&str, Vec<u8>, Expected)> = vec![
        (
            "two tops",
            released(&[
                ("a/", Member::Directory(0o755)),
                ("b/x", Member::File(0o644, b"x")),
            ]),
            |refused| outside_for(refused, Refusal::Outside),
        ),
        (
            "a dot-dot part",
            released(&[
                ("a/", Member::Directory(0o755)),
                ("a/../x", Member::File(0o644, b"x")),
            ]),
            |refused| outside_for(refused, Refusal::Parent),
        ),
        (
            "below a link",
            released(&[
                ("a/", Member::Directory(0o755)),
                ("a/out", Member::Symlink("/")),
                ("a/out/x", Member::File(0o644, b"x")),
            ]),
            |refused| matches!(refused, Refused::BelowLink { .. }),
        ),
        (
            "a hard link to nothing before it",
            released(&[
                ("a/", Member::Directory(0o755)),
                ("a/x", Member::HardLink("a/y")),
            ]),
            |refused| matches!(refused, Refused::Unlinked { .. }),
        ),
        (
            "a hard link to a link",
            released(&[
                ("a/", Member::Directory(0o755)),
                ("a/out", Member::Symlink("/etc/passwd")),
                ("a/x", Member::HardLink("a/out")),
            ]),
            |refused| matches!(refused, Refused::Unlinked { .. }),
        ),
        (
            "a pipe",
            released(&[("a/", Member::Directory(0o755)), ("a/p", Member::Fifo)]),
            |refused| matches!(refused, Refused::Kind { .. }),
        ),
        (
            "a file named twice",
            released(&[
                ("a/", Member::Directory(0o755)),
                ("a/x", Member::Symlink("/tmp")),
                ("a/x", Member::File(0o644, b"x")),
            ]),
            |refused| matches!(refused, Refused::Twice { .. }),
        ),
        (
            "a directory where a link was",
            released(&[
                ("a/", Member::Directory(0o755)),
                ("a/x", Member::Symlink("/tmp")),
                ("a/x/", Member::Directory(0o777)),
            ]),
            |refused| matches!(refused, Refused::Twice { .. }),
        ),
        (
            "no compression the line's releases are in",
            b"PK\x03\x04 a zip".to_vec(),
            |refused| matches!(refused, Refused::Compression { .. }),
        ),
    ];
    for (case, release, expected) in cases {
        refused_as(case, release, expected);
    }
}

/// Verifies: M12.117, REQ-SIGN-201. Technique: partition. Oracle: specification.
///
/// A member whose name the release's content pin refuses is refused by the
/// unpacking alike, for the same reason, naming its member: an absolute
/// name, a `.` part, a name or a link's target that is no UTF-8 -- each
/// read by the one checked name of an archive's member, as the content pin
/// reads it (block membernames); one release per class of refusal.
#[test]
fn a_name_the_content_pin_refuses_is_refused_by_the_unpacking_alike() {
    use atomos_archive::name::Refusal;
    use atomos_recipe_runner::unpack::Refused;
    type Expected = fn(&Refused) -> bool;
    // A release whose second member, below its top `a/`, is `header`.
    let beside_top = |header: Header<'_>| {
        let mut writer = Writer::new(Vec::new(), Format::Ustar);
        for header in [Header::directory(b"a/"), header] {
            writer
                .put(&header, &mut std::io::empty())
                .expect("a member is written");
        }
        gzipped(&writer.finish().expect("the tar is finished"))
    };
    let cases: Vec<(&str, Vec<u8>, Expected)> = vec![
        (
            "an absolute name",
            released(&[
                ("a/", Member::Directory(0o755)),
                ("/a/x", Member::File(0o644, b"x")),
            ]),
            |refused| outside_for(refused, Refusal::Absolute),
        ),
        (
            "a dot part",
            released(&[
                ("a/", Member::Directory(0o755)),
                ("a/./x", Member::File(0o644, b"x")),
            ]),
            |refused| outside_for(refused, Refusal::NonCanonical),
        ),
        (
            "a name that is no UTF-8",
            beside_top(Header::file(b"a/caf\xe9", 0)),
            |refused| matches!(refused, Refused::NotText { member, .. } if member == "a/caf\u{fffd}"),
        ),
        (
            "a link's target that is no UTF-8",
            beside_top(Header::symlink(b"a/l", b"caf\xe9")),
            |refused| matches!(refused, Refused::NotText { member, .. } if member == "a/l"),
        ),
    ];
    for (case, release, expected) in cases {
        refused_as(case, release, expected);
    }
}

/// Whether `refused` is a member outside the release's one top directory,
/// its name refused for `why`.
fn outside_for(
    refused: &atomos_recipe_runner::unpack::Refused,
    why: atomos_archive::name::Refusal,
) -> bool {
    matches!(
        refused,
        atomos_recipe_runner::unpack::Refused::Outside { refusal, .. } if *refusal == why
    )
}

/// The release `release` refused as `expected` says, `case` naming it.
fn refused_as(
    case: &str,
    release: Vec<u8>,
    expected: fn(&atomos_recipe_runner::unpack::Refused) -> bool,
) {
    let root = root(&[("r.tar.gz", release)]);
    let (_, ended) = carried(root.path(), &order(Some("r.tar.gz"), &[]), succeeded);
    match ended {
        Err(Failed::Unpacked(refused)) => {
            assert!(
                expected(&refused),
                "{case}: {}",
                atomos_error::said(&refused)
            );
        }
        other => panic!("{case}: {other:?}"),
    }
}

/// Requirement: what no release holds is refused, naming its member, past
/// the ways out of the directory: a device, a member of a type no format
/// defines, a top that is no directory, a tar that does not read, a member
/// cut short (roadmap M24.4). Technique: equivalence partitioning, one
/// release per class of refusal. Oracle: the refusal's kind and member.
#[test]
fn what_no_member_or_stream_of_a_release_holds_is_refused() {
    use atomos_archive::name::Refusal;
    use atomos_recipe_runner::unpack::Refused;
    type Expected = fn(&Refused) -> bool;
    let cases: Vec<(&str, Vec<u8>, Expected)> = vec![
        (
            "a character device",
            released(&[
                ("a/", Member::Directory(0o755)),
                ("a/null", Member::Device(Kind::CharacterDevice)),
            ]),
            |refused| {
                matches!(
                    refused,
                    Refused::Kind {
                        kind: "character device",
                        ..
                    }
                )
            },
        ),
        (
            "a block device",
            released(&[
                ("a/", Member::Directory(0o755)),
                ("a/sda", Member::Device(Kind::BlockDevice)),
            ]),
            |refused| {
                matches!(
                    refused,
                    Refused::Kind {
                        kind: "block device",
                        ..
                    }
                )
            },
        ),
        (
            "a member of a type no format defines",
            gzipped(&[raw_header("a/z", b'Z', 0), vec![0; 1024]].concat()),
            |refused| matches!(refused, Refused::Kind { member, .. } if member == "a/z"),
        ),
        (
            "a top that is a file",
            released(&[("a", Member::File(0o644, b"x"))]),
            |refused| {
                matches!(
                    refused,
                    Refused::Outside {
                        member,
                        refusal: Refusal::Empty,
                        ..
                    } if member == "a"
                )
            },
        ),
        (
            "a tar that does not read",
            gzipped(&[b'x'; 1024]),
            |refused| matches!(refused, Refused::Tar { .. }),
        ),
        (
            "a member whose data is cut short",
            {
                let tar = tar_of(&[
                    ("a/", Member::Directory(0o755)),
                    ("a/large", Member::File(0o644, &[b'q'; 2000])),
                ]);
                let data = tar.iter().position(|byte| *byte == b'q').expect("the data");
                gzipped(&tar[..data + 100])
            },
            |refused| matches!(refused, Refused::Data { member, .. } if member == "a/large"),
        ),
    ];
    for (case, release, expected) in cases {
        refused_as(case, release, expected);
    }
}

/// Requirement: each program a step starts is asked of the sandbox's door
/// in the step's directory, with its command as the plan writes it -- no
/// shell -- and the facility's variables where the plan names none of the
/// same name, then the plan's own; a captured record goes to its file
/// (roadmap M24.4; the plan's variables are every variable a build sees).
/// Technique: example-based. Oracle: what the recording door was asked.
#[test]
fn a_program_is_asked_of_the_door_as_its_step_says() {
    let root = root(&[]);
    let steps = [
        Step::Run {
            directory: "/build".to_owned(),
            command: words(&["make", "-C", "src"]),
        },
        Step::Capture {
            directory: "/build".to_owned(),
            command: words(&["meson", "introspect", "--buildoptions"]),
            into: "/build/options.json".to_owned(),
        },
    ];
    let planned = [("PATH".to_owned(), "/tools/bin:/usr/bin".to_owned())];
    let order = Order {
        variables: &planned,
        ..order(None, &steps)
    };
    let (asked, ended) = carried(root.path(), &order, succeeded);
    ended.expect("both steps ran");
    let seen = vec![
        ("HOME".to_owned(), HOME.to_owned()),
        ("LC_ALL".to_owned(), "C.UTF-8".to_owned()),
        ("TZ".to_owned(), "UTC".to_owned()),
        ("PATH".to_owned(), "/tools/bin:/usr/bin".to_owned()),
    ];
    assert_eq!(
        asked,
        vec![
            Asked {
                directory: "/build".to_owned(),
                command: words(&["make", "-C", "src"]),
                variables: seen.clone(),
                into: None,
            },
            Asked {
                directory: "/build".to_owned(),
                command: words(&["meson", "introspect", "--buildoptions"]),
                variables: seen,
                into: Some(below(root.path(), "/build/options.json")),
            },
        ]
    );
    assert!(below(root.path(), HOME).is_dir(), "the home is made first");
}

/// Requirement: the first step that fails ends the build, named by its
/// place in the plan from 1 and by what the plan prints of it, and no step
/// after it is taken (roadmap M24.4). Technique: example-based, a program
/// that fails second of three. Oracle: the failure's index and the door's
/// record.
#[test]
fn the_first_failed_step_ends_the_build() {
    let root = root(&[]);
    let run = |program: &str| Step::Run {
        directory: "/build".to_owned(),
        command: words(&[program]),
    };
    let steps = [run("./configure"), run("make"), run("make install")];
    let (asked, ended) = carried(root.path(), &order(None, &steps), |program| Ended {
        success: program.command.first().map(String::as_str) != Some("make"),
        status: "exit status: 2".to_owned(),
    });
    match ended {
        Err(Failed::Step { index, step, cause }) => {
            assert_eq!(index, 2);
            assert_eq!(step, steps[1].to_string());
            assert!(matches!(cause, Cause::Program(status) if status == "exit status: 2"));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(asked.len(), 2, "nothing after the failed step starts");
}

/// Verifies: M24.86. Technique: partition. Oracle: observation.
/// The files of the release the plan removes before the build -- those the
/// bootstrap makes anew, and those the build needs not -- are gone before
/// the next step, a link as itself and never what it names: a file of each
/// reason and a link, as the file system then holds them.
#[test]
fn the_files_a_plan_removes_are_gone_and_a_link_as_itself() {
    let root = root(&[]);
    let at = |path| below(root.path(), path);
    std::fs::create_dir_all(at("/source/contrib")).expect("a release's directory");
    std::fs::write(at("/source/configure"), b"#!/bin/sh\n").expect("a script");
    std::fs::write(at("/source/contrib/helper.sh"), b"#!/bin/sh\n").expect("a helper");
    std::fs::write(at("/source/README"), b"kept").expect("a file kept");
    std::os::unix::fs::symlink("../README", at("/source/contrib/link")).expect("a link");
    let steps = [
        Step::Remove {
            why: Removal::Regenerated,
            paths: words(&["/source/configure"]),
        },
        Step::Remove {
            why: Removal::Unneeded,
            paths: words(&["/source/contrib/helper.sh", "/source/contrib/link"]),
        },
    ];
    let (asked, ended) = carried(root.path(), &order(None, &steps), succeeded);
    ended.expect("every step is taken");
    assert_eq!(asked, Vec::<Asked>::new());
    for removed in [
        "/source/configure",
        "/source/contrib/helper.sh",
        "/source/contrib/link",
    ] {
        assert!(
            std::fs::symlink_metadata(at(removed)).is_err(),
            "{removed} is removed"
        );
    }
    assert_eq!(std::fs::read(at("/source/README")).expect("kept"), b"kept");
}

/// Requirement: the steps carried out in Rust do as the plan says -- a
/// file made empty where the release has none and refused where it has
/// one, a file written with its lines, a file installed with its mode, a
/// link made -- and a mode that is none is refused, and so is a file
/// installed where the build installed one (roadmap M24.4; REQ-BUILD-793).
/// Technique: equivalence partitioning, each kind of step once taken and
/// once refused where it refuses. Oracle: the file system, and the cause.
#[test]
fn the_runners_own_steps_do_as_the_plan_says() {
    use std::os::unix::fs::PermissionsExt as _;
    let root = root(&[]);
    std::fs::create_dir_all(below(root.path(), "/build")).expect("the build directory");
    std::fs::write(below(root.path(), "/build/tool"), b"\x7fELF").expect("a built file");
    let steps = [
        Step::Create {
            path: "/source/ChangeLog".to_owned(),
        },
        Step::Write {
            path: "/build/.config".to_owned(),
            lines: words(&["CONFIG_A=y", "CONFIG_B=n"]),
        },
        Step::Install {
            from: "/build/tool".to_owned(),
            to: "/destination/usr/bin/tool".to_owned(),
            mode: "755".to_owned(),
        },
        Step::Link {
            path: "/destination/usr/bin/other".to_owned(),
            target: "tool".to_owned(),
        },
    ];
    std::fs::create_dir_all(below(root.path(), SOURCE)).expect("the source directory");
    let (asked, ended) = carried(root.path(), &order(None, &steps), succeeded);
    ended.expect("every step is taken");
    assert_eq!(asked, Vec::<Asked>::new());
    let at = |path| below(root.path(), path);
    assert_eq!(std::fs::read(at("/source/ChangeLog")).expect("made"), b"");
    assert_eq!(
        std::fs::read_to_string(at("/build/.config")).expect("written"),
        "CONFIG_A=y\nCONFIG_B=n\n"
    );
    let installed = std::fs::metadata(at("/destination/usr/bin/tool")).expect("installed");
    assert_eq!(installed.permissions().mode() & 0o777, 0o755);
    assert_eq!(
        std::fs::read_link(at("/destination/usr/bin/other")).expect("linked"),
        PathBuf::from("tool")
    );

    let refused: [Refusing; 4] = [
        (
            Step::Create {
                path: "/source/ChangeLog".to_owned(),
            },
            |cause| matches!(cause, Cause::Exists(_)),
        ),
        // A file the build installed is never replaced by the plan's own
        // install (REQ-BUILD-793): the tool is there from the steps above.
        (
            Step::Install {
                from: "/build/tool".to_owned(),
                to: "/destination/usr/bin/tool".to_owned(),
                mode: "644".to_owned(),
            },
            |cause| {
                matches!(cause, Cause::Installed(path) if path.ends_with("destination/usr/bin/tool"))
                    && cause.to_string().ends_with(
                        "is installed already: the plan lays only a file the build did not \
                         install",
                    )
            },
        ),
        (
            Step::Install {
                from: "/build/tool".to_owned(),
                to: "/destination/tool".to_owned(),
                mode: "4755".to_owned(),
            },
            |cause| matches!(cause, Cause::Mode(_)),
        ),
        (
            Step::Install {
                from: "/build/tool".to_owned(),
                to: "/destination/tool".to_owned(),
                mode: "rwx".to_owned(),
            },
            |cause| matches!(cause, Cause::Mode(_)),
        ),
    ];
    for (step, expected) in refused {
        let steps = [step];
        let (asked, ended) = carried(root.path(), &order(None, &steps), succeeded);
        assert!(asked.is_empty(), "{}", steps[0]);
        match ended {
            Err(Failed::Step {
                index: 1, cause, ..
            }) => {
                assert!(
                    expected(&cause),
                    "{}: {}",
                    steps[0],
                    atomos_error::said(&cause)
                );
            }
            other => panic!("{}: {other:?}", steps[0]),
        }
    }
}

/// Verifies: REQ-BUILD-789. Technique: partition. Oracle: specification.
///
/// A kernel's fragments are written into its `.config` one after another
/// in the plan's order, a fragment that does not end its last line ended
/// before the next, and the plan's switches after them all; with no
/// fragment, the switches alone (brief kernelownconfig).
#[test]
fn a_kernel_s_fragments_are_written_one_after_another_in_the_plan_s_order() {
    let carried = b"CONFIG_A=y\n# CONFIG_B is not set".to_vec();
    let whole = b"CONFIG_A=m\n".to_vec();
    let (open, closed) = (Sha256::of(&carried), Sha256::of(&whole));
    let root = root(&[
        (&atomos_recipe_runner::handed(&open), carried),
        (&atomos_recipe_runner::handed(&closed), whole),
    ]);
    for (fragments, written) in [
        (
            vec![open, closed],
            &b"CONFIG_A=y\n# CONFIG_B is not set\nCONFIG_A=m\nCONFIG_B=y\nCONFIG_C=m\n"[..],
        ),
        (
            vec![closed, open],
            b"CONFIG_A=m\nCONFIG_A=y\n# CONFIG_B is not set\nCONFIG_B=y\nCONFIG_C=m\n",
        ),
        (Vec::new(), b"CONFIG_B=y\nCONFIG_C=m\n"),
    ] {
        let steps = [Step::Configure {
            path: "/build/.config".to_owned(),
            fragments: (fragments.iter())
                .map(|sha256| Fragment {
                    file: Word::try_from(format!("{sha256}.config")).expect("a word"),
                    sha256: *sha256,
                })
                .collect(),
            lines: words(&["CONFIG_B=y", "CONFIG_C=m"]),
        }];
        let (_, ended) = carried_out(root.path(), &order(None, &steps));
        ended.expect("written");
        assert_eq!(
            std::fs::read(below(root.path(), "/build/.config")).expect("written"),
            written
        );
    }
}

/// Requirement: a kernel's build is handed the fragments of the line's
/// configuration and the certificate its modules are trusted by, each laid
/// beside the releases by its SHA-256 and held to it: the fragments are
/// written as the line carries them, one after another in the plan's
/// order, with the plan's switches after them, each a line, and the
/// certificate as it was handed; a build handed no certificate, a file
/// whose bytes are not its digest's, and a file not laid end the build at
/// that step, named (roadmap M24.13, M24.106; 02-buildpath2's first item).
/// Technique: example-based for the files written (a fragment that ends
/// its last line and one that does not), equivalence partitioning for the
/// refusals, one class each. Oracle: the files' bytes, and each refusal's
/// own sentence.
#[test]
fn a_kernel_s_fragments_and_certificate_are_written_as_handed() {
    // A fragment without its last newline: what follows still starts a
    // line of its own.
    let carried = b"CONFIG_A=y\n# CONFIG_B is not set".to_vec();
    // One that ends its last line: taken as it is.
    let whole = b"CONFIG_A=m\n".to_vec();
    let closed = Sha256::of(&whole);
    let certificate = b"-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n".to_vec();
    let (sha256, signer) = (Sha256::of(&carried), Sha256::of(&certificate));
    let root = root(&[
        (&atomos_recipe_runner::handed(&sha256), carried.clone()),
        (&atomos_recipe_runner::handed(&signer), certificate.clone()),
        (&atomos_recipe_runner::handed(&closed), whole),
    ]);
    let fragment = |sha256: &Sha256| Fragment {
        file: Word::try_from(format!("{sha256}.config")).expect("a word"),
        sha256: *sha256,
    };
    let configured = |fragments: &[Sha256]| Step::Configure {
        path: "/build/.config".to_owned(),
        fragments: fragments.iter().map(fragment).collect(),
        lines: words(&["CONFIG_B=y", "CONFIG_C=m"]),
    };
    let certified = Step::Certificate {
        path: "/source/certs/atomos-release-modules.pem".to_owned(),
    };
    let steps = [certified.clone(), configured(&[sha256])];
    let handed = Order {
        certificate: Some(signer),
        ..order(None, &steps)
    };
    let (asked, ended) = carried_out(root.path(), &handed);
    ended.expect("both are written");
    assert_eq!(
        asked,
        Vec::<Asked>::new(),
        "no program is started for either"
    );
    assert_eq!(
        std::fs::read(below(root.path(), "/build/.config")).expect("written"),
        b"CONFIG_A=y\n# CONFIG_B is not set\nCONFIG_B=y\nCONFIG_C=m\n"
    );
    let steps = [configured(&[closed])];
    let (_, written) = carried_out(root.path(), &order(None, &steps));
    written.expect("written");
    assert_eq!(
        std::fs::read(below(root.path(), "/build/.config")).expect("written"),
        b"CONFIG_A=m\nCONFIG_B=y\nCONFIG_C=m\n",
        "no line added between"
    );
    assert_eq!(
        std::fs::read(below(
            root.path(),
            "/source/certs/atomos-release-modules.pem"
        ))
        .expect("written"),
        certificate
    );

    // The sentence the first step's refusal is said in.
    let refusal = |order: &Order<'_>| -> String {
        let (asked, ended) = carried_out(root.path(), order);
        assert_eq!(asked, Vec::<Asked>::new(), "no program is started");
        match ended {
            Err(Failed::Step {
                index: 1, cause, ..
            }) => cause.to_string(),
            other => panic!("{other:?}"),
        }
    };
    let steps = [certified];
    assert_eq!(
        refusal(&order(None, &steps)),
        "the build is handed no certificate for its kernel's modules: a kernel is built only \
         with the certificate its key names, which the release's signer issues before the \
         build (roadmap M24.11)"
    );
    // The certificate named by a fragment's digest: a file of other
    // bytes than its name says.
    std::fs::write(
        below(root.path(), RELEASES).join(atomos_recipe_runner::handed(&sha256)),
        &certificate,
    )
    .expect("another file under the fragment's name");
    let steps = [configured(&[closed, sha256])];
    let path = below(root.path(), RELEASES).join(atomos_recipe_runner::handed(&sha256));
    assert_eq!(
        refusal(&order(None, &steps)),
        format!(
            "{} holds a file of SHA-256 {signer}, not the {sha256} it was handed by: the build \
             is refused, since it would not be built from what its key names",
            path.display()
        )
    );
    let absent = Sha256::of(b"no file");
    let steps = [configured(&[absent])];
    let path = below(root.path(), RELEASES).join(atomos_recipe_runner::handed(&absent));
    assert_eq!(
        refusal(&order(None, &steps)),
        format!("{} could not be read", path.display())
    );
}

/// `order` carried out below `root`, every program succeeding.
fn carried_out(root: &Path, order: &Order<'_>) -> (Vec<Asked>, Result<(), Failed>) {
    carried(root, order, succeeded)
}

/// Requirement: a release is read in every form the line's releases are
/// published in -- gzip, xz, bzip2, Zstandard -- told by its magic bytes,
/// not its name, and laid alike (roadmap M24.4). Technique: equivalence
/// partitioning, one release per compression, each under a name that
/// says another. Oracle: the same file laid from each.
#[test]
fn every_compression_a_release_is_published_in_is_read() {
    let tar = tar_of(&[
        ("expat-2.7.1/", Member::Directory(0o755)),
        ("expat-2.7.1/README", Member::File(0o644, b"expat\n")),
    ]);
    let xz = compressed(Xz::preset(1), &tar);
    let bzip2 = compressed(Bzip2(1), &tar);
    let zstd = compressed(Zstd(1), &tar);
    for (form, bytes) in [
        ("gzip", gzipped(&tar)),
        ("xz", xz),
        ("bzip2", bzip2),
        ("zstd", zstd),
    ] {
        let root = root(&[("release.tar", bytes)]);
        let (_, ended) = carried(root.path(), &order(Some("release.tar"), &[]), succeeded);
        ended.unwrap_or_else(|error| panic!("{form}: {}", atomos_error::said(&error)));
        assert_eq!(
            std::fs::read(below(root.path(), SOURCE).join("README")).expect("laid"),
            b"expat\n",
            "{form}"
        );
    }
}

/// Requirement: a pax global header is the archive's, not a member: it is
/// read and nothing is laid for it (POSIX pax, typeflag `g`; roadmap
/// M24.4). Technique: example-based, a release whose first block is one.
/// Oracle: what the source directory holds.
#[test]
fn a_global_header_lays_nothing() {
    let record = b"16 comment=abcd\n";
    let mut data = record.to_vec();
    data.resize(512, 0);
    let tar = [
        raw_header("pax_global_header", b'g', record.len() as u64),
        data,
        tar_of(&[
            ("a/", Member::Directory(0o755)),
            ("a/x", Member::File(0o644, b"x")),
        ]),
    ]
    .concat();
    let root = root(&[("r.tar.gz", gzipped(&tar))]);
    let (_, ended) = carried(root.path(), &order(Some("r.tar.gz"), &[]), succeeded);
    ended.expect("the release is laid");
    let source = below(root.path(), SOURCE);
    assert_eq!(every_path(&source), vec![PathBuf::from("x")]);
}

/// Requirement: what a release is unpacked into is the build's own
/// directory, and nothing of it is written over or through: a file an
/// earlier release laid is never written again, nor made a directory; a
/// directory to unpack into that is a link, or that cannot be made, is
/// refused, as is a directory this user may not make; and a directory listed after what it holds still gets its
/// mode and its time (roadmap M24.4). Technique: example-based, two
/// releases unpacked into one directory, and the refusals' classes.
/// Oracle: the refusal's kind and path, and the file system.
#[test]
fn what_a_release_is_unpacked_into_is_held() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    use atomos_recipe_runner::unpack::{Refused, unpack};
    let directory = tempfile::tempdir().expect("a test directory");
    let into = directory.path().join("into");
    let first = released(&[
        ("a/", Member::Directory(0o755)),
        ("a/x", Member::File(0o644, b"first")),
        ("a/sub/y", Member::File(0o644, b"y")),
        ("a/sub/", Member::Directory(0o750)),
    ]);
    unpack("first.tar.gz", first.as_slice(), &into).expect("laid");
    let sub = std::fs::metadata(into.join("sub")).expect("laid");
    assert_eq!(
        sub.permissions().mode() & 0o777,
        0o750,
        "listed after what it holds"
    );
    assert_eq!(sub.mtime(), 1_700_000_000);

    let again = released(&[
        ("b/", Member::Directory(0o755)),
        ("b/x", Member::File(0o644, b"second")),
    ]);
    let refused = unpack("again.tar.gz", again.as_slice(), &into).expect_err("x is laid");
    assert!(
        matches!(&refused, Refused::Io { path, .. } if path == &into.join("x")),
        "{refused:?}"
    );
    assert_eq!(std::fs::read(into.join("x")).expect("kept"), b"first");

    let below_a_file = released(&[
        ("b/", Member::Directory(0o755)),
        ("b/x/y", Member::File(0o644, b"y")),
    ]);
    let refused = unpack("below.tar.gz", below_a_file.as_slice(), &into).expect_err("x is a file");
    assert!(
        matches!(&refused, Refused::Io { path, .. } if path == &into.join("x")),
        "{refused:?}"
    );

    // A directory where a release unpacked before laid a file or a link
    // is refused, and the file keeps its mode.
    std::os::unix::fs::symlink("sub", into.join("to-sub")).expect("a link laid before");
    for (name, kind) in [
        ("x", std::io::ErrorKind::AlreadyExists),
        ("to-sub", std::io::ErrorKind::NotADirectory),
    ] {
        let over = released(&[
            ("d/", Member::Directory(0o755)),
            (&format!("d/{name}/"), Member::Directory(0o777)),
        ]);
        let refused = unpack("over.tar.gz", over.as_slice(), &into).expect_err("no directory");
        assert!(
            matches!(&refused, Refused::Io { path, cause }
                if path == &into.join(name) && cause.kind() == kind),
            "{name}: {refused:?}"
        );
    }
    let x = std::fs::symlink_metadata(into.join("x")).expect("kept");
    assert_eq!(
        x.permissions().mode() & 0o777,
        0o644,
        "the file keeps its mode"
    );

    let link = directory.path().join("link");
    std::os::unix::fs::symlink(&into, &link).expect("a link");
    let refused = unpack("first.tar.gz", first.as_slice(), &link).expect_err("a link");
    assert!(
        matches!(&refused, Refused::Io { path, cause }
            if path == &link && cause.kind() == std::io::ErrorKind::NotADirectory),
        "{refused:?}"
    );
    // A directory this user may not make in is refused, named.
    let closed = directory.path().join("closed");
    std::fs::create_dir(&closed).expect("a directory");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test closes the directory it just made"
    )]
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o555)).expect("closed");
    let with_a_directory = released(&[
        ("c/", Member::Directory(0o755)),
        ("c/d/", Member::Directory(0o755)),
    ]);
    let refused = unpack("c.tar.gz", with_a_directory.as_slice(), &closed).expect_err("closed");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test opens its own directory again"
    )]
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o755)).expect("opened");
    assert!(
        matches!(&refused, Refused::Io { path, cause }
            if path == &closed.join("d") && cause.kind() == std::io::ErrorKind::PermissionDenied),
        "{refused:?}"
    );

    let unmade = into.join("x").join("deeper");
    let refused = unpack("first.tar.gz", first.as_slice(), &unmade).expect_err("below a file");
    assert!(
        matches!(&refused, Refused::Io { path, .. } if path == &unmade),
        "{refused:?}"
    );
}

/// Verifies: M12.117, REQ-SIGN-201. Technique: partition. Oracle: specification.
///
/// A directory member nothing lies in -- a submodule's path, as `git
/// archive` writes it, the one member a release's content pin does not
/// name (the coordinator, 2026-12-28) -- is laid as a directory alone: with
/// its permission bits and never a set-ID or sticky bit, and never over a
/// file a release laid before, which keeps its bytes.
#[test]
fn an_empty_directory_is_laid_with_its_permission_bits_alone_and_never_over_a_file() {
    use std::os::unix::fs::PermissionsExt as _;

    use atomos_recipe_runner::unpack::{Refused, unpack};
    let directory = tempfile::tempdir().expect("a test directory");
    let into = directory.path().join("into");
    let release = released(&[
        ("a/", Member::Directory(0o755)),
        ("a/x", Member::File(0o644, b"x")),
        ("a/module/", Member::Directory(0o6755)),
        ("a/shared/", Member::Directory(0o1777)),
    ]);
    unpack("release.tar.gz", release.as_slice(), &into).expect("laid");
    for (name, mode) in [("module", 0o755), ("shared", 0o777)] {
        let laid = std::fs::symlink_metadata(into.join(name)).expect("laid");
        assert!(laid.is_dir(), "{name}");
        assert_eq!(laid.permissions().mode() & 0o7777, mode, "{name}");
        assert_eq!(
            std::fs::read_dir(into.join(name)).expect("listed").count(),
            0,
            "{name}"
        );
    }
    let over = released(&[
        ("b/", Member::Directory(0o755)),
        ("b/x/", Member::Directory(0o755)),
    ]);
    let refused = unpack("over.tar.gz", over.as_slice(), &into).expect_err("x is a file");
    assert!(
        matches!(&refused, Refused::Io { path, cause }
            if path == &into.join("x") && cause.kind() == std::io::ErrorKind::AlreadyExists),
        "{refused:?}"
    );
    assert_eq!(std::fs::read(into.join("x")).expect("kept"), b"x");
}

/// Requirement: a build whose home, releases or crates cannot be laid ends
/// before its first step, each failure named for what failed: a release
/// that is not there or does not read, a crate that carries cargo's
/// checksum file itself, a home that cannot be made (roadmap M24.4;
/// clarity round 22, A22-11). Technique: equivalence partitioning, one
/// root per class. Oracle: the refusal's kind, path and sentence, and the
/// door asked nothing.
#[test]
fn a_build_that_cannot_be_laid_ends_first() {
    use atomos_recipe_runner::unpack::Refused;
    let steps = [Step::Run {
        directory: "/build".to_owned(),
        command: words(&["make"]),
    }];
    // Each refusal's path, and its sentence's.
    let refused_at = |root: &Path, order: &Order<'_>| -> (PathBuf, String) {
        let (asked, ended) = carried(root, order, succeeded);
        assert!(asked.is_empty(), "no step is taken");
        let failed = ended.expect_err("refused");
        let path = match &failed {
            Failed::Unpacked(Refused::Io { path, .. }) | Failed::Home { path, .. } => path.clone(),
            other => panic!("{}", atomos_error::said(other)),
        };
        (path, failed.to_string())
    };

    let absent = root(&[]);
    assert_eq!(
        refused_at(absent.path(), &order(Some("absent.tar.gz"), &steps)),
        (
            below(absent.path(), RELEASES).join("absent.tar.gz"),
            "the build's releases were not laid".to_owned()
        )
    );

    let unreadable = root(&[]);
    let directory = below(unreadable.path(), RELEASES).join("r.tar.gz");
    std::fs::create_dir(&directory).expect("a directory where the release is");
    assert_eq!(
        refused_at(unreadable.path(), &order(Some("r.tar.gz"), &steps)),
        (
            PathBuf::from("r.tar.gz"),
            "the build's releases were not laid".to_owned()
        )
    );

    let homeless = root(&[]);
    std::fs::write(below(homeless.path(), "/tmp"), b"a file").expect("a file where /tmp is");
    let home = below(homeless.path(), HOME);
    assert_eq!(
        refused_at(homeless.path(), &order(None, &steps)),
        (
            home.clone(),
            format!("the programs' home {} could not be made", home.display())
        )
    );
}

/// Requirement: a meson build's hold holds what meson says the build was
/// given, in its log and its build.ninja, to the build's places -- the
/// toolchain's root its closure lies over, the run inputs', the toolchain's
/// and its own --, so that a build given the host's files in its inputs'
/// stead ends (the glib block's fix round, the coordinator's ruling of
/// 2026-12-28). Technique: example-based, an input's library in the
/// closure kept and the host's refused, and a graph not written.
/// Oracle: the library's path by hand, and the cause.
#[test]
fn what_a_meson_build_found_is_held_to_its_places() {
    use atomos_recipe::checks::Log;
    use atomos_recipe::effective::{Format, Requested};
    use atomos_recipe::plan::Logged;
    let record = "CONFIG_A=y\n";
    let cause_of = |ended: Result<(), Failed>| match ended {
        Err(Failed::Step {
            index: 1, cause, ..
        }) => cause,
        other => panic!("{other:?}"),
    };
    let graphed = |graph: Option<&str>| {
        let root = root(&[]);
        std::fs::create_dir_all(below(root.path(), "/build")).expect("the build directory");
        std::fs::write(below(root.path(), "/build/.config"), record).expect("the record");
        std::fs::write(below(root.path(), "/build/meson-log.txt"), "").expect("the log");
        if let Some(graph) = graph {
            std::fs::write(below(root.path(), "/build/build.ninja"), graph).expect("the graph");
        }
        let steps = [Step::Hold {
            record: "/build/.config".to_owned(),
            format: Format::Kconfig,
            log: Some(Logged {
                path: "/build/meson-log.txt".to_owned(),
                log: Log::Meson,
                graph: Some("/build/build.ninja".to_owned()),
            }),
            symbols: Vec::new(),
            linked: None,
            asked: vec![Requested {
                switch: "CONFIG_A".to_owned(),
                key: "A".to_owned(),
                value: Some("CONFIG_A=y".to_owned()),
            }],
        }];
        let (_, ended) = carried(root.path(), &order(None, &steps), succeeded);
        ended
    };
    graphed(Some(" LINK_ARGS = /sysroot/usr/lib/libmount.so\n"))
        .expect("an input's library, in the closure laid over the root, holds");
    match cause_of(graphed(Some(
        " LINK_ARGS = /usr/lib/x86_64-linux-gnu/libmount.so\n",
    ))) {
        Cause::Found(refused) => assert_eq!(
            refused
                .0
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["/usr/lib/x86_64-linux-gnu/libmount.so (build.ninja, line 1)"]
        ),
        other => panic!("{other:?}"),
    }
    assert!(matches!(cause_of(graphed(None)), Cause::Unread { path, .. }
            if path.ends_with("build/build.ninja")));
}

/// Requirement: a hold step holds the build system's record to every
/// switch asked and keeps what it took as the build's switches, and holds
/// the configuration's log to every run-check having run its program; a
/// record that differs, a check that ran no program, or a record that is
/// not there ends the build; a build that writes no log is held by its
/// record alone (roadmap M24.66). Technique: example-based,
/// one hold kept and one per class of refusal. Oracle: the record's one
/// reader (`effective::held_to`) for what is kept, and the cause.
#[test]
fn a_record_is_held_to_the_switches_asked() {
    use atomos_recipe::checks::Log;
    use atomos_recipe::effective::{Format, Requested, held_to};
    use atomos_recipe::plan::{Logged, SWITCHES};
    let record = "CONFIG_A=y\n# CONFIG_B is not set\n";
    let asked = |value: &str| {
        vec![Requested {
            switch: "CONFIG_A".to_owned(),
            key: "A".to_owned(),
            value: Some(value.to_owned()),
        }]
    };
    let hold = |value: &str, log: &str| {
        let root = root(&[]);
        std::fs::create_dir_all(below(root.path(), "/build")).expect("the build directory");
        std::fs::write(below(root.path(), "/build/.config"), record).expect("the record");
        std::fs::write(below(root.path(), "/build/meson-log.txt"), log).expect("the log");
        let steps = [Step::Hold {
            record: "/build/.config".to_owned(),
            format: Format::Kconfig,
            log: Some(Logged {
                path: "/build/meson-log.txt".to_owned(),
                log: Log::Meson,
                graph: None,
            }),
            symbols: Vec::new(),
            linked: None,
            asked: asked(value),
        }];
        let (asked, ended) = carried(root.path(), &order(None, &steps), succeeded);
        assert!(asked.is_empty(), "no program is started for it");
        (root, ended)
    };

    let (keeping, ended) = hold("CONFIG_A=y", "Checking if \"probe\" runs: YES\n");
    ended.expect("the record holds");
    let expected = held_to(Format::Kconfig, &asked("CONFIG_A=y"), record).expect("it holds");
    assert_eq!(
        std::fs::read_to_string(below(keeping.path(), SWITCHES)).expect("kept"),
        expected.to_string()
    );

    let cause_of = |ended: Result<(), Failed>| match ended {
        Err(Failed::Step {
            index: 1, cause, ..
        }) => cause,
        other => panic!("{other:?}"),
    };
    let (_, ended) = hold("CONFIG_A=m", "");
    assert!(matches!(cause_of(ended), Cause::Switches(_)));
    let (_, ended) = hold("CONFIG_A=y", "Checking if \"probe\" runs: NO (126)\n");
    assert!(matches!(cause_of(ended), Cause::Checks(_)));

    let unrecorded = root(&[]);
    let steps = [Step::Hold {
        record: "/build/.config".to_owned(),
        format: Format::Kconfig,
        log: None,
        symbols: Vec::new(),
        linked: None,
        asked: asked("CONFIG_A=y"),
    }];
    let (_, ended) = carried(unrecorded.path(), &order(None, &steps), succeeded);
    let unread = below(unrecorded.path(), "/build/.config");
    let cause = cause_of(ended);
    assert!(
        matches!(&cause, Cause::Unread { path, .. } if *path == unread),
        "{}",
        atomos_error::said(&cause)
    );
    assert_eq!(
        cause.to_string(),
        format!("{} could not be read", unread.display())
    );

    // A build whose kind writes no log of its checks is held by its record
    // alone.
    std::fs::create_dir_all(below(unrecorded.path(), "/build")).expect("the build directory");
    std::fs::write(below(unrecorded.path(), "/build/.config"), record).expect("the record");
    let (_, ended) = carried(unrecorded.path(), &order(None, &steps), succeeded);
    ended.expect("the record holds");
    assert_eq!(
        std::fs::read_to_string(below(unrecorded.path(), SWITCHES)).expect("kept"),
        expected.to_string()
    );
}

/// Requirement: a Go build's hold step holds each program's symbols to
/// every string its link was asked to set, and a string that names no
/// variable of any program ends the build (brief k3srecipe, item 2), as
/// does a table the build did not leave. Technique: example-based, one
/// hold kept and two refused. Oracle: `go tool nm`'s form, and the cause.
#[test]
fn a_go_build_s_symbols_are_held_to_the_strings_its_link_sets() {
    use atomos_recipe::effective::{Format, Requested};
    let record = "bin/a: go1.26.12\n\tpath\tex.com/m/a\n\tmod\tex.com/m\t(devel)\t\n\
                  \tbuild\t-ldflags=\"-X main.Version=1\"\n\tbuild\tCGO_ENABLED=0\n";
    let hold = |table: Option<&str>| {
        let root = root(&[]);
        std::fs::create_dir_all(below(root.path(), "/effective")).expect("the records");
        std::fs::write(
            below(root.path(), "/effective/go-build-information"),
            record,
        )
        .expect("the record");
        if let Some(table) = table {
            std::fs::write(below(root.path(), "/effective/go-symbols-a"), table)
                .expect("the table");
        }
        let steps = [Step::Hold {
            record: "/effective/go-build-information".to_owned(),
            format: Format::Go,
            log: None,
            symbols: vec!["/effective/go-symbols-a".to_owned()],
            linked: None,
            asked: vec![Requested {
                switch: "-X main.Version=1".to_owned(),
                key: "-X main.Version".to_owned(),
                value: Some("1".to_owned()),
            }],
        }];
        let (asked, ended) = carried(root.path(), &order(None, &steps), succeeded);
        assert!(asked.is_empty(), "no program is started for it");
        ended
    };
    hold(Some("00401000 D main.Version\n")).expect("the string names a variable");
    match hold(Some("00401000 D main.Other\n")) {
        Err(Failed::Step {
            index: 1,
            cause: Cause::Symbols(_),
            ..
        }) => {}
        other => panic!("{other:?}"),
    }
    match hold(None) {
        Err(Failed::Step { index: 1, .. }) => {}
        other => panic!("{other:?}"),
    }
}

/// Requirement: a GN build's hold step holds the flags GN gives a
/// target's link to each the recipe names, and a flag the link lacks ends
/// the build, as does a capture the build did not leave (the review of
/// chromiumbuild, finding 4: `--lto-O2` read from the build). Technique:
/// example-based, one hold kept and two refused. Oracle: `gn desc`'s
/// output, a flag a line, and the cause.
#[test]
fn a_gn_build_s_link_is_held_to_the_flags_its_recipe_names() {
    use atomos_recipe::effective::{Format, Requested};
    use atomos_recipe::plan::Linked;
    let record = r#"[{"name": "thin_lto_enable_optimizations", "current": {"value": "true"}}]"#;
    let hold = |printed: Option<&str>| {
        let root = root(&[]);
        std::fs::create_dir_all(below(root.path(), "/effective")).expect("the records");
        std::fs::write(below(root.path(), "/effective/gn-arguments"), record).expect("the record");
        if let Some(printed) = printed {
            std::fs::write(below(root.path(), "/effective/gn-ldflags"), printed)
                .expect("the flags");
        }
        let steps = [Step::Hold {
            record: "/effective/gn-arguments".to_owned(),
            format: Format::Gn,
            log: None,
            symbols: Vec::new(),
            linked: Some(Linked {
                path: "/effective/gn-ldflags".to_owned(),
                label: "//chrome:chrome_initial".to_owned(),
                flags: vec!["-Wl,--lto-O2".to_owned()],
            }),
            asked: vec![Requested {
                switch: "is_official_build=true implies thin_lto_enable_optimizations".to_owned(),
                key: "thin_lto_enable_optimizations".to_owned(),
                value: Some("true".to_owned()),
            }],
        }];
        let (asked, ended) = carried(root.path(), &order(None, &steps), succeeded);
        assert!(asked.is_empty(), "no program is started for it");
        ended
    };
    hold(Some("-fPIC\n-Wl,--lto-O2\n")).expect("the link takes the flag");
    match hold(Some("-fPIC\n")) {
        Err(Failed::Step {
            index: 1,
            cause: Cause::Linked(_),
            ..
        }) => {}
        other => panic!("{other:?}"),
    }
    match hold(None) {
        Err(Failed::Step { index: 1, .. }) => {}
        other => panic!("{other:?}"),
    }
}

/// Requirement: a configuring script is held to taking every option the
/// plan gives it, and one it says nothing of ends the build, named
/// (roadmap M24.66: no option is dropped unseen). Technique: example-based,
/// one script taken and refused. Oracle: the cause and what it names.
#[test]
fn a_configuring_script_is_held_to_taking_every_option() {
    let root = root(&[]);
    std::fs::create_dir_all(below(root.path(), SOURCE)).expect("the source directory");
    std::fs::write(
        below(root.path(), "/source/configure"),
        "# Check whether --enable-nls was given.\n",
    )
    .expect("the script");
    let accepts = |option: &str| Step::Accepts {
        script: "/source/configure".to_owned(),
        options: vec![option.to_owned()],
    };
    let steps = [accepts("--enable-nls")];
    let (_, ended) = carried(root.path(), &order(None, &steps), succeeded);
    ended.expect("the option is taken");
    let steps = [accepts("--with-zlib")];
    let (_, ended) = carried(root.path(), &order(None, &steps), succeeded);
    match ended {
        Err(Failed::Step {
            cause: Cause::Untaken(untaken),
            ..
        }) => assert_eq!(untaken.0, vec!["--with-zlib".to_owned()]),
        other => panic!("{other:?}"),
    }
}

/// Verifies: REQ-BUILD-793. Technique: fault-injection. Oracle: specification.
///
/// A file the plan installs where no file can be made -- a name past the
/// 255 bytes a file's name has (`NAME_MAX`), refused by the kernel with
/// `ENAMETOOLONG`, not as a file that is there -- ends the build named by
/// both its places, as one the build did not leave does.
#[test]
fn a_file_installed_where_none_can_be_made_ends_the_build() {
    let root = root(&[]);
    std::fs::create_dir_all(below(root.path(), "/build")).expect("the build directory");
    std::fs::write(below(root.path(), "/build/present"), b"built").expect("a built file");
    let to = format!("/destination/usr/bin/{}", "n".repeat(256));
    let steps = [Step::Install {
        from: "/build/present".to_owned(),
        to: to.clone(),
        mode: "755".to_owned(),
    }];
    let (_, ended) = carried(root.path(), &order(None, &steps), succeeded);
    match ended {
        Err(Failed::Step {
            cause: cause @ Cause::Uncopied { .. },
            ..
        }) => assert_eq!(
            cause.to_string(),
            format!(
                "{} could not be copied to {}",
                below(root.path(), "/build/present").display(),
                below(root.path(), &to).display()
            )
        ),
        other => panic!("{other:?}"),
    }
}

/// Requirement: a step whose file cannot be laid ends the build, named for
/// what failed, with the path that failed (roadmap M24.4; clarity round 22,
/// A22-11). Technique: equivalence partitioning -- a file of the release
/// removed that the release lacks (roadmap M24.86), a file made where no
/// directory is, a directory to make where a file is, a file that is the
/// root itself, a file installed that the build did not leave. Oracle: the
/// cause's kind, its paths and its sentence.
#[test]
fn a_step_that_cannot_be_taken_ends_the_build() {
    let root = root(&[]);
    std::fs::create_dir_all(below(root.path(), SOURCE)).expect("the source directory");
    std::fs::write(below(root.path(), "/source/README"), b"a file").expect("a file");
    let at = |path: &str| below(root.path(), path);
    let cases = [
        (
            Step::Remove {
                why: Removal::Unneeded,
                paths: words(&["/source/aclocal.m4"]),
            },
            format!(
                "{} could not be removed",
                at("/source/aclocal.m4").display()
            ),
        ),
        (
            Step::Create {
                path: "/nowhere/ChangeLog".to_owned(),
            },
            format!(
                "{} could not be written",
                at("/nowhere/ChangeLog").display()
            ),
        ),
        (
            Step::Write {
                path: "/source/README/.config".to_owned(),
                lines: words(&["A=y"]),
            },
            format!(
                "the directory {} could not be made",
                at("/source/README").display()
            ),
        ),
        (
            Step::Write {
                path: "/".to_owned(),
                lines: words(&["A=y"]),
            },
            format!("{} could not be written", at("/").display()),
        ),
        // A file the build did not leave cannot be installed: named by
        // both its places.
        (
            Step::Install {
                from: "/build/absent".to_owned(),
                to: "/destination/usr/bin/absent".to_owned(),
                mode: "755".to_owned(),
            },
            format!(
                "{} could not be copied to {}",
                at("/build/absent").display(),
                at("/destination/usr/bin/absent").display()
            ),
        ),
    ];
    for (step, sentence) in cases {
        let steps = [step];
        let (_, ended) = carried(root.path(), &order(None, &steps), succeeded);
        match ended {
            Err(Failed::Step { cause, .. }) => {
                let kind = match (&steps[0], &cause) {
                    (Step::Remove { .. }, Cause::Unremoved { path, .. }) => {
                        *path == at("/source/aclocal.m4")
                    }
                    (Step::Create { .. }, Cause::Unwritten { path, .. }) => {
                        *path == at("/nowhere/ChangeLog")
                    }
                    (Step::Write { path, .. }, Cause::Directory { path: made, .. }) => {
                        path == "/source/README/.config" && *made == at("/source/README")
                    }
                    (Step::Write { .. }, Cause::Unwritten { path, .. }) => *path == at("/"),
                    (
                        Step::Install {
                            from: asked,
                            to: into,
                            ..
                        },
                        Cause::Uncopied { from, to, .. },
                    ) => *from == at(asked) && *to == at(into),
                    _ => false,
                };
                assert!(kind, "{}: {}", steps[0], atomos_error::said(&cause));
                assert_eq!(cause.to_string(), sentence, "{}", steps[0]);
            }
            other => panic!("{}: {other:?}", steps[0]),
        }
    }
}

/// Requirement: a step whose program cannot be started ends the build,
/// named for the start that failed (roadmap M24.4; clarity round 22,
/// A22-11). Technique: fault-injection -- a door that cannot start the
/// program. Oracle: the cause's kind.
#[test]
fn a_program_that_cannot_be_started_ends_the_build() {
    let root = root(&[]);
    let steps = [Step::Run {
        directory: "/build".to_owned(),
        command: words(&["make"]),
    }];
    let mut unable = |_: Program<'_>| -> Result<Ended, std::io::Error> {
        Err(std::io::Error::from(std::io::ErrorKind::NotFound))
    };
    let ended = carry_out(root.path(), &order(None, &steps), &mut unable);
    assert!(
        matches!(
            ended,
            Err(Failed::Step {
                cause: Cause::Unstarted(_),
                ..
            })
        ),
        "{ended:?}"
    );
}

/// An ELF32 relocatable object's file header, as GRUB installs its
/// modules: `e_ident` with the byte order `order` (1 little-endian, 2
/// big-endian), then `e_type` and `e_machine` as their bytes stand in that
/// order -- `ET_REL` with `EM_386` (3) for i386, `EM_PPC` (20) for
/// PowerPC.
fn elf32_relocatable(order: u8, kind: [u8; 2], machine: [u8; 2]) -> Vec<u8> {
    let mut header = b"\x7fELF\x01".to_vec();
    header.extend([order, 1, 0]);
    header.resize(16, 0);
    header.extend(kind);
    header.extend(machine);
    header.resize(52, 0);
    header
}

/// Requirement: the debug information of every ELF file and static
/// library the build installed is separated by the official LLVM's
/// `llvm-objcopy` through the sandbox's door -- kept below the debug
/// place at the file's path with `.debug` added, its sections compressed
/// with zstd, then stripped -- a program or a library of its symbol table
/// but `.comment`, the C library's loader and the C library, a relocatable
/// object of either class and byte order (GRUB's ELF32 modules, loaded by
/// their symbols) and an archive of their debug sections alone -- an ELF
/// file given a link to it and an archive none -- by its first bytes
/// whatever its name, at the destination's top or below it; a file
/// separated already, a link, and any other
/// file are left; a destination that is not there holds nothing to
/// separate (roadmap M24.66; `objcopy(1)`, "--only-keep-debug"). Technique:
/// example-based, a destination of every kind. Oracle: what the door was
/// asked, in the order of the files' paths.
#[test]
fn the_debug_information_of_every_object_is_separated() {
    use atomos_recipe::plan::DESTINATION;
    use atomos_recipe::toolchain::LLVM;
    use atomos_recipe_runner::DEBUG;
    let built = root(&[]);
    let at = |path: &str| below(built.path(), path);
    let lay = |path: &str, bytes: &[u8]| {
        let path = at(path);
        std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
        std::fs::write(path, bytes).expect("laid");
    };
    lay("/destination/tool", b"\x7fELF\x02");
    lay(
        "/destination/usr/bin/tool",
        b"\x7fELF\x02\x01\x01\x00 the rest",
    );
    lay("/destination/usr/lib/libz.a", b"!<arch>\nlibz.o/");
    lay("/destination/usr/lib/libz.so.1", b"\x7fELF");
    let mut start_file = atomos_testkit::elf::Builder::new();
    start_file.file_type(1);
    lay("/destination/usr/lib/crt1.o", &start_file.bytes());
    lay(
        "/destination/usr/lib/grub/i386-pc/normal.mod",
        &elf32_relocatable(1, [1, 0], [3, 0]),
    );
    lay(
        "/destination/usr/lib/grub/powerpc-ieee1275/normal.mod",
        &elf32_relocatable(2, [0, 1], [0, 20]),
    );
    for kept in atomos_recipe_runner::debug::SYMBOLS_KEPT {
        lay(&format!("/destination/{kept}"), b"\x7fELF\x02");
    }
    lay("/destination/usr/bin/script", b"#!/bin/sh\n");
    lay("/destination/usr/share/doc/a", b"x");
    lay("/destination/usr/bin/old", b"\x7fELF\x02");
    lay("/debug/usr/bin/old.debug", b"separated by an earlier pass");
    std::os::unix::fs::symlink("tool", at("/destination/usr/bin/link")).expect("a link");
    let steps = [Step::SeparateDebug];
    let (asked, ended) = carried(built.path(), &order(None, &steps), succeeded);
    ended.expect("separated");
    let objcopy = format!("{LLVM}/bin/llvm-objcopy");
    let separating = |relative: &str, symbols: bool, link: bool| {
        let file = format!("{DESTINATION}/{relative}");
        let kept = format!("{DEBUG}/{relative}.debug");
        let mut stripped = vec![objcopy.clone()];
        if symbols {
            stripped.push("--strip-debug".to_owned());
        } else {
            stripped.extend([
                "--strip-all".to_owned(),
                "--keep-section=.comment".to_owned(),
            ]);
        }
        if link {
            stripped.push(format!("--add-gnu-debuglink={kept}"));
        }
        stripped.push(file.clone());
        vec![
            vec![
                objcopy.clone(),
                "--only-keep-debug".to_owned(),
                "--compress-debug-sections=zstd".to_owned(),
                file,
                kept,
            ],
            stripped,
        ]
    };
    let expected: Vec<Vec<String>> = [
        separating("tool", false, true),
        separating("usr/bin/tool", false, true),
        separating("usr/lib/crt1.o", true, true),
        separating("usr/lib/grub/i386-pc/normal.mod", true, true),
        separating("usr/lib/grub/powerpc-ieee1275/normal.mod", true, true),
        separating("usr/lib/ld-linux-x86-64.so.2", true, true),
        separating("usr/lib/libc.so.6", true, true),
        separating("usr/lib/libz.a", true, false),
        separating("usr/lib/libz.so.1", false, true),
    ]
    .concat();
    assert_eq!(
        asked
            .iter()
            .map(|each| each.command.clone())
            .collect::<Vec<_>>(),
        expected
    );
    assert!(
        asked
            .iter()
            .all(|each| each.directory == "/" && each.into.is_none())
    );
    assert!(
        at("/debug/usr/lib").is_dir(),
        "the debug place's directories are made"
    );

    let empty = root(&[]);
    let (asked, ended) = carried(empty.path(), &order(None, &steps), succeeded);
    ended.expect("nothing to separate");
    assert_eq!(asked, Vec::<Asked>::new());
}

/// Requirement: debug information that cannot be separated ends the build,
/// naming the file -- the tool not started, the tool failing, the debug
/// place's directory not made, a destination that is no directory
/// (roadmap M24.66). Technique: equivalence partitioning, one root per
/// class. Oracle: the cause.
#[test]
fn debug_information_not_separated_ends_the_build() {
    use atomos_recipe_runner::debug::Unseparated;
    let steps = [Step::SeparateDebug];
    let with_a_program = || {
        let built = root(&[]);
        let tool = below(built.path(), "/destination/usr/bin/tool");
        std::fs::create_dir_all(tool.parent().expect("a directory")).expect("made");
        std::fs::write(tool, b"\x7fELF").expect("laid");
        built
    };
    let unseparated = |ended: Result<(), Failed>| match ended {
        Err(Failed::Step {
            cause: Cause::Debug(unseparated),
            ..
        }) => unseparated,
        other => panic!("{other:?}"),
    };

    let built = with_a_program();
    let mut unable = |_: Program<'_>| -> Result<Ended, std::io::Error> {
        Err(std::io::Error::from(std::io::ErrorKind::NotFound))
    };
    let ended = carry_out(built.path(), &order(None, &steps), &mut unable);
    assert!(matches!(
        unseparated(ended),
        Unseparated::Unstarted { file, .. } if file == "usr/bin/tool"
    ));

    let built = with_a_program();
    let (asked, ended) = carried(built.path(), &order(None, &steps), |_| Ended {
        success: false,
        status: "exit status: 1".to_owned(),
    });
    assert_eq!(asked.len(), 1, "nothing is stripped of what was not kept");
    assert!(matches!(
        unseparated(ended),
        Unseparated::Failed { file, status } if file == "usr/bin/tool" && status == "exit status: 1"
    ));

    let built = with_a_program();
    std::fs::write(below(built.path(), "/debug"), b"a file").expect("a file where /debug is");
    let (_, ended) = carried(built.path(), &order(None, &steps), succeeded);
    assert!(matches!(unseparated(ended), Unseparated::Io { .. }));

    let filed = root(&[]);
    std::fs::write(below(filed.path(), "/destination"), b"a file").expect("a file");
    let (_, ended) = carried(filed.path(), &order(None, &steps), succeeded);
    assert!(matches!(
        unseparated(ended),
        Unseparated::Io { path, .. } if path == below(filed.path(), "/destination")
    ));
}

/// A variable's name: what a plan names, the facility's among them.
fn name() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("PATH".to_owned()),
        Just("HOME".to_owned()),
        Just("LC_ALL".to_owned()),
        Just("TZ".to_owned()),
        "[A-Z][A-Z_]{0,8}",
    ]
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Requirement: a program sees the plan's variables, all of them and in
    /// their order, after the facility's -- each of which it sees once,
    /// and only where the plan names none of its name (roadmap M24.4: the
    /// plan says every variable a build sees). Technique: property-based,
    /// plans of any variables, the facility's names among them. Oracle:
    /// the two rules, checked on the list.
    #[test]
    fn the_plans_variables_come_last_and_whole(
        planned in prop::collection::vec((name(), "[ -~]{0,12}"), 0..12),
    ) {
        let order = Order { variables: &planned, ..order(None, &[]) };
        let seen = variables(&order);
        let facility = seen.len() - planned.len();
        prop_assert_eq!(&seen[facility..], &planned[..]);
        for (name, _) in &seen[..facility] {
            prop_assert!(planned.iter().all(|(own, _)| own != name), "{} is the plan's", name);
            prop_assert_eq!(seen[..facility].iter().filter(|(other, _)| other == name).count(), 1);
        }
        if planned.iter().all(|(own, _)| own != "PATH") {
            prop_assert_eq!(&seen[0], &("PATH".to_owned(), PATH.to_owned()));
        }
    }
}

/// A member's name: a few parts, each a name or one of the parts no release
/// holds, below one of two tops.
fn member_name() -> impl Strategy<Value = String> {
    let part = prop_oneof![
        Just("a".to_owned()),
        Just("b".to_owned()),
        Just("..".to_owned()),
        Just(".".to_owned()),
        Just(String::new()),
    ];
    (
        prop_oneof![Just("top"), Just("top"), Just("other"), Just("")],
        prop::collection::vec(part, 0..4),
    )
        .prop_map(|(top, parts)| {
            let mut name = top.to_owned();
            for part in parts {
                name.push('/');
                name.push_str(&part);
            }
            name
        })
}

/// What a member is, its kind by `kind`: a directory, a file, a link to
/// `target`, a hard link to `target`.
fn member_of(kind: u8, target: &str) -> Member<'_> {
    match kind % 4 {
        0 => Member::Directory(0o755),
        1 => Member::File(0o644, b"x"),
        2 => Member::Symlink(target),
        _ => Member::HardLink(target),
    }
}

/// Every path below `directory`, relative to it, a link not followed.
fn every_path(directory: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut waiting = vec![directory.to_path_buf()];
    while let Some(next) = waiting.pop() {
        for entry in std::fs::read_dir(&next).expect("a directory").flatten() {
            let path = entry.path();
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                waiting.push(path.clone());
            }
            found.push(path.strip_prefix(directory).expect("below").to_path_buf());
        }
    }
    found.sort();
    found
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Requirement: whatever a release's archive names, nothing is laid
    /// outside the directory it is unpacked into -- a member outside its
    /// top, a `..`, a path below a link, a hard link to anything -- refused
    /// or laid inside (roadmap M24.4; the classic ways out of a directory
    /// unpacked into). Technique: property-based, archives of any members
    /// of the forms that escape, and targets that point out. Oracle: the
    /// file system -- every path of the test's root is the releases' or
    /// below the source directory, and the directory beside it is empty.
    #[test]
    fn nothing_is_laid_outside_the_source(
        members in prop::collection::vec(
            (member_name(), any::<u8>(), prop_oneof![
                Just("/".to_owned()), Just("..".to_owned()), Just("../beside".to_owned()),
                Just("top/a".to_owned()), Just("a".to_owned()),
            ]),
            0..8,
        ),
    ) {
        // A file's name never ends in a slash: atomos's writer writes none
        // and its reader refuses one (REQ-SIGN-220), so such a name is a
        // directory's here.
        let listed: Vec<(&str, Member<'_>)> = members
            .iter()
            .map(|(name, kind, target)| {
                let member = match member_of(*kind, target) {
                    Member::File(..) if name.ends_with('/') => Member::Directory(0o755),
                    member => member,
                };
                (name.as_str(), member)
            })
            .collect();
        let release = released(&listed);
        let root = root(&[("r.tar.gz", release)]);
        let beside = root.path().join("beside");
        std::fs::create_dir(&beside).expect("the directory beside");
        let _ = carried(root.path(), &order(Some("r.tar.gz"), &[]), succeeded);
        prop_assert!(every_path(&beside).is_empty(), "laid beside: {:?}", every_path(&beside));
        let source = Path::new(SOURCE.trim_start_matches('/'));
        let releases = Path::new(RELEASES.trim_start_matches('/'));
        let home = Path::new(HOME.trim_start_matches('/'));
        for path in every_path(root.path()) {
            prop_assert!(
                path.starts_with(source)
                    || path.starts_with(releases)
                    || path.starts_with(home)
                    || home.starts_with(&path)
                    || path == Path::new("beside"),
                "{} laid outside the source",
                path.display()
            );
        }
    }
}

/// The prologue Clang 23.1.8 writes for a variadic function of a 64 KiB
/// frame (measurement 0584): its stack copied into `%r11` and the frame
/// taken from it, a loop.
const LOOPED: [u8; 17] = [
    0xf3, 0x0f, 0x1e, 0xfa, 0x41, 0x56, 0x53, 0x49, 0x89, 0xe3, 0x49, 0x81, 0xeb, 0x00, 0x00, 0x01,
    0x00,
];

/// A shared library of x86-64 whose `.text`, at 0x1000, begins with
/// `code`, and whose debugging information names `producer` and describes
/// `first`, variadic, at 0x1000, and `second`, not, at 0x1100.
fn variadic_library(producer: &str, code: &[u8]) -> Vec<u8> {
    let (info, abbrev) = atomos_testkit::elf::described(
        producer,
        &[("first", 0x1000, true), ("second", 0x1100, false)],
    );
    let mut text = code.to_vec();
    text.resize(0x200, 0xcc);
    let mut library = atomos_testkit::elf::Builder::new();
    library
        .section_at(".text", 1, (0x6, 0x1000), &text)
        .section(".debug_abbrev", 1, &abbrev)
        .section(".debug_info", 1, &info);
    library.bytes()
}

/// An object file of x86-64 whose one section of code, `.text.first`,
/// holds `code`, and whose debugging information names `producer` and
/// describes `first`, variadic, at 0x1000: where the reader of ELF lays an
/// object's first section that takes memory, so that no relocation needs
/// to move its entry.
fn variadic_object(producer: &str, code: &[u8]) -> Vec<u8> {
    let (info, abbrev) = atomos_testkit::elf::described(producer, &[("first", 0x1000, true)]);
    let mut object = atomos_testkit::elf::Builder::relocatable();
    object
        .section_at(".text.first", 1, (0x6, 0), code)
        .section(".debug_abbrev", 1, &abbrev)
        .section(".debug_info", 1, &info);
    object.bytes()
}

/// A static library as GNU `ar` writes one, of `members`, each by its
/// name: the magic, then each member's header of 60 bytes and its
/// contents, padded to an even length.
fn static_library(members: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let mut out = b"!<arch>\n".to_vec();
    for (name, contents) in members {
        let header = format!(
            "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
            format!("{name}/"),
            0,
            0,
            0,
            644,
            contents.len()
        );
        out.extend(header.as_bytes());
        out.extend(contents);
        if contents.len() % 2 == 1 {
            out.push(b'\n');
        }
    }
    out
}

/// Lays `files` below the destination of a root of the test's own.
fn destination_of(files: &[(&str, Vec<u8>)]) -> tempfile::TempDir {
    let built = root(&[]);
    for (path, bytes) in files {
        let path = below(built.path(), &format!("/destination/{path}"));
        std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
        std::fs::write(path, bytes).expect("laid");
    }
    built
}

/// Verifies: REQ-BUILD-795. Technique: decision table. Oracle:
/// specification -- measurement 0584: a variadic function LLVM compiled
/// with its frame probed in a loop reads its floating-point arguments as
/// zero, and only that one refuses the build, named with its file or its
/// static library's member; GCC's, an unrolled one, an object or a member
/// described without one, a file for another machine and what is no ELF
/// file pass.
#[test]
fn a_build_with_a_variadic_function_llvm_probed_in_a_loop_is_refused_naming_it() {
    let clang = "clang version 23.1.8 (https://github.com/llvm/llvm-project 8bd1f7f)";
    let steps = [Step::Variadic];
    let unrolled = [0x48, 0x81, 0xec, 0xd8, 0x00, 0x00, 0x00, 0x89, 0xfb];
    let (info, abbrev) = atomos_testkit::elf::described(clang, &[("first", 0x1000, false)]);
    let mut object = atomos_testkit::elf::Builder::relocatable();
    object
        .section(".text", 1, &LOOPED)
        .section(".debug_abbrev", 1, &abbrev)
        .section(".debug_info", 1, &info);
    let mut other_machine = variadic_library(clang, &LOOPED);
    other_machine[0x12] = 0xb7;
    let passing = destination_of(&[
        (
            "usr/lib/libgcc-made.so",
            variadic_library("GNU C17 14.2.0", &LOOPED),
        ),
        ("usr/lib/libunrolled.so", variadic_library(clang, &unrolled)),
        ("usr/lib/first.o", object.bytes()),
        (
            "usr/lib/libz.a",
            static_library(&[
                ("gcc.o", variadic_object("GNU C17 14.2.0", &LOOPED)),
                ("unrolled.o", variadic_object(clang, &unrolled)),
                ("notes.txt", b"odd".to_vec()),
            ]),
        ),
        ("usr/lib/firmware.bin", other_machine),
        ("usr/share/doc/a", b"x".to_vec()),
    ]);
    let (asked, ended) = carried(passing.path(), &order(None, &steps), succeeded);
    ended.expect("every variadic function hands its arguments on");
    assert_eq!(asked, Vec::<Asked>::new(), "no program is started");

    let refused = destination_of(&[
        ("usr/bin/tool", variadic_library(clang, &LOOPED)),
        ("usr/lib/libunrolled.so", variadic_library(clang, &unrolled)),
        ("usr/lib/libz.so.1", variadic_library(clang, &LOOPED)),
        (
            "usr/lib/libz.a",
            static_library(&[("first.o", variadic_object(clang, &LOOPED))]),
        ),
    ]);
    let (_, ended) = carried(refused.path(), &order(None, &steps), succeeded);
    match ended {
        Err(Failed::Step {
            index: 1,
            cause: Cause::Variadic(atomos_recipe_runner::variadic::Refused::Exposed { exposed }),
            ..
        }) => assert_eq!(
            exposed,
            [
                "usr/bin/tool: first at 0x1000",
                "usr/lib/libz.a(first.o): first at 0x1000",
                "usr/lib/libz.so.1: first at 0x1000"
            ]
        ),
        other => panic!("{other:?}"),
    }

    // A build that installs nothing has nothing to hold.
    let empty = root(&[]);
    let (_, ended) = carried(empty.path(), &order(None, &steps), succeeded);
    ended.expect("no destination");
}

/// Verifies: REQ-BUILD-795. Technique: equivalence partitioning. Oracle:
/// the cause -- a program whose debugging information cannot be read, or
/// that has code no debugging information describes (the review of
/// clangvariadic, decision 2), a static library whose members cannot be
/// read, or a destination that cannot be walked, ends the build, naming
/// the file.
#[test]
fn a_program_whose_variadic_functions_cannot_be_read_ends_the_build() {
    use atomos_recipe_runner::variadic::Refused;
    let steps = [Step::Variadic];
    let unread = destination_of(&[("usr/bin/tool", b"\x7fELF\x02\x01\x01".to_vec())]);
    let (_, ended) = carried(unread.path(), &order(None, &steps), succeeded);
    assert!(
        matches!(
            &ended,
            Err(Failed::Step {
                cause: Cause::Variadic(Refused::Unread { file, .. }),
                ..
            }) if file == "usr/bin/tool"
        ),
        "{ended:?}"
    );
    let mut stripped = atomos_testkit::elf::Builder::new();
    stripped.section_at(".text", 1, (0x6, 0x1000), &LOOPED);
    let undescribed = destination_of(&[("usr/bin/stripped", stripped.bytes())]);
    let (_, ended) = carried(undescribed.path(), &order(None, &steps), succeeded);
    assert!(
        matches!(
            &ended,
            Err(Failed::Step {
                cause: Cause::Variadic(Refused::Unread {
                    file,
                    cause: atomos_elf::Error::Undescribed,
                }),
                ..
            }) if file == "usr/bin/stripped"
        ),
        "{ended:?}"
    );
    let cut = destination_of(&[("usr/lib/libz.a", b"!<arch>\nfirst.o/".to_vec())]);
    let (_, ended) = carried(cut.path(), &order(None, &steps), succeeded);
    assert!(
        matches!(
            &ended,
            Err(Failed::Step {
                cause: Cause::Variadic(Refused::Archive { file, .. }),
                ..
            }) if file == "usr/lib/libz.a"
        ),
        "{ended:?}"
    );
    let flat = root(&[]);
    std::fs::write(below(flat.path(), "/destination"), b"a file").expect("laid");
    let (_, ended) = carried(flat.path(), &order(None, &steps), succeeded);
    assert!(
        matches!(
            &ended,
            Err(Failed::Step {
                cause: Cause::Variadic(Refused::Io { .. }),
                ..
            })
        ),
        "{ended:?}"
    );
    let said = ended.map_err(|failed| atomos_error::said(&failed));
    assert!(
        said.as_ref()
            .is_err_and(|said| said.contains("the variadic functions installed do not hold")),
        "{said:?}"
    );
}
