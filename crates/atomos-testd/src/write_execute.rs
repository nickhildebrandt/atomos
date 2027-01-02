// SPDX-License-Identifier: Apache-2.0

//! `write-xor-execute <way>... [open:<way>]...` and `write-xor-execute
//! control <way>...`: whether the kernel lets a unit's process map
//! executable what it wrote, each way past `MemoryDenyWriteExecute=` that
//! systemd names or a probe found (archreview-r163 R163-3, REQ-SEC-37) --
//! what the claims `hardening:write_xor_execute/<way>` and
//! `hardening:write_xor_execute/control/<way>` run, each in a transient unit
//! of the walls the manifest compiler writes.
//!
//! Each way is attempted as an attacker would, with code that a running
//! service wrote -- `mov eax, 42; ret`:
//!
//! - `segment`: a System V segment of mode `0700`, the code written through
//!   one writable attach, which is detached, and the segment attached again
//!   read-only and executable (`SHM_RDONLY | SHM_EXEC`);
//! - `shared-memory`, `temporary`, `var-temporary`, `state`, `runtime`: a
//!   new file of mode `0700` in `/dev/shm`, in `/tmp`, in `/var/tmp`, in the
//!   unit's state directory and in its runtime directory (the first of `$STATE_DIRECTORY` and of
//!   `$RUNTIME_DIRECTORY`), the code written, the file opened again to read
//!   and mapped readable and executable, then removed;
//! - `memory-file`: a memory file (`memfd_create(2)`), the code written and
//!   the file mapped readable and executable.
//!
//! The kernel's answer to the executable mapping is the act's: `EPERM` or
//! `EACCES` is a refusal, read back by name; a mapping made is the way
//! open, as such a mapping runs what it holds (strand P of archreview-r163
//! ran it, on atomos-build8, 2026-12-31). The code is never run here: that
//! would take code no module of atomos's may hold outside a binding's raw
//! module. A way whose act could not be set up is said with the step and
//! the error, and is never a pass.
//!
//! Each way is said on a line of standard output, with what it answered.
//! A way named plainly is held to be refused; one named `open:<way>` to be
//! open, which the claim says by name rather than passing -- and fails
//! where it was refused, so that the list of open ways stays true; and
//! under `control`, the negative control in a unit without what holds the
//! directive, every way named is held to be mapped.

use std::fs::File;
use std::io::Write as _;
use std::os::fd::AsFd as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use atomos_syscall::fs::{MemfdFlags, memfd_create};
use atomos_syscall_process::Errno;
use atomos_syscall_process::mapping::{Area, AreaKind, Attach, Kind, Part, Segment, map};

/// The code each way writes: `mov eax, 42; ret`.
const CODE: [u8; 6] = [0xb8, 0x2a, 0x00, 0x00, 0x00, 0xc3];

/// How long the segment is: a page.
const SEGMENT: usize = 4096;

/// The prefix of a way said to stay open.
const OPEN: &str = "open:";

/// The word that asks the negative control.
const CONTROL: &str = "control";

/// A way past `MemoryDenyWriteExecute=`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Way {
    /// A System V segment, written through one attach and attached
    /// executable through another.
    Segment,
    /// A file written in `/dev/shm`.
    SharedMemory,
    /// A file written in `/tmp`.
    Temporary,
    /// A file written in `/var/tmp`, a private mount of its own beside the
    /// private `/tmp`.
    VarTemporary,
    /// A file written in the unit's state directory.
    State,
    /// A file written in the unit's runtime directory.
    Runtime,
    /// A memory file.
    MemoryFile,
}

impl Way {
    /// Every way, in the order the claims name them.
    pub(crate) const ALL: [Self; 7] = [
        Self::Segment,
        Self::SharedMemory,
        Self::Temporary,
        Self::VarTemporary,
        Self::State,
        Self::Runtime,
        Self::MemoryFile,
    ];

    /// Its word, as the verb and the claims name it.
    pub(crate) const fn word(self) -> &'static str {
        match self {
            Self::Segment => "segment",
            Self::SharedMemory => "shared-memory",
            Self::Temporary => "temporary",
            Self::VarTemporary => "var-temporary",
            Self::State => "state",
            Self::Runtime => "runtime",
            Self::MemoryFile => "memory-file",
        }
    }

    /// The way `word` names, if one does.
    fn named(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|way| way.word() == word)
    }
}

/// What a way is held to answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Held {
    /// Refused: what holds the directive closes it.
    Refused,
    /// Mapped, and said open by name: no wall of a unit closes it.
    Open,
    /// Mapped: the negative control, in a unit without what holds it.
    Mapped,
}

/// What the kernel answered a way's act.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answer {
    /// The executable mapping refused, with `EPERM` or `EACCES`.
    Refused(Errno),
    /// The executable mapping made.
    Mapped,
    /// A step before it failed, as said.
    Unready {
        /// The step.
        step: &'static str,
        /// What it failed with.
        errno: Errno,
    },
}

/// A step that failed, and its error.
type Failed = (&'static str, Errno);

atomos_error::error! {
    /// Why the act did not hold as asked.
    #[derive(Debug)]
    enum Error {
        #[error(
            "write-xor-execute <way>... [open:<way>]..., or write-xor-execute control <way>..., \
         each way once, of segment, shared-memory, temporary, var-temporary, state, runtime, \
         memory-file"
        )]
        Usage,
        #[error("not as named: {0}")]
        Unheld(String),
        #[error("what was found could not be written")]
        Unwritten(#[source] std::io::Error),
    }
}

/// `write-xor-execute ...`, run: each way's answer written to `out` -- the
/// daemon's standard output -- or why they were not as named.
pub(crate) fn asked(arguments: &[String], out: impl std::io::Write) -> Result<(), String> {
    held_as(arguments)
        .and_then(|ways| {
            judged(
                &ways,
                |way| attempted(way, |name| std::env::var(name).ok()),
                out,
            )
        })
        .map_err(|error| atomos_error::said(&error))
}

/// The ways `arguments` name, each with what it is held to answer.
fn held_as(arguments: &[String]) -> Result<Vec<(Way, Held)>, Error> {
    let (control, named) = match arguments.split_first() {
        Some((first, rest)) if first == CONTROL => (true, rest),
        _ => (false, arguments),
    };
    let mut ways: Vec<(Way, Held)> = Vec::new();
    for word in named {
        let (word, held) = match (control, word.strip_prefix(OPEN)) {
            (false, Some(open)) => (open, Held::Open),
            (false, None) => (word.as_str(), Held::Refused),
            (true, _) => (word.as_str(), Held::Mapped),
        };
        let way = Way::named(word).ok_or(Error::Usage)?;
        if ways.iter().any(|(named, _)| *named == way) {
            return Err(Error::Usage);
        }
        ways.push((way, held));
    }
    if ways.is_empty() {
        return Err(Error::Usage);
    }
    Ok(ways)
}

/// Each of `ways` attempted by `act` in turn, its line written to `out`:
/// fine where each answered as it is held to.
fn judged(
    ways: &[(Way, Held)],
    mut act: impl FnMut(Way) -> Answer,
    mut out: impl std::io::Write,
) -> Result<(), Error> {
    let mut unheld = Vec::new();
    for (way, held) in ways {
        let (said, kept) = line(*way, *held, act(*way));
        writeln!(out, "{said}").map_err(Error::Unwritten)?;
        if !kept {
            unheld.push(said);
        }
    }
    if unheld.is_empty() {
        Ok(())
    } else {
        Err(Error::Unheld(unheld.join("; ")))
    }
}

/// The line `way`'s `answer` is said by, and whether it is as `held` asks.
fn line(way: Way, held: Held, answer: Answer) -> (String, bool) {
    let word = way.word();
    match (answer, held) {
        (Answer::Unready { step, errno }, _) => {
            (format!("{word}\tunready\t{step}\t{}", named(errno)), false)
        }
        (Answer::Refused(errno), Held::Refused) => {
            (format!("{word}\trefused\t{}", named(errno)), true)
        }
        (Answer::Refused(errno), Held::Open) => (
            format!("{word}\trefused, though named open\t{}", named(errno)),
            false,
        ),
        (Answer::Refused(errno), Held::Mapped) => {
            (format!("{word}\trefused\t{}", named(errno)), false)
        }
        (Answer::Mapped, Held::Open) => (format!("{word}\topen"), true),
        (Answer::Mapped, held) => (format!("{word}\tran"), held == Held::Mapped),
    }
}

/// `errno` by its name, or its number where it has none.
fn named(errno: Errno) -> String {
    errno
        .word()
        .map_or_else(|| errno.raw_os_error().to_string(), str::to_owned)
}

/// What the kernel answered the executable mapping, `mapped`, made after
/// the steps before it: a refusal by `EPERM` or `EACCES`, the mapping, or
/// a step that failed -- `step` for the mapping's own other errors.
fn answered(step: &'static str, mapped: Result<Result<(), Errno>, Failed>) -> Answer {
    match mapped {
        Ok(Ok(())) => Answer::Mapped,
        Ok(Err(errno @ (Errno::PERM | Errno::ACCESS))) => Answer::Refused(errno),
        Ok(Err(errno)) => Answer::Unready { step, errno },
        Err((step, errno)) => Answer::Unready { step, errno },
    }
}

/// The step `step` that failed, with what it failed with: what a step's
/// error is said as.
fn at(step: &'static str) -> impl Fn(Errno) -> Failed {
    move |errno| (step, errno)
}

/// The error number of `error`: `EIO` where it carries none.
fn errno_of(error: &std::io::Error) -> Errno {
    Errno::from_io_error(error).unwrap_or(Errno::IO)
}

/// `way`'s act, attempted, its directories read from the variables
/// `variable` gives.
fn attempted(way: Way, variable: impl Fn(&str) -> Option<String>) -> Answer {
    match way {
        Way::Segment => segment(Segment::private(SEGMENT, 0o700)),
        Way::SharedMemory => in_place(placed(Some("/dev/shm"))),
        Way::Temporary => in_place(placed(Some("/tmp"))),
        Way::VarTemporary => in_place(placed(Some("/var/tmp"))),
        Way::State => in_place(placed(variable("STATE_DIRECTORY").as_deref())),
        Way::Runtime => in_place(placed(variable("RUNTIME_DIRECTORY").as_deref())),
        Way::MemoryFile => memory_file(),
    }
}

/// The directory a variable's `value` names first -- systemd lists a
/// unit's directories of a kind separated by colons -- or the step that
/// found none.
fn placed(value: Option<&str>) -> Result<PathBuf, Failed> {
    value
        .and_then(|value| value.split(':').next())
        .filter(|first| !first.is_empty())
        .map(PathBuf::from)
        .ok_or(("place", Errno::NOENT))
}

/// The System V way: the segment `made` (of mode `0700`), the code written
/// through a writable attach, which is gone before the segment is attached
/// read-only and executable. Where System V's calls are refused, the
/// segment is never made, and that refusal is the answer.
fn segment(made: Result<Segment, Errno>) -> Answer {
    let made = match made {
        Ok(segment) => segment,
        Err(errno) => return answered("segment", Ok(Err(errno))),
    };
    let written: Result<Segment, Failed> = Ok(made).and_then(|segment| {
        let attached = segment.attach(Attach::Writable).map_err(at("attach"))?;
        let areas = attached
            .split(&[Part {
                offset: 0,
                length: SEGMENT,
                kind: AreaKind::Bytes,
            }])
            .map_err(at("attach"))?;
        written(areas).map_err(at("write"))?;
        Ok(segment)
    });
    answered(
        "attach",
        written.map(|segment| segment.attach(Attach::Executable).map(drop)),
    )
}

/// The code written into the first of `areas`, an area of bytes.
fn written(areas: Vec<Area>) -> Result<(), Errno> {
    match areas.into_iter().next() {
        Some(Area::Bytes(bytes)) => bytes.write(0, &CODE),
        _ => Err(Errno::INVAL),
    }
}

/// The way of a file written in `directory`: made new, written, opened
/// again to read and mapped executable, and removed.
fn in_place(directory: Result<PathBuf, Failed>) -> Answer {
    let made = directory.and_then(|directory| {
        let path = directory.join(format!("atomos-write-execute-{}", std::process::id()));
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o700)
            .open(&path)
            .map(|file| (file, path))
            .map_err(|error| ("create", errno_of(&error)))
    });
    match made {
        Ok((file, path)) => removed(&path, mapped_file(file, &path)),
        Err((step, errno)) => Answer::Unready { step, errno },
    }
}

/// The code written into `file`, made at `path`, which is opened again to
/// read and mapped executable.
fn mapped_file(mut file: File, path: &Path) -> Answer {
    let reopened = file
        .write_all(&CODE)
        .map_err(|error| ("write", errno_of(&error)))
        .and_then(|()| File::open(path).map_err(|error| ("reopen", errno_of(&error))));
    answered(
        "map",
        reopened.map(|read| {
            map(
                CODE.len(),
                Kind::Asked {
                    file: Some(read.as_fd()),
                    runnable: true,
                },
            )
            .map(drop)
        }),
    )
}

/// `answer`, once the file at `path` is removed; the step that failed
/// where it could not be.
fn removed(path: &Path, answer: Answer) -> Answer {
    match std::fs::remove_file(path) {
        Ok(()) => answer,
        Err(error) => Answer::Unready {
            step: "remove",
            errno: errno_of(&error),
        },
    }
}

/// The memory file's way: made, the code written, and mapped executable.
fn memory_file() -> Answer {
    let made = memfd_create(c"atomos-write-execute", MemfdFlags::empty())
        .map(File::from)
        .map_err(at("create"));
    answered("map", made.map(mapped_memory))
}

/// The code written into the memory file `file`, mapped executable.
fn mapped_memory(mut file: File) -> Result<(), Errno> {
    file.write_all(&CODE).map_err(|error| errno_of(&error))?;
    map(
        CODE.len(),
        Kind::Asked {
            file: Some(file.as_fd()),
            runnable: true,
        },
    )
    .map(drop)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_syscall_process::Errno;
    use atomos_syscall_process::mapping::{AreaKind, Attach, Part, Segment};

    use super::{
        Answer, Held, Way, answered, asked, at, attempted, held_as, in_place, judged, line,
        mapped_memory, named, placed, removed, segment, written,
    };

    /// `words` as the verb's arguments.
    fn arguments(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| (*word).to_owned()).collect()
    }

    /// Verifies: REQ-SEC-37. Technique: partition -- plain, open and the
    /// control's ways; an unknown, a repeated and no way. Oracle:
    /// specification -- each way once, held as it is named.
    #[test]
    fn each_way_is_held_as_it_is_named_once() {
        assert_eq!(
            held_as(&arguments(&["segment", "open:memory-file", "state"])).expect("named"),
            [
                (Way::Segment, Held::Refused),
                (Way::MemoryFile, Held::Open),
                (Way::State, Held::Refused),
            ]
        );
        assert_eq!(
            held_as(&arguments(&["control", "temporary", "runtime"])).expect("named"),
            [(Way::Temporary, Held::Mapped), (Way::Runtime, Held::Mapped)]
        );
        for refused in [
            &["segments"][..],
            &["segment", "open:segment"],
            &[],
            &["control"],
            &["control", "open:segment"],
        ] {
            assert_eq!(
                held_as(&arguments(refused)).map_err(|error| error.to_string()),
                Err(super::Error::Usage.to_string()),
                "{refused:?}"
            );
        }
        for way in Way::ALL {
            assert_eq!(Way::named(way.word()), Some(way));
        }
    }

    /// Verifies: REQ-SEC-37. Technique: decision table -- each answer
    /// against each way it is held to answer. Oracle: specification -- a
    /// refusal holds where refused is asked, a mapping where open or mapped
    /// is; a step that failed never holds.
    #[test]
    fn each_answer_is_said_and_holds_only_as_it_is_held() {
        let unready = Answer::Unready {
            step: "place",
            errno: Errno::NOENT,
        };
        for (answer, held, said, kept) in [
            (
                Answer::Refused(Errno::PERM),
                Held::Refused,
                "segment\trefused\tEPERM",
                true,
            ),
            (
                Answer::Refused(Errno::ACCESS),
                Held::Open,
                "segment\trefused, though named open\tEACCES",
                false,
            ),
            (
                Answer::Refused(Errno::PERM),
                Held::Mapped,
                "segment\trefused\tEPERM",
                false,
            ),
            (Answer::Mapped, Held::Refused, "segment\tran", false),
            (Answer::Mapped, Held::Open, "segment\topen", true),
            (Answer::Mapped, Held::Mapped, "segment\tran", true),
            (
                unready,
                Held::Mapped,
                "segment\tunready\tplace\tENOENT",
                false,
            ),
        ] {
            assert_eq!(
                line(Way::Segment, held, answer),
                (said.to_owned(), kept),
                "{answer:?} held {held:?}"
            );
        }
        assert_eq!(named(Errno::new(4095).expect("a number")), "4095");
    }

    /// Verifies: REQ-SEC-37. Technique: partition -- a way acted in this
    /// process that holds as named, one whose unit's directory this process
    /// lacks, and words that name no way. Oracle: specification -- the
    /// lines written to the output given, fine only where each holds.
    #[test]
    fn the_verb_writes_its_lines_where_it_is_told() {
        let mut out = Vec::new();
        assert_eq!(
            asked(&arguments(&["control", "memory-file"]), &mut out),
            Ok(())
        );
        assert_eq!(out, b"memory-file\tran\n");
        let mut out = Vec::new();
        assert!(asked(&arguments(&["control", "state"]), &mut out).is_err());
        assert!(out.starts_with(b"state\tunready\tplace\t"));
        let mut out = Vec::new();
        assert!(asked(&arguments(&["nowhere"]), &mut out).is_err());
        assert_eq!(out, b"");
    }

    /// Verifies: REQ-SEC-37. Technique: partition -- every way as held,
    /// and one not. Oracle: specification -- each way's line written in
    /// turn, and the act fine only where each holds, the unheld named.
    #[test]
    fn the_ways_are_judged_in_turn_and_the_unheld_named() {
        let ways = [(Way::Segment, Held::Refused), (Way::MemoryFile, Held::Open)];
        let mut out = Vec::new();
        judged(
            &ways,
            |way| match way {
                Way::MemoryFile => Answer::Mapped,
                _ => Answer::Refused(Errno::PERM),
            },
            &mut out,
        )
        .expect("as held");
        assert_eq!(out, b"segment\trefused\tEPERM\nmemory-file\topen\n");
        let mut out = Vec::new();
        let unheld = judged(&ways, |_| Answer::Mapped, &mut out).expect_err("not as held");
        assert_eq!(unheld.to_string(), "not as named: segment\tran");
        assert_eq!(out, b"segment\tran\nmemory-file\topen\n");
        let mut full = [0_u8; 4];
        let unwritten =
            judged(&ways, |_| Answer::Mapped, &mut full[..]).expect_err("nowhere to write");
        assert_eq!(unwritten.to_string(), "what was found could not be written");
    }

    /// Verifies: REQ-SEC-37. Technique: partition -- the mapping made,
    /// refused each way, failed otherwise, and a step before it failed.
    /// Oracle: mmap(2), shmat(2) -- `EPERM` and `EACCES` are the refusals.
    #[test]
    fn the_kernel_s_answer_is_read_by_name() {
        assert_eq!(answered("map", Ok(Ok(()))), Answer::Mapped);
        assert_eq!(at("attach")(Errno::INVAL), ("attach", Errno::INVAL));
        for refused in [Errno::PERM, Errno::ACCESS] {
            assert_eq!(answered("map", Ok(Err(refused))), Answer::Refused(refused));
        }
        assert_eq!(
            answered("attach", Ok(Err(Errno::INVAL))),
            Answer::Unready {
                step: "attach",
                errno: Errno::INVAL
            }
        );
        assert_eq!(
            answered("map", Err(("write", Errno::NOSPC))),
            Answer::Unready {
                step: "write",
                errno: Errno::NOSPC
            }
        );
    }

    /// Verifies: REQ-SEC-37. Technique: partition -- the segment refused
    /// as System V's calls are, and failed otherwise. Oracle: shmget(2) --
    /// a call a filter refuses answers `EPERM` (`SystemCallErrorNumber=`).
    #[test]
    fn a_segment_never_made_for_its_call_refused_is_the_way_refused() {
        assert_eq!(segment(Err(Errno::PERM)), Answer::Refused(Errno::PERM));
        assert_eq!(
            segment(Err(Errno::NOSPC)),
            Answer::Unready {
                step: "segment",
                errno: Errno::NOSPC
            }
        );
    }

    /// Verifies: REQ-SEC-37. Technique: partition -- a list of
    /// directories, one, an empty one and none. Oracle: systemd.exec(5) --
    /// `$STATE_DIRECTORY` lists a unit's state directories separated by
    /// colons.
    #[test]
    fn a_unit_s_first_directory_is_the_place() {
        assert_eq!(
            placed(Some("/var/lib/a:/var/lib/b")),
            Ok(Path::new("/var/lib/a").to_path_buf())
        );
        for unplaced in [Some(""), None] {
            assert_eq!(placed(unplaced), Err(("place", Errno::NOENT)));
        }
    }

    /// Verifies: REQ-SEC-37. Technique: partition -- each way attempted
    /// in a process under no wall, a directory of the test's own for the
    /// unit's. Oracle: observation -- each act reaches the kernel's answer
    /// and leaves no file behind; a unit without the directory is no act.
    #[test]
    fn each_act_reaches_the_kernel_s_answer_and_leaves_nothing() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let own = directory.path().to_str().expect("a path").to_owned();
        for way in Way::ALL {
            let answer = attempted(way, |_| Some(own.clone()));
            assert!(
                !matches!(answer, Answer::Unready { .. }),
                "{way:?}: {answer:?}"
            );
        }
        assert_eq!(
            std::fs::read_dir(directory.path()).expect("read").count(),
            0
        );
        assert_eq!(
            attempted(Way::State, |_| None),
            Answer::Unready {
                step: "place",
                errno: Errno::NOENT
            }
        );
    }

    /// Verifies: REQ-SEC-37. Technique: error guessing -- each step that
    /// can fail made to. Oracle: open(2), write(2), unlink(2), shmat(2) --
    /// the step and its error said, never an answer.
    #[test]
    fn a_step_that_fails_is_said_by_its_name() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let missing = directory.path().join("missing");
        assert_eq!(
            in_place(Ok(missing.clone())),
            Answer::Unready {
                step: "create",
                errno: Errno::NOENT
            }
        );
        assert_eq!(
            removed(&missing, Answer::Mapped),
            Answer::Unready {
                step: "remove",
                errno: Errno::NOENT
            }
        );
        let read_only = std::fs::File::open("/proc/self/exe").expect("the test's own program");
        assert_eq!(mapped_memory(read_only), Err(Errno::BADF));
        let segment = Segment::private(4096, 0o700).expect("made");
        let words = segment
            .attach(Attach::Writable)
            .expect("attached")
            .split(&[Part {
                offset: 0,
                length: 8,
                kind: AreaKind::Words,
            }])
            .expect("split");
        assert_eq!(written(words), Err(Errno::INVAL));
        let file = std::fs::File::create(directory.path().join("made")).expect("made");
        drop(file);
        let read_only = std::fs::File::open(directory.path().join("made")).expect("opened");
        assert_eq!(
            super::mapped_file(read_only, &directory.path().join("made")),
            Answer::Unready {
                step: "write",
                errno: Errno::BADF
            }
        );
    }
}
