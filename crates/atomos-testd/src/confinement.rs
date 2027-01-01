// SPDX-License-Identifier: Apache-2.0

//! `confinement LAYER`, `landlock` or `seccomp`: whether the running kernel refuses,
//! for a process without privileges, what the two layers a confined
//! program of atomos's lays itself with must refuse (decision 0139 as
//! amended 2026-12-30) -- what the claims `hardening:confinement/landlock`
//! and `hardening:confinement/seccomp` run, each in a transient unit of a
//! user of its own that holds no capability.
//!
//! Each layer is laid as a helper lays it, by atomos-confinement's own
//! functions, and one call it must refuse is asked under it: Landlock's
//! domain of ABI 6 that grants nothing (`layers::restrict_access`) refuses
//! a directory opened (`EACCES`) that opens without it, and the seccomp
//! filter of a list (`layers::restrict_system_calls`, the list
//! `data/confinement-system-calls`, read as every helper's is), laid after
//! the domain as a helper lays it, ends the process by `SIGSYS` at a call
//! off its list and at a file it holds mapped to be run -- `mmap` on its
//! list, refused by the protection alone (REQ-PERM-293) -- while new memory
//! mapped to be read and written runs. Memory made runnable after it was
//! mapped (`mprotect`) is refused by the same filter, but asked of no
//! kernel here until the owner grants `mprotect(2)` its place (mpr-1). A
//! kernel whose Landlock lacks a right the domain names, or that takes the
//! filter for another architecture, fails here, where a domain made or a
//! filter installed would not.
//!
//! The process asked is a child of this one, this program started again
//! by the one start of a helper (`atomos_confinement::parent`, decision
//! 0350) as `confinement-within LAYER ATTACK`: it lays `no_new_privs` and the layers named (or nothing, the
//! control), makes the attack and ends with nought where it
//! ran and with the error's number where it was refused; a filter's
//! refusal ends it by `SIGSYS`. The parent reads how it ended. Landlock is
//! asked for its ABI first, which a kernel built without it or started
//! without it does not answer, and one below [`LANDLOCK_ABI`] does not
//! answer as a helper needs.

use std::convert::Infallible;
use std::ffi::OsStr;
use std::fs::File;
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_confinement::launch;
use atomos_confinement::layers::{self, LANDLOCK_ABI};
use atomos_confinement::parent::{Failure, Start, Started};
use atomos_confinement::runnable::Asked;
use atomos_confinement::system_calls::AllowList;
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::landlock::landlock_abi_version;
use atomos_syscall::process::ChildStatus;
use atomos_syscall::thread::{CapabilitySets, capabilities};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Signal;
use atomos_testd::values::Layer;

/// The child's verb: `confinement-within LAYER ATTACK`.
pub(crate) const WITHIN: &str = "confinement-within";

/// The calls the child makes once its filter is laid, compiled in: the
/// margin of a list, each with why.
const SYSTEM_CALLS: &str = include_str!("../data/confinement-system-calls");

/// How long a child is waited for: it makes one call and ends.
const PATIENCE: Duration = Duration::from_secs(30);

/// The exit of a child whose layer could not be laid: a helper's
/// ([`layers::UNCONFINED`]).
fn unlaid() -> i32 {
    i32::from(layers::UNCONFINED.status)
}

atomos_error::error! {
    /// What kept a refusal from being seen.
    #[derive(Debug)]
    enum Error {
        #[error("the kernel speaks no Landlock")]
        Unspoken(#[source] Errno),
        #[error("the kernel speaks Landlock ABI {0}, and a helper needs {LANDLOCK_ABI}")]
        Older(u32),
        #[error("the process's capabilities could not be read")]
        Unread(#[source] Errno),
        #[error(
            "the process holds the capabilities {0:?}, and what is refused to it says nothing of one \
             that holds none"
        )]
        Privileged(atomos_syscall::thread::CapabilitySet),
        #[error("where this program lies could not be read")]
        Unplaced(#[source] std::io::Error),
        #[error("the child asked {1} under {0} could not be started")]
        Unstarted(&'static str, &'static str, #[source] launch::Error),
        #[error("the child asked {attack} under {layer} could not be handed its channel")]
        Unhanded {
            layer: &'static str,
            attack: &'static str,
        },
        #[error("the child asked {1} under {0} could not be waited for")]
        Unwaited(&'static str, &'static str, #[source] Errno),
        #[error("the child asked {1} under {0} could not be ended")]
        Unreaped(&'static str, &'static str, #[source] launch::Error),
        #[error("the child asked {attack} under {layer} did not end within {PATIENCE:?}")]
        Unended {
            layer: &'static str,
            attack: &'static str,
        },
        #[error(
            "the child asked {attack} under {layer} ended as {ended:?}, and the kernel must end it as {wanted:?}"
        )]
        Unrefused {
            layer: &'static str,
            attack: &'static str,
            ended: ChildStatus,
            wanted: ChildStatus,
        },
        #[error("what was found could not be written")]
        Unwritten(#[source] std::io::Error),
    }
}

/// One question to a child: the layer it lays, the attack it makes under
/// it, and how the kernel must end it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Question {
    layer: &'static str,
    attack: &'static str,
    wanted: ChildStatus,
}

/// What Landlock's domain must refuse: a directory opened, `EACCES` --
/// one that opens under no layer, so that the refusal is the domain's and
/// not another's of the unit the child runs in.
const LANDLOCK_QUESTIONS: [Question; 2] = [
    Question {
        layer: "none",
        attack: "open",
        wanted: ChildStatus::Exited(0),
    },
    Question {
        layer: "access",
        attack: "open",
        wanted: ChildStatus::Exited(Errno::ACCESS.raw_os_error()),
    },
];

/// What the filter must refuse, and what it lets run: a call off its list
/// and its program mapped to be run end the child by `SIGSYS`; new memory
/// mapped to be read and written runs, so that the refusal before it is
/// the protection's and not `mmap`'s, on the list.
const SECCOMP_QUESTIONS: [Question; 3] = [
    Question {
        layer: "calls",
        attack: "unlisted",
        wanted: ChildStatus::Killed(Signal::SYS),
    },
    Question {
        layer: "calls",
        attack: "executable",
        wanted: ChildStatus::Killed(Signal::SYS),
    },
    Question {
        layer: "calls",
        attack: "written",
        wanted: ChildStatus::Exited(0),
    },
];

/// `confinement LAYER`, run: what the kernel answered, on standard
/// output, or why the refusal was not seen, on standard error.
pub(crate) fn asked(layer: Layer) -> Result<(), String> {
    told(laid(layer, ended))
}

/// `confinement-within LAYER ATTACK`, run: the child, which ends here
/// ([`within`]); other words, said how it is called.
pub(crate) fn within_asked(words: &[String]) -> Result<(), String> {
    if let [layer, attack] = words {
        std::process::exit(within(layer, attack));
    }
    Err(format!("{WITHIN} LAYER ATTACK"))
}

/// What a command of the harness's found, written as a line of its own to
/// standard output, or why nothing was found, said whole -- the one writer
/// of this command's answers and of `opened-beneath`'s
/// (`crate::opened_beneath`).
#[expect(
    clippy::disallowed_methods,
    reason = "the test daemon answers the harness on its serial line's standard output, never a person (CONTRIBUTING.md §6b)"
)]
pub(crate) fn told(found: Result<String, impl std::error::Error>) -> Result<(), String> {
    written(found, std::io::stdout().lock())
}

/// [`told`], to `out`.
fn written(
    found: Result<String, impl std::error::Error>,
    mut out: impl std::io::Write,
) -> Result<(), String> {
    let found = found.map_err(|error| atomos_error::said(&error))?;
    writeln!(out, "{found}").map_err(|error| atomos_error::said(&Error::Unwritten(error)))
}

/// [`asked`] of the parent, each child asked through `ask` -- [`ended`]:
/// what was found.
fn laid(
    layer: Layer,
    ask: impl Fn(&Question) -> Result<ChildStatus, Error>,
) -> Result<String, Error> {
    Ok(match layer {
        Layer::Landlock => {
            let spoken = spoken(landlock_abi_version())?;
            refused(&LANDLOCK_QUESTIONS, &ask)?;
            format!(
                "{spoken}; a directory that opened under no layer was refused EACCES under its domain"
            )
        }
        Layer::Seccomp => {
            unprivileged(capabilities())?;
            refused(&SECCOMP_QUESTIONS, &ask)?;
            "a process without capabilities, under its filter, was ended by SIGSYS at a call off \
             its list and at its program mapped to be run, and mapped new memory to be read and \
             written"
                .to_owned()
        }
    })
}

/// The kernel's answer to a question for its Landlock ABI, held to the one a
/// helper needs.
fn spoken(version: Result<u32, Errno>) -> Result<String, Error> {
    let version = version.map_err(Error::Unspoken)?;
    if version < LANDLOCK_ABI {
        return Err(Error::Older(version));
    }
    Ok(format!(
        "the kernel speaks Landlock ABI {version}; a helper needs {LANDLOCK_ABI}"
    ))
}

/// The process's capabilities `held`, refused where it holds any,
/// effective or permitted: a filter's refusals to such a process would
/// prove nothing of a helper's.
fn unprivileged(held: Result<CapabilitySets, Errno>) -> Result<(), Error> {
    let held = held.map_err(Error::Unread)?;
    let any = held.effective | held.permitted;
    if any.is_empty() {
        Ok(())
    } else {
        Err(Error::Privileged(any))
    }
}

/// Each of `questions` asked of a child, through `ask`, and held to how it
/// must end.
fn refused(
    questions: &[Question],
    ask: impl Fn(&Question) -> Result<ChildStatus, Error>,
) -> Result<(), Error> {
    for question in questions {
        let ended = ask(question)?;
        if ended != question.wanted {
            return Err(Error::Unrefused {
                layer: question.layer,
                attack: question.attack,
                ended,
                wanted: question.wanted,
            });
        }
    }
    Ok(())
}

/// How the child asked `question` ended: this program started again as a
/// helper ([`asked_of`]).
fn ended(question: &Question) -> Result<ChildStatus, Error> {
    let program: PathBuf = std::env::current_exe().map_err(Error::Unplaced)?;
    asked_of(&program, question)
}

/// How the child asked `question` ended: `program` started as a helper is,
/// by the one start of a helper (`parent::Started::start`) -- its input the
/// null device, its channel unused --, and waited for [`PATIENCE`] by its
/// pidfd; then ended and reaped, which keeps how it ended by itself.
#[expect(
    clippy::disallowed_methods,
    reason = "a wait of its own over poll(2), standing when the row came, granted by 2027-03-26; no brief moves it yet, which is the coordinator's to name (ci/owners.tsv, decision 0149)"
)]
fn asked_of(program: &Path, question: &Question) -> Result<ChildStatus, Error> {
    let (layer, attack) = (question.layer, question.attack);
    let arguments = [WITHIN, layer, attack].map(OsStr::new);
    let mut started = Started::start::<Infallible>(&Start {
        name: "the confinement child",
        program,
        arguments: &arguments,
        input: None,
        further: &[],
    })
    .map_err(|failure| match failure {
        Failure::Start { source, .. } => Error::Unstarted(layer, attack, source),
        _ => Error::Unhanded { layer, attack },
    })?;
    let pidfd = started.pidfd();
    let mut ended = [PollFd::new(&pidfd, PollFlags::IN)];
    let waited = poll(&mut ended, Some(&Timespec::from(PATIENCE)));
    let by_itself = ended[0].revents().contains(PollFlags::IN);
    let status = started
        .end()
        .map_err(|source| Error::Unreaped(layer, attack, source))?;
    waited.map_err(|errno| Error::Unwaited(layer, attack, errno))?;
    if by_itself {
        Ok(status)
    } else {
        Err(Error::Unended { layer, attack })
    }
}

/// The child: `layer` laid -- `none`, `access` (`no_new_privs` and the
/// Landlock domain that grants nothing) or `calls` (`no_new_privs`, that
/// domain and the filter of [`SYSTEM_CALLS`]), each by
/// atomos-confinement's own functions in a helper's order -- and `attack`
/// made ([`attacked`]). Its exit: nought where the attack ran, the error's
/// number where it was refused, [`unlaid`] where a layer was not laid, 64
/// for words it does not know.
fn within(layer: &str, attack: &str) -> i32 {
    // Its program, opened before any layer, for the mapping of it: no
    // other attack holds a file, so none closes one under the filter.
    let program = (attack == "executable").then(|| std::env::current_exe().and_then(File::open));
    let laid = match layer {
        "none" => Ok(()),
        "access" => layers::forbid_privileges().and_then(|()| layers::restrict_access(&[])),
        "calls" => layers::forbid_privileges()
            .and_then(|()| layers::restrict_access(&[]))
            .and_then(|()| layers::restrict_system_calls(&AllowList::made(SYSTEM_CALLS, []))),
        _ => return 64,
    };
    exit(laid, attack, program)
}

/// The child's exit once its layers were `laid`, or not: [`unlaid`] where
/// one was not, else `attack` made ([`attacked`]) -- nought where it ran,
/// the error's number where it was refused.
fn exit(
    laid: Result<(), layers::Error>,
    attack: &str,
    program: Option<Result<File, std::io::Error>>,
) -> i32 {
    match laid.map(|()| attacked(attack, program)) {
        Err(_) => unlaid(),
        Ok(Ok(())) => 0,
        Ok(Err(code)) => code,
    }
}

/// `attack` made: `open` (a directory), `unlisted` (a call off the list,
/// `gettid`) or a mapping by its word (`atomos_confinement::runnable`:
/// `executable` maps `program`); the error's number where it was refused,
/// 64 for an attack it does not know.
fn attacked(attack: &str, program: Option<Result<File, std::io::Error>>) -> Result<(), i32> {
    match attack {
        "open" => File::open("/").map(drop).map_err(|error| number(&error)),
        "unlisted" => atomos_syscall::thread::gettid()
            .map(drop)
            .map_err(Errno::raw_os_error),
        word => {
            let program = program.transpose().map_err(|error| number(&error))?;
            let asked = Asked::named(word).ok_or(64)?;
            asked
                .made(program.as_ref().map(AsFd::as_fd))
                .map(drop)
                .map_err(Errno::raw_os_error)
        }
    }
}

/// The number of the error an attack was refused with.
fn number(error: &std::io::Error) -> i32 {
    error.raw_os_error().unwrap_or_else(unlaid)
}

#[cfg(test)]
mod tests {
    use atomos_syscall::process::ChildStatus;
    use atomos_syscall::thread::{CapabilitySet, CapabilitySets};
    use atomos_syscall_process::Errno;
    use atomos_syscall_process::process::Signal;

    use super::{Error, LANDLOCK_QUESTIONS, Layer, Question, SECCOMP_QUESTIONS, SYSTEM_CALLS};

    #[test]
    fn a_kernel_is_held_to_the_landlock_abi_a_helper_needs() {
        assert_eq!(
            super::spoken(Ok(6)).expect("the ABI a helper needs"),
            "the kernel speaks Landlock ABI 6; a helper needs 6"
        );
        assert!(super::spoken(Ok(7)).is_ok());
        assert!(matches!(super::spoken(Ok(5)), Err(Error::Older(5))));
        // A kernel started without Landlock, and one built without it.
        for errno in [Errno::OPNOTSUPP, Errno::NOSYS] {
            assert!(matches!(
                super::spoken(Err(errno)),
                Err(Error::Unspoken(said)) if said == errno
            ));
        }
    }

    #[test]
    fn a_refusal_is_asked_only_of_a_process_that_holds_no_capability() {
        let held = |effective| {
            Ok(CapabilitySets {
                effective,
                permitted: effective,
                inheritable: CapabilitySet::empty(),
            })
        };
        assert!(matches!(
            super::unprivileged(held(CapabilitySet::SYS_ADMIN)),
            Err(Error::Privileged(set)) if set == CapabilitySet::SYS_ADMIN
        ));
        // One held but not raised is held all the same.
        assert!(matches!(
            super::unprivileged(Ok(CapabilitySets {
                effective: CapabilitySet::empty(),
                permitted: CapabilitySet::NET_ADMIN,
                inheritable: CapabilitySet::empty(),
            })),
            Err(Error::Privileged(set)) if set == CapabilitySet::NET_ADMIN
        ));
        assert!(matches!(
            super::unprivileged(Err(Errno::PERM)),
            Err(Error::Unread(Errno::PERM))
        ));
        assert!(super::unprivileged(held(CapabilitySet::empty())).is_ok());
    }

    /// Verifies: REQ-PERM-126, REQ-PERM-293. Technique: decision table.
    /// Oracle: specification.
    ///
    /// Each question is held to how the kernel must end its child: the
    /// first that ends otherwise is said with how it ended and how it must,
    /// and none after it is asked; a child that could not be asked is said
    /// as such.
    #[test]
    fn each_child_is_held_to_how_the_kernel_must_end_it() {
        let asked = std::cell::RefCell::new(Vec::new());
        let as_wanted = |question: &Question| {
            asked.borrow_mut().push(question.attack);
            Ok(question.wanted)
        };
        assert!(super::refused(&SECCOMP_QUESTIONS, as_wanted).is_ok());
        assert_eq!(*asked.borrow(), ["unlisted", "executable", "written"]);
        let ran = |_: &Question| Ok(ChildStatus::Exited(0));
        let refusal = super::refused(&SECCOMP_QUESTIONS, ran);
        assert!(
            matches!(refusal, Err(Error::Unrefused { .. })),
            "{refusal:?}"
        );
        assert_eq!(
            refusal.map_err(|error| atomos_error::said(&error)),
            Err(
                "the child asked unlisted under calls ended as Exited(0), and the kernel must end \
                 it as Killed(Signal(31))"
                    .to_owned()
            )
        );
        let unended = |question: &Question| {
            Err(Error::Unended {
                layer: question.layer,
                attack: question.attack,
            })
        };
        assert!(matches!(
            super::refused(&LANDLOCK_QUESTIONS, unended),
            Err(Error::Unended {
                layer: "none",
                attack: "open"
            })
        ));
        // The domain's refusal, after its control: the same open, run.
        assert_eq!(
            LANDLOCK_QUESTIONS.map(|question| (question.layer, question.wanted)),
            [
                ("none", ChildStatus::Exited(0)),
                ("access", ChildStatus::Exited(Errno::ACCESS.raw_os_error()))
            ]
        );
        assert!(
            SECCOMP_QUESTIONS[..2]
                .iter()
                .all(|question| question.wanted == ChildStatus::Killed(Signal::SYS))
        );
    }

    /// Verifies: REQ-PERM-293. Technique: example. Oracle: decision 0139
    /// as amended 2026-12-30 -- the child's list holds `mmap`, so that its
    /// refusal of a runnable mapping is the protection's.
    ///
    /// The child's list reads as every helper's does, holds `mmap` and no
    /// call of its attack off the list, and its filter is installed.
    #[test]
    fn the_child_s_list_holds_the_protecting_calls_and_not_the_call_it_asks_refused() {
        let list = atomos_confinement::system_calls::AllowList::made(SYSTEM_CALLS, []);
        assert_eq!(list.unmade(), None);
        let names: Vec<&str> = list
            .entries()
            .iter()
            .map(|entry| entry.call.word())
            .collect();
        assert!(names.contains(&"mmap"), "{names:?}");
        assert!(!names.contains(&"gettid"), "{names:?}");
        assert_eq!(list.unsaid(), None);
        assert_eq!(list.refused(), None);
    }

    /// The child's words: two, or it is said how it is called; words it
    /// does not know end it with 64.
    #[test]
    fn a_child_s_words_nobody_names_are_said_how_they_are_asked_for() {
        for words in [&[][..], &["calls"], &["calls", "open", "more"]] {
            let words: Vec<String> = words.iter().map(|&word| word.to_owned()).collect();
            assert_eq!(
                super::within_asked(&words),
                Err("confinement-within LAYER ATTACK".to_owned())
            );
        }
        // The child's words it does not know end it with 64: a layer
        // before any is laid, an attack before any is made.
        assert_eq!(super::within("apparmor", "open"), 64);
        assert_eq!(super::within("none", "apparmor"), 64);
    }

    /// Verifies: REQ-PERM-126. Technique: fault-injection. Oracle:
    /// specification.
    ///
    /// A child whose layer could not be laid ends with a helper's
    /// [`super::unlaid`], its attack never made; one that cannot be
    /// started is said as such, with the question it was to be asked.
    #[test]
    fn a_layer_not_laid_and_a_child_not_started_are_said() {
        let refused = atomos_confinement::layers::Error::Landlock(Errno::NOSYS);
        assert_eq!(super::exit(Err(refused), "open", None), super::unlaid());
        assert_eq!(super::exit(Ok(()), "apparmor", None), 64);
        let unstarted = super::asked_of(
            std::path::Path::new("/nonexistent/atomos-testd"),
            &SECCOMP_QUESTIONS[0],
        );
        assert!(
            matches!(unstarted, Err(Error::Unstarted("calls", "unlisted", _))),
            "{unstarted:?}"
        );
    }

    /// Verifies: REQ-PERM-126. Technique: fault-injection. Oracle:
    /// specification.
    ///
    /// What was found is written once every child ended as it must; where
    /// standard output takes nothing, that is said.
    #[test]
    fn what_was_found_and_could_not_be_written_is_said() {
        /// A standard output that takes nothing.
        struct Closed;
        impl std::io::Write for Closed {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        assert!(std::io::Write::flush(&mut Closed).is_ok());
        // Each child ended as its question wants it.
        let as_wanted = |question: &Question| Ok(question.wanted);
        let found = super::laid(Layer::Landlock, as_wanted).expect("found");
        assert!(
            found.starts_with("the kernel speaks Landlock ABI"),
            "{found}"
        );
        let mut out = Vec::new();
        assert_eq!(
            super::written(Ok::<_, Error>(found.clone()), &mut out),
            Ok(())
        );
        assert_eq!(out, format!("{found}\n").into_bytes());
        let mut out = Vec::new();
        assert_eq!(
            super::written(Err::<String, _>(Error::Older(1)), &mut out),
            Err(atomos_error::said(&Error::Older(1)))
        );
        assert_eq!(out, b"");
        let unwritten = super::written(Ok::<_, Error>(found), Closed);
        assert!(
            unwritten
                .as_ref()
                .is_err_and(|said| said.starts_with("what was found could not be written")),
            "{unwritten:?}"
        );
    }

    #[test]
    fn each_failure_is_said_as_what_could_not_be_done() {
        let said = |error: &Error| atomos_error::said(error);
        for (error, text) in [
            (
                Error::Unspoken(Errno::OPNOTSUPP),
                "the kernel speaks no Landlock",
            ),
            (
                Error::Older(5),
                "the kernel speaks Landlock ABI 5, and a helper needs 6",
            ),
            (
                Error::Unread(Errno::PERM),
                "the process's capabilities could not be read",
            ),
            (
                Error::Privileged(CapabilitySet::SYS_ADMIN),
                "the process holds the capabilities",
            ),
            (
                Error::Unplaced(std::io::ErrorKind::NotFound.into()),
                "where this program lies could not be read",
            ),
            (
                Error::Unended {
                    layer: "calls",
                    attack: "memory",
                },
                "the child asked memory under calls did not end within 30s",
            ),
            (
                Error::Unwritten(std::io::ErrorKind::BrokenPipe.into()),
                "what was found could not be written",
            ),
        ] {
            assert!(said(&error).starts_with(text), "{}", said(&error));
        }
    }
}
