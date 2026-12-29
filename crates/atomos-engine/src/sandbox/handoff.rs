// SPDX-License-Identifier: Apache-2.0

//! The commands, handed from one part of the inside to the next on its
//! standard input -- never on a command line, which every account on the
//! machine reads in `/proc` -- and the pipe they come on held open by the
//! part that wrote them for as long as the next one runs, so that a part
//! whose parent was killed before it could be made to end with it finds
//! out, and ends before it runs anything. With them goes which sandbox the
//! run is ([`Shape`]), which every part reads from what it was handed and
//! from nothing beside it. And back the other way, the byte the first part
//! says through a pipe of its own once it has a namespace of its own, which
//! the builder waits for beside the part's end ([`said_ready`]).

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

use super::Error;
use super::error::OrUnavailable as _;

/// Which sandbox a run is: what it maps, what it lays under the programs,
/// and what comes back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Shape {
    /// The package path's (decision 0055): a range of subordinate ids, the
    /// image kept on disk under an overlay, and what changed read back. It
    /// is dpkg's, and leaves with it at the exit's stage B5 (roadmap M24.29).
    Packages,
    /// The package path's, its one program asked rather than run
    /// ([`super::Sandbox::ask`]): what it writes on its standard output is
    /// kept beside the tree as the answer, rather than logged. Said in what
    /// the inside is handed, never by a file beside it, which a run at the
    /// same time would read as its own.
    Asked,
    /// A recipe's (roadmap M24.6): the builder's own id alone, the
    /// toolchain read-only, and one output directory read back.
    Recipe,
    /// A recipe's plan carried out (roadmap M24.4): a recipe's sandbox,
    /// laid at the places the plan names, its steps taken by
    /// `atomos-recipe-runner` rather than commands run.
    Realise,
}

impl Shape {
    /// Where the programs' root is laid, in the sandbox's directory `work`.
    pub(super) fn merged(self, work: &Path) -> PathBuf {
        match self {
            Self::Packages | Self::Asked => work.join(super::ROOT).join(super::MERGED),
            Self::Recipe => work.join(super::recipe::PLACE).join(super::MERGED),
            Self::Realise => work.join(super::realise::PLACE).join(super::MERGED),
        }
    }

    /// Where the files of the machine a build sees are laid
    /// ([`super::hermetic::the_machine_laid`]): a recipe's and a plan's
    /// place, none for the package path's.
    pub(super) fn machine(self, work: &Path) -> Option<PathBuf> {
        match self {
            Self::Packages | Self::Asked => None,
            Self::Recipe => Some(work.join(super::recipe::PLACE).join(super::recipe::MACHINE)),
            Self::Realise => Some(
                work.join(super::realise::PLACE)
                    .join(super::recipe::MACHINE),
            ),
        }
    }

    /// How a sentence names it.
    pub(super) fn said(self) -> &'static str {
        match self {
            Self::Packages => "the package path's run",
            Self::Asked => "the package path's question",
            Self::Recipe => "a recipe's build",
            Self::Realise => "a recipe's plan",
        }
    }

    /// The ids its namespace is given.
    pub(super) fn ids(self) -> Ids {
        match self {
            Self::Packages | Self::Asked => Ids::Subordinate,
            Self::Recipe | Self::Realise => Ids::Own,
        }
    }
}

/// The ids a namespace of the sandbox is given -- a run's, or its warden's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Ids {
    /// The builder as root and the range `/etc/subuid` and `/etc/subgid`
    /// give it, through the two set-user-ID helpers (decision 0055).
    Subordinate,
    /// The builder as root and no other id, written by the build itself for
    /// a namespace it owns: no helper (roadmap M24.6).
    Own,
}

/// What a part of the inside is handed on its standard input: its shape,
/// and the commands -- or, for a plan, its order --, and for a recipe's
/// build the run's job server.
#[derive(serde::Serialize, serde::Deserialize)]
pub(super) struct Handed<C> {
    /// Which sandbox it is.
    pub(super) shape: Shape,
    /// The programs, each a list of its words.
    pub(super) commands: C,
    /// Where each program may write: the directories of the tree beneath
    /// which its Landlock domain lets it write, one list for each of the
    /// commands, in their order (`atomos_modulekit::sandbox::writable`;
    /// the root for one that writes the whole tree). The package path's
    /// alone: a recipe's places are its own sandbox's, and written only
    /// where there are some.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) writable: Vec<Vec<String>>,
    /// A plan's order: [`Shape::Realise`]'s alone, whose commands are none,
    /// so that nothing of it is a secret; written only where there is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) order: Option<super::realise::Ordered>,
    /// The run's job server, the named pipe on the build machine that the
    /// programs' process binds at [`atomos_recipe_runner::JOBSERVER`]: a
    /// recipe's build's alone ([`Shape::Recipe`], [`Shape::Realise`]);
    /// written only where there is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) jobserver: Option<PathBuf>,
}

/// What a part of the inside is handed beside its commands: a plan's
/// order, and the run's job server for a recipe's build.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Beside<'a> {
    /// A plan's order: [`Shape::Realise`]'s alone.
    pub(super) order: Option<&'a super::realise::Ordered>,
    /// The run's job server's named pipe on the build machine: a recipe's
    /// build's alone.
    pub(super) jobserver: Option<&'a Path>,
}

/// The commands a part was handed, as [`decoded`] reads them: each word a
/// secret text of atomos-secret's, in secret memory, wiped when it goes and
/// never printed -- the one secret type (decision 0156). Their bytes as
/// they came, before, are secret memory's too ([`handed`]).
pub(super) type Commands = Vec<Vec<atomos_secret::SecretString>>;

/// The most bytes of commands a part of the inside reads from its standard
/// input: far past any build's -- a step's commands are a few kilobytes --
/// and made at once, never grown.
const LONGEST_COMMANDS: usize = 16 << 20;

/// The shape and the commands as they go to the inside on its standard
/// input, and from each part of it to the next: JSON, the shape's name and
/// a list of commands, each a list of its words. A secret, as it may carry
/// one: written into secret memory, which grows as it is written and wipes
/// the room it leaves.
pub(super) fn encoded<W: serde::Serialize>(
    shape: Shape,
    (commands, writable): (&[Vec<W>], &[Vec<String>]),
    beside: Beside<'_>,
) -> atomos_secret::Bytes {
    let mut written = atomos_secret::Buffer::new();
    // A shape, a list of lists of strings and an order of strings, numbers
    // and steps: nothing in it can fail to serialise.
    let _ = atomos_json::to_writer(
        &mut written,
        &Handed {
            shape,
            commands,
            writable: writable.to_vec(),
            order: beside.order.cloned(),
            jobserver: beside.jobserver.map(Path::to_path_buf),
        },
    );
    atomos_secret::bytes(written.expose_secret())
}

/// `commands` written to the next part of the inside, `to`, as [`handed`]
/// reads them: their length, eight bytes little-endian, and then them. Their
/// end is not the pipe's -- the part that writes them holds the pipe open
/// for as long as the next part runs ([`handed_on`]), so that the pipe ending
/// early says the writer is gone.
pub(super) fn framed(to: &mut impl std::io::Write, commands: &[u8]) -> Result<(), std::io::Error> {
    to.write_all(
        &u64::try_from(commands.len())
            .unwrap_or(u64::MAX)
            .to_le_bytes(),
    )?;
    to.write_all(commands)
}

/// The commands this part of the inside was handed on its standard input,
/// `from`, as [`framed`] writes them, at most [`LONGEST_COMMANDS`] bytes --
/// and the part that wrote them still there once they are read.
///
/// That part holds the pipe open until this one ends, so a pipe hung up is
/// that part gone: killed before this one was made to end with it
/// ([`super::ends_with_its_parent`]), which no signal then makes up for. This one
/// ends too, then, before it runs anything -- rather than run a build's
/// programs to their end for no build, into a tree its warden is taking
/// away.
#[expect(
    clippy::disallowed_methods,
    reason = "a wait of its own over poll(2), standing when the row came, granted by 2027-03-26; no brief moves it yet, which is the coordinator's to name (ci/owners.tsv, decision 0149)"
)]
pub(super) fn handed(
    mut from: impl std::io::Read + std::os::fd::AsFd,
) -> Result<atomos_secret::Bytes, Error> {
    let at = |source| Error::Io {
        path: "the commands on standard input".to_owned(),
        source,
    };
    let mut length = [0u8; 8];
    from.read_exact(&mut length).map_err(at)?;
    let length = u64::from_le_bytes(length);
    let longest = usize::try_from(length)
        .ok()
        .filter(|length| *length <= LONGEST_COMMANDS)
        .ok_or_else(|| {
            at(std::io::Error::new(
                std::io::ErrorKind::FileTooLarge,
                format!("more than {LONGEST_COMMANDS} bytes"),
            ))
        })?;
    let bytes = atomos_secret::whole(&mut (&mut from).take(length), longest).map_err(at)?;
    if bytes.expose_secret().len() != longest {
        return Err(at(std::io::ErrorKind::UnexpectedEof.into()));
    }
    // Asked for nothing: a hang-up is answered unasked, and at once.
    let mut above = [atomos_syscall::event::PollFd::new(
        &from,
        atomos_syscall::event::PollFlags::empty(),
    )];
    let now = atomos_syscall::time::Timespec::from(std::time::Duration::ZERO);
    atomos_syscall::event::poll(&mut above, Some(&now)).map_err(|error| at(error.into()))?;
    if above[0]
        .revents()
        .contains(atomos_syscall::event::PollFlags::HUP)
    {
        return Err(Error::Unavailable {
            why: "the part of the sandbox that started this one is gone, so this one ends \
                  before it runs anything"
                .to_owned(),
        });
    }
    Ok(bytes)
}

/// The shape and commands `bytes` hold, as [`encoded`] writes them: JSON's
/// reader makes each word a string of the heap, which goes into secret
/// memory at once and is wiped as it goes (`SecretString::from`).
pub(super) fn decoded(bytes: &[u8]) -> Result<Handed<Commands>, Error> {
    let Handed {
        shape,
        commands,
        writable,
        order,
        jobserver,
    } = atomos_json::from_slice::<Handed<Vec<Vec<String>>>>(bytes).map_err(|error| Error::Io {
        path: "the commands on standard input".to_owned(),
        source: std::io::Error::new(std::io::ErrorKind::InvalidData, error),
    })?;
    let commands: Commands = commands
        .into_iter()
        .map(|command| {
            command
                .into_iter()
                .map(atomos_secret::SecretString::from)
                .collect()
        })
        .collect();
    // An order and a plan's sandbox come together or not at all: a part
    // that reads one is never left to tell what the other would have said.
    if (shape == Shape::Realise) != order.is_some() {
        return Err(Error::Unavailable {
            why: "a plan's order is handed with a plan's sandbox, and only with one".to_owned(),
        });
    }
    // The job server is a recipe's build's: the package path's programs
    // take their jobs from none.
    if jobserver.is_some() && !matches!(shape, Shape::Recipe | Shape::Realise) {
        return Err(Error::Unavailable {
            why: "the run's job server is handed with a recipe's sandbox, and only with one"
                .to_owned(),
        });
    }
    // Where each program may write comes with every program of the package
    // path's, and with none of a recipe's, whose places are its sandbox's:
    // a program is never left to write where nothing said it may.
    let written_for = match shape {
        Shape::Packages | Shape::Asked => commands.len(),
        Shape::Recipe | Shape::Realise => 0,
    };
    if writable.len() != written_for {
        return Err(Error::Unavailable {
            why: format!(
                "{} programs of {} were handed with where {} of them may write, where {} \
                 should be",
                commands.len(),
                shape.said(),
                writable.len(),
                written_for
            ),
        });
    }
    Ok(Handed {
        shape,
        commands,
        writable,
        order,
        jobserver,
    })
}

/// Start the next part of the inside -- `start` laid out with the pipe its
/// `commands` come on as its standard input -- and wait for it. A part that
/// ends before it has read them all says how it ended, which says more than
/// the pipe it left.
pub(super) fn handed_on<'a>(
    start: impl FnOnce(std::process::Stdio) -> super::Start<'a>,
    commands: &[u8],
) -> Result<std::process::ExitStatus, std::io::Error> {
    let (reader, mut writer) = std::io::pipe()?;
    let mut child = super::started(start(reader.into()))?;
    let written = framed(&mut writer, commands);
    // Held until the part ends: its end, closed by the kernel as this
    // process ends, is how the part knows it was not left ([`handed`]).
    let status = child.wait();
    drop(writer);
    let status = status?;
    if status.success() {
        written?;
    }
    Ok(status)
}

/// The inside told on `told_here`, the build's end of the pair of sockets
/// that is its standard input, whether to go on (`go`) -- whatever
/// happened, it waits for a byte: a sandbox that is never told to go on is
/// a process that never ends -- and then handed its commands, `encoded`:
/// an inside told not to go on reads none of them, and is gone, which is no
/// failure of the telling. The socket, which the caller holds until the
/// inside has ended, and whether the telling reached it: what an inside
/// told to go on that could not be spoken to failed at ([`super::Step::Told`]).
pub(super) fn told_to_go_on(
    told_here: std::os::fd::OwnedFd,
    go: bool,
    encoded: &[u8],
) -> (std::os::unix::net::UnixStream, bool) {
    let mut told = std::os::unix::net::UnixStream::from(told_here);
    let byte: &[u8] = if go { b"g" } else { b"n" };
    let spoken = told
        .write_all(byte)
        .and_then(|()| framed(&mut told, encoded))
        .is_ok();
    (told, spoken)
}

/// Whether the sandbox said it has a namespace of its own -- a byte through
/// `ready` -- before it ended.
///
/// Whichever comes first, the kernel says so: the pipe has something to
/// read, or the descriptor of the process is readable once it has ended. So
/// nothing here waits against a clock, which on a loaded machine would fail
/// a sandbox that was merely slow to start. Through a named pipe rather than
/// the sandbox's standard output, because that is what its programs say, and
/// a channel that shares a pipe with a program that prints is a channel that
/// deadlocks when the program prints enough.
#[expect(
    clippy::disallowed_methods,
    reason = "a wait of its own over poll(2), standing when the row came, granted by 2027-03-26; no brief moves it yet, which is the coordinator's to name (ci/owners.tsv, decision 0149)"
)]
pub(super) fn said_ready(
    ready: &std::fs::File,
    child: &std::process::Child,
) -> Result<bool, Error> {
    use atomos_syscall::event::{PollFd, PollFlags};

    let process = atomos_syscall_process::process::Pid::from_child(child.id())
        .ok_or(atomos_syscall_process::Errno::SRCH)
        .and_then(|pid| {
            atomos_syscall::process::pidfd_open(pid, atomos_syscall::process::PidfdFlags::empty())
        })
        .or_unavailable("the sandbox's process could not be watched")?;
    let mut asked = [
        PollFd::new(ready, PollFlags::IN),
        PollFd::new(&process, PollFlags::IN),
    ];
    atomos_syscall::event::poll(&mut asked, None)
        .or_unavailable("the sandbox could not be waited for")?;
    // Readable, or written to and closed: what it wrote is what it said. A
    // sandbox that ended before it said anything has nothing to read.
    let mut said = [0u8; 1];
    Ok(!asked[0].revents().is_empty()
        && matches!(std::io::Read::read(&mut &*ready, &mut said), Ok(1)))
}

#[cfg(test)]
mod tests {
    /// A plan's order of every kind of field: a release, its certificate, a
    /// variable, the root's layers and a place laid of its own.
    fn an_order() -> super::super::realise::Ordered {
        super::super::realise::Ordered {
            release: Some("zstd-1.5.7.tar.gz".to_owned()),
            certificate: Some(atomos_recipe::value::Sha256::of(b"a certificate")),
            variables: vec![("CC".to_owned(), "clang".to_owned())],
            steps: Vec::new(),
            root: vec!["standing/0".to_owned(), "standing/2".to_owned()],
            placed: vec![super::super::realise::Placed {
                path: "/opt/llvm".to_owned(),
                layers: vec!["standing/1".to_owned()],
                executable: true,
            }],
            unrun: vec!["/usr/lib/libz.so.1".to_owned()],
        }
    }

    #[test]
    fn commands_go_in_as_they_come_out() {
        let commands = vec![
            vec!["/usr/bin/busybox".to_owned(), ";;".to_owned()],
            Vec::new(),
            vec!["a b\nc".to_owned()],
        ];
        let order = an_order();
        let writable = [
            vec!["/".to_owned()],
            vec!["/etc".to_owned(), "/var/cache/a\"b".to_owned()],
            Vec::new(),
        ];
        let jobserver = std::path::Path::new("/tmp/.jobserver-0/jobserver");
        for (shape, writable, order, jobserver) in [
            (super::Shape::Packages, &writable[..], None, None),
            (super::Shape::Asked, &writable[..], None, None),
            (super::Shape::Recipe, &[][..], None, None),
            (super::Shape::Recipe, &[][..], None, Some(jobserver)),
            (
                super::Shape::Realise,
                &[][..],
                Some(&order),
                Some(jobserver),
            ),
        ] {
            let beside = super::Beside { order, jobserver };
            let handed = super::decoded(
                super::encoded(shape, (&commands, writable), beside).expose_secret(),
            )
            .expect("read back");
            assert_eq!(handed.shape, shape);
            let words: Vec<Vec<&str>> = handed
                .commands
                .iter()
                .map(|command| {
                    command
                        .iter()
                        .map(atomos_secret::SecretBox::expose_secret)
                        .collect()
                })
                .collect();
            assert_eq!(words, commands);
            assert_eq!(handed.writable, writable);
            assert_eq!(handed.order.as_ref(), order);
            assert_eq!(handed.jobserver.as_deref(), jobserver);
        }
        // An order without a plan's sandbox, or a plan's sandbox without
        // one, is refused as it is read.
        for (shape, order, jobserver) in [
            (super::Shape::Realise, None, None),
            (super::Shape::Recipe, Some(&order), None),
            (super::Shape::Packages, None, Some(jobserver)),
            (super::Shape::Asked, None, Some(jobserver)),
        ] {
            let beside = super::Beside { order, jobserver };
            let refused =
                super::decoded(super::encoded(shape, (&commands, &[]), beside).expose_secret())
                    .err()
                    .expect("shape and what is handed beside disagree");
            assert!(
                atomos_error::said(&refused).contains("only with one"),
                "{}",
                atomos_error::said(&refused)
            );
        }
        // A program of the package path's handed without where it may
        // write, or a recipe's with it: refused as it is read, naming how
        // many of each came.
        for (shape, writable, order, should) in [
            (super::Shape::Packages, &writable[..2], None, 3),
            (super::Shape::Asked, &[][..], None, 3),
            (super::Shape::Recipe, &writable[..], None, 0),
            (super::Shape::Realise, &writable[..], Some(&order), 0),
        ] {
            let beside = super::Beside {
                order,
                jobserver: None,
            };
            let refused = super::decoded(
                super::encoded(shape, (&commands, writable), beside).expose_secret(),
            )
            .err()
            .expect("not one for each");
            assert_eq!(
                atomos_error::said(&refused),
                format!(
                    "the sandbox could not be set up: 3 programs of {} were handed with where {} \
                     of them may write, where {should} should be",
                    shape.said(),
                    writable.len(),
                )
            );
        }
        let refused = super::decoded(b"[[1]]").err().expect("no words");
        assert!(
            atomos_error::said(&refused).contains("the commands on standard input"),
            "{}",
            atomos_error::said(&refused)
        );
    }

    /// Requirement: the commands a part was handed are kept in the one
    /// secret type, in secret memory, once decoded (decision 0156; the
    /// review of 2026-12-27, finding 5). Technique: every word of a
    /// handed list. Oracle: the kernel's own name of the mapping each word
    /// lies in, `secretmem`.
    #[test]
    fn decoded_commands_lie_in_secret_memory() {
        let commands = vec![vec!["/usr/bin/true".to_owned(), "a token".to_owned()]];
        let handed = super::decoded(
            super::encoded(
                super::Shape::Recipe,
                (&commands, &[]),
                super::Beside::default(),
            )
            .expose_secret(),
        )
        .expect("read back");
        let maps = std::fs::read_to_string("/proc/self/maps").expect("the map");
        for word in handed.commands.iter().flatten() {
            let address = word.expose_secret().as_ptr().addr();
            let mapping = maps
                .lines()
                .find(|line| {
                    let (start, end) = line
                        .split(' ')
                        .next()
                        .and_then(|range| range.split_once('-'))
                        .expect("a range");
                    let start = usize::from_str_radix(start, 16).expect("hexadecimal");
                    let end = usize::from_str_radix(end, 16).expect("hexadecimal");
                    (start..end).contains(&address)
                })
                .expect("mapped");
            assert!(mapping.contains("secretmem"), "{mapping}");
        }
    }

    #[test]
    fn commands_are_read_only_while_the_part_that_handed_them_is_there() {
        use std::io::Write as _;
        // Handed by a part still there: read, and only them.
        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        super::framed(&mut writer, b"[]").expect("written");
        writer.write_all(b"more").expect("written");
        assert_eq!(super::handed(&reader).expect("read").expose_secret(), b"[]");

        // Handed by a part that was killed before this one could be made to
        // end with it: all of them there, and refused.
        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        super::framed(&mut writer, b"[]").expect("written");
        drop(writer);
        // Every copy of the writer gone first: a test of this binary that
        // starts a program at this moment holds one until that program
        // starts, so the hang-up is waited for -- as an event, within a
        // bound.
        assert!(
            atomos_testkit::peers::hung_up(&reader, atomos_testkit::timeout::Timeout::Start),
            "the writer's copies are gone within the bound"
        );
        let refused = super::handed(&reader).expect_err("the writer is gone");
        assert!(
            atomos_error::said(&refused).contains("is gone, so this one ends before it runs"),
            "{}",
            atomos_error::said(&refused)
        );

        // Longer than any build's commands: refused before a byte of them
        // is read.
        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        let past = u64::try_from(super::LONGEST_COMMANDS + 1).expect("a length");
        writer.write_all(&past.to_le_bytes()).expect("written");
        let refused = super::handed(&reader).expect_err("too long");
        assert!(
            atomos_error::said(&refused).contains("more than 16777216 bytes"),
            "{}",
            atomos_error::said(&refused)
        );

        // Cut short, or not handed at all: said as what could not be read.
        for written in [&b"\x0a\0\0\0\0\0\0\0[]"[..], &b""[..]] {
            let (reader, mut writer) = std::io::pipe().expect("a pipe");
            writer.write_all(written).expect("written");
            drop(writer);
            let refused = super::handed(&reader).expect_err("cut short");
            let said = atomos_error::said(&refused);
            assert!(
                said.starts_with("the sandbox at the commands on standard input: "),
                "{written:?}: {said}"
            );
        }
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Any commands with either shape -- words of any character,
        /// control characters escaped as six bytes among them -- are
        /// written as JSON writes them, however far the secret memory
        /// grows (a property test; the oracle is `atomos-json`'s output).
        #[test]
        fn any_commands_are_written_as_json_writes_them(
            commands in proptest::collection::vec(
                proptest::collection::vec("[\\PC\\x00-\\x1f\"\\\\]{0,12}", 0..4),
                0..4,
            ),
            writable in proptest::collection::vec(
                proptest::collection::vec("[\\PC\\x00-\\x1f\"\\\\]{0,12}", 0..4),
                0..4,
            ),
            recipe in proptest::bool::ANY,
        ) {
            let shape = if recipe { super::Shape::Recipe } else { super::Shape::Packages };
            let written = atomos_json::to_vec(&super::Handed {
                shape,
                commands: &commands,
                writable: writable.clone(),
                order: None,
                jobserver: None,
            })
            .expect("written");
            let encoded = super::encoded(shape, (&commands, &writable), super::Beside::default());
            proptest::prop_assert_eq!(encoded.expose_secret(), written.as_slice());
        }
    }
}
