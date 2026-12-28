// SPDX-License-Identifier: Apache-2.0

//! The reading helper: what parses the bytes of a crashed process that its
//! user may have shaped (decision 0139). The handler, its own account's by
//! then and holding no capability, starts it through
//! `atomos_confinement::launch` -- the one start of a helper -- as the
//! handler's own program with the one word [`ARGUMENT`] ([`Reader`]), and
//! hands it three descriptors and nothing else: their channel, a stream
//! socket ([`CHANNEL`]), and the program's and the crash site's files the
//! handler opened as root ([`PROGRAM_FILE`], [`MODULE_FILE`]), where it
//! did. It looks up nothing by a path.
//!
//! The helper takes its descriptors ([`given`]) and confines itself in all
//! five layers ([`confine`]: its [`LIMITS`], no capability, no new
//! privileges and no dump of its memory, a Landlock domain with no place,
//! and its list of system calls, `data/system-calls`, the trace of its
//! reference work) before it reads a byte. Then it reads the handler's
//! [`crate::exchange::Kept`] on the channel, parses it and the two files
//! ([`described`]): the program's file name from the `exe` link's path,
//! the crash site's module and offset from its line of `maps`, the units
//! from `cgroup`, the build identifiers and the address from the ELF
//! headers ([`crate::elf`]). It answers what it found and waits on the
//! channel until the handler ends it ([`work`]).
//!
//! The handler waits for it within its own deadline ([`asked`]). A helper
//! that could not be started, could not confine itself, ended before it
//! answered or answered what does not read costs the crash its details
//! alone: the crash is said by the kernel's words, and why the rest is
//! missing ([`Unanswered`]). A crash is never lost, and never parsed
//! unconfined instead.
//!
//! A crash of the helper starts no other handler: confined, it is not
//! dumpable, and the kernel hands no process that is not to a handler
//! (`fs/coredump.c`, `do_coredump`) -- the end its filter gives it at its
//! exit, `SIGSYS`, among them; and before it is confined it is a process
//! of the handler's own account, whose crash the handler reads nothing of
//! (`crate::program`).

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd as _, BorrowedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use atomos_confinement::launch::{self, Ending, Helper, Program};
use atomos_confinement::layers::{self, Confinement, Limits, UNCONFINED};
use atomos_confinement::system_calls::AllowList;
use atomos_syscall::process::ChildStatus;

use crate::exchange::{self, Kept, Malformed};
use crate::process::{Described, Observed};
use crate::{elf, maps};

/// The word the handler's program is started with as the reading helper.
pub const ARGUMENT: &str = "reading";

/// The helper's descriptor of its channel to the handler.
pub const CHANNEL: RawFd = 3;

/// The helper's descriptor of the program's file, where the handler opened
/// it.
pub const PROGRAM_FILE: RawFd = 4;

/// The helper's descriptor of the crash site's file, where the handler
/// opened it.
pub const MODULE_FILE: RawFd = 5;

/// The helper's limits: 256 MiB of address space -- it reads at most a
/// file's headers and notes ([`crate::elf`]) and three fields of at most
/// [`exchange::LONGEST`] bytes -- no file grown, eight descriptors, and a
/// second of processor time: a reading takes milliseconds.
pub const LIMITS: Limits = Limits {
    address_space: 256 << 20,
    file_size: 0,
    descriptors: 8,
    processor_seconds: 1,
};

/// The helper's list of system calls, compiled in: the trace of its
/// reference work (`tests/reading.rs` makes it again with
/// `ATOMOS_BLESS=1`).
pub const SYSTEM_CALLS: &str = include_str!("../data/system-calls");

/// The helper's list: [`SYSTEM_CALLS`] read. A list not made holds why,
/// and the helper's start ends with it (`AllowList::made`).
#[must_use]
pub fn system_calls() -> AllowList {
    AllowList::made(SYSTEM_CALLS, [])
}

/// The reading helper as the handler starts it: its program and its words.
#[derive(Debug, Clone)]
pub struct Reader {
    /// Its file, by an absolute path.
    pub path: PathBuf,
    /// Its words after its name.
    pub arguments: Vec<OsString>,
}

impl Reader {
    /// A machine's: the handler's own program ([`crate::PROGRAM`]) with the
    /// word [`ARGUMENT`].
    #[must_use]
    pub fn machine() -> Self {
        Self {
            path: PathBuf::from(crate::PROGRAM),
            arguments: vec![OsString::from(ARGUMENT)],
        }
    }
}

/// Why the reading helper said nothing of the process.
#[derive(Debug, thiserror::Error)]
pub enum Unanswered {
    /// Its channel could not be made, or failed.
    #[error("the channel to the reading helper failed")]
    Channel(#[source] io::Error),
    /// It could not be started.
    #[error("the reading helper could not be started")]
    Start(#[source] launch::Error),
    /// It could not confine itself, and read nothing.
    #[error("the reading helper could not confine itself, and read nothing")]
    Unconfined,
    /// It ended before it answered.
    #[error("the reading helper ended before it answered: {0}")]
    Ended(Ending),
    /// Its answer does not read.
    #[error("the reading helper's answer does not read")]
    Answer(#[source] Malformed),
}

/// What the reading helper `reader` says of the process the handler
/// `observed`, the crashed process's real `user`'s: started with the
/// channel and the two files, handed what was kept, and its answer read;
/// then ended. The caller bounds the wait (`crate::program`): a helper
/// that never answers holds this call until the handler ends.
///
/// # Errors
///
/// [`Unanswered`], why it said nothing.
pub fn asked(reader: &Reader, observed: &Observed, user: u32) -> Result<Described, Unanswered> {
    let (mut channel, theirs) = UnixStream::pair().map_err(Unanswered::Channel)?;
    let mut descriptors: Vec<(BorrowedFd<'_>, RawFd)> = vec![(theirs.as_fd(), CHANNEL)];
    descriptors.extend(
        observed
            .program_file()
            .map(|file| (file.as_fd(), PROGRAM_FILE)),
    );
    descriptors.extend(
        observed
            .module_file()
            .map(|file| (file.as_fd(), MODULE_FILE)),
    );
    let environment = launch::environment();
    let environment: Vec<&OsStr> = environment.iter().map(OsString::as_os_str).collect();
    let arguments: Vec<&OsStr> = reader.arguments.iter().map(OsString::as_os_str).collect();
    let mut helper = Helper::start(&Program {
        path: &reader.path,
        arguments: &arguments,
        descriptors: &descriptors,
        environment: &environment,
    })
    .map_err(Unanswered::Start)?;
    drop(theirs);
    let answer = channel
        .write_all(&observed.kept(user).framed())
        .and_then(|()| exchange::frame(&mut channel));
    let error = match answer {
        Ok(body) => return exchange::answered(&body).map_err(Unanswered::Answer),
        Err(error) => error,
    };
    let refused = malformed(&error);
    let ended = helper.end().map_err(|_| Unanswered::Channel(error))?;
    Err(match (refused, ended) {
        (Some(refused), _) => Unanswered::Answer(refused),
        (None, ChildStatus::Exited(UNCONFINED)) => Unanswered::Unconfined,
        (None, ended) => Unanswered::Ended(Ending(ended)),
    })
}

/// The frame `error` refused as one that does not read
/// ([`exchange::frame`]), where it is that.
fn malformed(error: &io::Error) -> Option<Malformed> {
    error.get_ref()?.downcast_ref::<Malformed>().copied()
}

/// What the helper is handed: the channel and the two files, each where
/// it was handed and could be taken.
#[derive(Debug)]
pub struct Given {
    /// The channel to the handler.
    pub channel: Option<UnixStream>,
    /// The program's file.
    pub program: Option<File>,
    /// The crash site's file.
    pub module: Option<File>,
}

/// The helper's descriptors taken, while a descriptor may still be marked
/// to close at an exec: first thing in `main`, before [`confine`].
#[must_use]
pub fn given() -> Given {
    let taken = |number| atomos_syscall::io::take_inherited_number(number).ok();
    Given {
        channel: taken(CHANNEL).map(UnixStream::from),
        program: taken(PROGRAM_FILE).map(File::from),
        module: taken(MODULE_FILE).map(File::from),
    }
}

/// The helper confined by its limits and its list, for good: first thing
/// after [`given`], while it has one thread. A layer that cannot be laid
/// ends it with [`UNCONFINED`] (`layers::confine`).
pub fn confine() {
    layers::confine(&Confinement {
        limits: LIMITS,
        system_calls: &system_calls(),
        beneath: &[],
    });
}

/// The helper's work on what it was `given`: [`serve`]d, or nothing where
/// it has no channel to answer on; why it ended said (`layers::ended`).
/// `given` is borrowed and never dropped: closing a descriptor is a call
/// off the helper's list.
pub fn work(given: &mut Given) {
    match given.channel.as_mut() {
        Some(channel) => {
            let failed = serve(channel, given.program.as_ref(), given.module.as_ref());
            layers::ended("the crash handler's reading ended", &failed);
        }
        None => layers::ended(
            "the crash handler's reading has no channel",
            &io::Error::from(io::ErrorKind::NotConnected),
        ),
    }
}

/// The helper's work: what was kept read from `channel`, parsed with the
/// `program` and `module` files ([`described`]), the answer written, and
/// the channel waited on until the handler ends the helper. A channel that
/// fails, or that the handler closes, or a frame that does not read, ends
/// the work: what it answered is returned.
pub fn serve(
    channel: &mut (impl Read + Write),
    program: Option<&File>,
    module: Option<&File>,
) -> io::Error {
    let kept = exchange::frame(channel).and_then(|body| {
        Kept::read(&body).map_err(|malformed| io::Error::new(io::ErrorKind::InvalidData, malformed))
    });
    let kept = match kept {
        Ok(kept) => kept,
        Err(error) => return error,
    };
    if let Err(error) = channel.write_all(&exchange::answer(&described(&kept, program, module))) {
        return error;
    }
    let mut byte = [0; 1];
    loop {
        match channel.read(&mut byte) {
            Ok(0) => return io::ErrorKind::UnexpectedEof.into(),
            Ok(_) => {}
            Err(error) => return error,
        }
    }
}

/// What is said of the process `kept` tells of, with its `program`'s file
/// and the crash site's `module` file: the program's file name, where its
/// link's path names a file ([`maps::a_file_s`]); the units its control
/// group places it in, read by the one reader of that file
/// (`atomos_peer::unit`); the crash site's module, where its line of
/// `maps` is a mapping of a file's that may run and that file reads as a
/// program's or a library's; the build identifiers; and the address --
/// within the module, as its ELF headers number it, or the process's own.
#[must_use]
pub fn described(kept: &Kept, program: Option<&File>, module: Option<&File>) -> Described {
    let image = |file: Option<&File>| file.and_then(|file| elf::read(file).ok());
    let group = std::str::from_utf8(&kept.group)
        .ok()
        .and_then(|text| atomos_peer::unit::group(text).ok());
    let site = maps::holding(&kept.mapping, kept.instruction)
        .filter(|mapping| mapping.executable && mapping.of_a_file())
        .and_then(|mapping| {
            let name = file_name(Path::new(mapping.path?))?;
            Some((name, mapping.file_offset(kept.instruction)))
        });
    let module = site.and_then(|(name, offset)| Some((name, offset, image(module)?)));
    Described {
        program: std::str::from_utf8(&kept.program)
            .ok()
            .filter(|path| maps::a_file_s(path))
            .and_then(|path| file_name(Path::new(path))),
        build_id: image(program).and_then(|image| image.build_id),
        unit: group
            .as_ref()
            .and_then(atomos_peer::unit::Group::holder)
            .map(|placement| placement.unit),
        user_unit: group
            .as_ref()
            .and_then(|group| group.manager(kept.user).ok().flatten())
            .map(|placement| placement.unit),
        address: match &module {
            Some((_, offset, image)) => image.address(*offset),
            None => Some(kept.instruction),
        },
        module_build_id: module
            .as_ref()
            .and_then(|(_, _, image)| image.build_id.clone()),
        module: module.map(|(name, _, _)| name),
    }
}

/// The file name of `path`, a link's target or a mapped file's path, as
/// the kernel writes one: without the ` (deleted)` it adds to a file
/// removed since.
fn file_name(path: &Path) -> Option<String> {
    let name = path.file_name()?.to_string_lossy();
    let name = name.strip_suffix(" (deleted)").unwrap_or(&name);
    (!name.is_empty()).then(|| name.to_owned())
}

#[cfg(test)]
mod tests {
    use std::io::{self, Read, Write};

    use super::{LIMITS, described, serve, system_calls};
    use crate::exchange::{self, Kept};
    use crate::process::Described;

    /// A channel that reads `input`, then fails or ends, and whose writes
    /// fail or are kept.
    struct Scripted {
        input: io::Cursor<Vec<u8>>,
        fails_after: bool,
        refuses_writes: bool,
        written: Vec<u8>,
    }

    impl Read for Scripted {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            match self.input.read(buffer)? {
                0 if self.fails_after => Err(io::ErrorKind::ConnectionReset.into()),
                read => Ok(read),
            }
        }
    }

    impl Write for Scripted {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            if self.refuses_writes {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            self.written.write(buffer)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn scripted(input: Vec<u8>, fails_after: bool, refuses_writes: bool) -> Scripted {
        Scripted {
            input: io::Cursor::new(input),
            fails_after,
            refuses_writes,
            written: Vec::new(),
        }
    }

    #[test]
    fn the_helper_s_work_ends_where_its_channel_ends_fails_or_says_no_frame() {
        // Requirement (crashsecrets2, coretech-r35): the reading helper's
        // work ends at a channel that ends or fails, and at a frame that
        // does not read, with why. Technique: one scripted channel per way.
        // Oracle: the error returned, and what was answered.
        let kept = Kept {
            instruction: 0x10,
            ..Kept::default()
        };
        let ended = serve(&mut scripted(Vec::new(), false, false), None, None);
        assert_eq!(ended.kind(), io::ErrorKind::UnexpectedEof);
        let refused = serve(&mut scripted(vec![1, 0, 0, 0, 9], false, false), None, None);
        assert_eq!(refused.kind(), io::ErrorKind::InvalidData);
        let unwritten = serve(&mut scripted(kept.framed(), false, true), None, None);
        assert_eq!(unwritten.kind(), io::ErrorKind::BrokenPipe);
        let mut input = kept.framed();
        input.push(0);
        let mut channel = scripted(input, true, false);
        let failed = serve(&mut channel, None, None);
        assert_eq!(failed.kind(), io::ErrorKind::ConnectionReset);
        assert_eq!(
            channel.written,
            exchange::answer(&Described {
                address: Some(0x10),
                ..Described::default()
            })
        );
    }

    #[test]
    fn a_hostile_path_or_group_is_read_as_a_name_and_no_more() {
        // Requirement (crashsecrets2, coretech-r35): the helper reads the
        // bytes the crashed process's user shaped as names alone.
        // Technique: a link's path, a line of maps and a control group that
        // hold the words of a stat line and of another mapping. Oracle: the
        // names, and the address the process's own where no file is read.
        let kept = Kept {
            instruction: 0x1800,
            user: 1000,
            program: b"/home/ada/) R 1 2 3".to_vec(),
            mapping: b"1000-2000 r-xp 00000000 fd:01 7 /home/ada/x 5000-6000 r-xp".to_vec(),
            group: b"0::/user.slice/user-1000.slice/user@1000.service/app.slice/a) R.service\n"
                .to_vec(),
        };
        assert_eq!(
            described(&kept, None, None),
            Described {
                program: Some(") R 1 2 3".to_owned()),
                unit: Some("user@1000.service".to_owned()),
                user_unit: Some("a) R.service".to_owned()),
                address: Some(0x1800),
                ..Described::default()
            }
        );
    }

    #[test]
    fn nothing_kept_is_the_process_s_own_address_alone() {
        let kept = Kept {
            instruction: 0x10,
            ..Kept::default()
        };
        assert_eq!(
            described(&kept, None, None),
            Described {
                address: Some(0x10),
                ..Described::default()
            }
        );
    }

    #[test]
    fn the_helper_s_limits_and_list_are_a_helper_s() {
        assert!(system_calls().unmade().is_none());
        assert!(system_calls().refused().is_none());
        assert_eq!(LIMITS.file_size, 0);
    }
}
