// SPDX-License-Identifier: Apache-2.0

//! The commands, handed from one part of the inside to the next on its
//! standard input -- never on a command line, which every account on the
//! machine reads in `/proc` -- and the pipe they come on held open by the
//! part that wrote them for as long as the next one runs, so that a part
//! whose parent was killed before it could be made to end with it finds
//! out, and ends before it runs anything.

use std::io::Read as _;

use super::Error;

/// The most bytes of commands a part of the inside reads from its standard
/// input: far past any build's -- a step's commands are a few kilobytes --
/// and made at once, never grown.
const LONGEST_COMMANDS: usize = 16 << 20;

/// The commands as they go to the inside on its standard input, and from
/// each part of it to the next: JSON, a list of commands, each a list of
/// its words. A secret, as it may carry one: written into a buffer made as
/// long as JSON can make them -- each byte of a word escaped as at most six,
/// with its quotes, commas and brackets -- which so never grows.
pub(super) fn encoded(commands: &[Vec<String>]) -> atomos_secret::Bytes {
    let mut written =
        atomos_secret::SecretBox::new(Box::new(Vec::with_capacity(longest_encoding(commands))));
    // A list of lists of strings: nothing in it can fail to serialise.
    let _ = serde_json::to_writer(written.expose_secret_mut(), commands);
    atomos_secret::bytes(written.expose_secret())
}

/// The most bytes JSON writes `commands` as: each byte of a word escaped as
/// at most six (`\u0001`), its two quotes and a comma; each command's
/// brackets and comma; the list's brackets.
fn longest_encoding(commands: &[Vec<String>]) -> usize {
    2 + commands
        .iter()
        .map(|command| 3 + command.iter().map(|word| 6 * word.len() + 3).sum::<usize>())
        .sum::<usize>()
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

/// The commands `bytes` hold, as [`encoded`] writes them.
pub(super) fn decoded(bytes: &[u8]) -> Result<atomos_secret::SecretBox<Vec<Vec<String>>>, Error> {
    serde_json::from_slice(bytes)
        .map(|commands| atomos_secret::SecretBox::new(Box::new(commands)))
        .map_err(|error| Error::Io {
            path: "the commands on standard input".to_owned(),
            source: std::io::Error::new(std::io::ErrorKind::InvalidData, error),
        })
}

/// Start the next part of the inside -- `start` laid out with the pipe its
/// `commands` come on as its standard input -- and wait for it. A part that
/// ends before it has read them all says how it ended, which says more than
/// the pipe it left.
#[expect(
    clippy::disallowed_methods,
    reason = "a part of the build is the engine's own child, waited for until it ends: the build's own bound is its stage's, not a test's (CONTRIBUTING.md §5d rule 35)"
)]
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

#[cfg(test)]
mod tests {
    #[test]
    fn commands_go_in_as_they_come_out() {
        let commands = vec![
            vec!["/usr/bin/busybox".to_owned(), ";;".to_owned()],
            Vec::new(),
            vec!["a b\nc".to_owned()],
        ];
        assert_eq!(
            *super::decoded(super::encoded(&commands).expose_secret())
                .expect("read back")
                .expose_secret(),
            commands
        );
        let refused = super::decoded(b"[[1]]").expect_err("no words");
        assert!(
            atomos_error::said(&refused).contains("the commands on standard input"),
            "{}",
            atomos_error::said(&refused)
        );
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
        let mut hung_up = [atomos_syscall::event::PollFd::new(
            &reader,
            atomos_syscall::event::PollFlags::empty(),
        )];
        let bound = atomos_syscall::time::Timespec::from(
            atomos_testkit::timeout::Timeout::Start.duration(),
        );
        atomos_syscall::event::poll(&mut hung_up, Some(&bound)).expect("waited for");
        assert!(
            hung_up[0]
                .revents()
                .contains(atomos_syscall::event::PollFlags::HUP),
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
        /// The buffer the commands are written into is never grown: JSON's
        /// own writing of any commands -- words of any character, control
        /// characters escaped as six bytes among them -- is never longer
        /// than [`super::longest_encoding`] says (a property test; the
        /// oracle is `serde_json`'s output).
        #[test]
        fn any_commands_fit_the_buffer_made_for_them(
            commands in proptest::collection::vec(
                proptest::collection::vec("[\\PC\\x00-\\x1f\"\\\\]{0,12}", 0..4),
                0..4,
            ),
        ) {
            let written = serde_json::to_vec(&commands).expect("written");
            proptest::prop_assert!(written.len() <= super::longest_encoding(&commands));
            let encoded = super::encoded(&commands);
            proptest::prop_assert_eq!(encoded.expose_secret(), written.as_slice());
        }
    }
}
