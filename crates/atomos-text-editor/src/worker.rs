// SPDX-License-Identifier: GPL-3.0-or-later

//! Work done on GIO's pool of threads, off the main thread: what it came
//! to, its panic an error like the work's own; and the one way such work
//! reads a small file a document's settings or a folder's ignore rules
//! come from ([`regular_file`]).

/// What a piece of work on GIO's pool came to, as `gio::spawn_blocking`
/// answers it: the work's own outcome, or, where the work panicked, an
/// error that says so.
///
/// # Errors
///
/// The work's own error, or one saying that the worker panicked.
pub fn joined<T>(
    answer: Result<Result<T, std::io::Error>, Box<dyn std::any::Any + Send>>,
) -> Result<T, std::io::Error> {
    answer.unwrap_or_else(|_| Err(std::io::Error::other("the worker panicked")))
}

/// Whether a symbolic link at a file's path is followed to what it names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Link {
    /// The link is followed, as `EditorConfig`'s own reader does.
    Followed,
    /// The link is as no file, as Git takes a `.gitignore` that is a link
    /// since its version 2.32.
    Refused,
}

/// The bytes of the file at `path`, at most `limit` and one past it, so
/// that the caller's own bound refuses a longer file: none where there is
/// no such file, or it is no regular file -- opening a FIFO would wait for
/// a writer, holding the worker for good. A link is followed to what it
/// names where `link` says so, and else is as no file; a link that loops,
/// followed, is an error. The file is opened without waiting and without
/// becoming a controlling terminal, and its type read of what was opened,
/// so that a FIFO put in its place after a look at its name holds nothing
/// either. What the bytes are -- UTF-8 text or not -- is the caller's to
/// say.
///
/// # Errors
///
/// Where the file is there but cannot be opened, asked about, or read.
pub fn regular_file(
    path: &std::path::Path,
    limit: usize,
    link: Link,
) -> Result<Option<Vec<u8>>, std::io::Error> {
    use std::io::Read as _;

    use atomos_syscall::fs::{Mode, OFlags};

    let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
    let flags = match link {
        Link::Followed => flags,
        Link::Refused => flags | OFlags::NOFOLLOW,
    };
    let file = match atomos_syscall::fs::open(path, flags, Mode::empty()) {
        Ok(opened) => std::fs::File::from(opened),
        Err(atomos_syscall_process::Errno::NOENT) => return Ok(None),
        Err(atomos_syscall_process::Errno::LOOP) if link == Link::Refused => return Ok(None),
        Err(errno) => return Err(errno.into()),
    };
    if !file.metadata()?.is_file() {
        return Ok(None);
    }
    let mut bytes = Vec::new();
    let limit = u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1);
    file.take(limit).read_to_end(&mut bytes)?;
    Ok(Some(bytes))
}

#[cfg(test)]
mod tests {
    use super::joined;

    /// The work's outcome is handed on as it is; a panic is said as an
    /// error of its own.
    #[test]
    fn a_panic_of_the_work_is_said_as_an_error() {
        assert_eq!(joined(Ok(Ok(3))).ok(), Some(3));
        let refused = joined::<()>(Ok(Err(std::io::Error::from(
            std::io::ErrorKind::PermissionDenied,
        ))));
        assert_eq!(
            refused.err().map(|error| error.kind()),
            Some(std::io::ErrorKind::PermissionDenied)
        );
        let panicked = joined::<()>(Err(Box::new("lost")));
        assert_eq!(
            panicked.err().map(|error| atomos_error::said(&error)),
            Some("the worker panicked".to_owned())
        );
    }
}
