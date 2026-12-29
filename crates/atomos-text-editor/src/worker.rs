// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! Work done on GIO's pool of threads, off the main thread: what it came
//! to, its panic an error like the work's own; the one way such work
//! reads a small file a document's settings or a folder's ignore rules
//! come from ([`regular_file`]); and the program's own files -- its
//! drafts, its session, its print settings -- replaced whole there.

use std::io::Write as _;
use std::path::PathBuf;

use atomos_syscall_process::replacement::{Attributes, Existing, Replacement};
use atomos_text_editor_model::session::DRAFT_STAGING;

/// The mode of every file the program keeps for itself: its owner's alone
/// (upstream's drafts were not, #44).
const PRIVATE: u32 = 0o600;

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

/// `contents` made the whole content of the file at `path`, on GIO's pool,
/// readable and writable by its owner alone: a reader finds the old
/// content or the new, never part of one, and the new survives a power cut
/// once this answers ([`Replacement`]). Where it is written under a name of
/// its own first, that name begins with the model's [`DRAFT_STAGING`],
/// which the drafts' sweep deletes where a crash left it.
///
/// # Errors
///
/// The replacement's error, the file at `path` as it was, or one saying
/// that the worker panicked.
pub async fn replaced_privately(path: PathBuf, contents: Vec<u8>) -> Result<(), std::io::Error> {
    let replaced = gio::spawn_blocking(move || {
        let replacement = Replacement::beside_with_prefix(
            &path,
            Attributes::mode(PRIVATE),
            Existing::Replaced,
            DRAFT_STAGING,
        )?;
        replacement.file().write_all(&contents)?;
        replacement.commit()
    })
    .await;
    joined(replaced)
}

/// `error` as the GIO error the program's documents carry: said whole, as
/// GIO's failure without a kind of its own.
#[must_use]
#[expect(
    clippy::needless_pass_by_value,
    reason = "taken as map_err hands it over, so that a caller names the function alone"
)]
pub fn gio_error(error: std::io::Error) -> glib::Error {
    glib::Error::new(gio::IOErrorEnum::Failed, &atomos_error::said(&error))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::{gio_error, joined, replaced_privately};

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

    /// Verifies: REQ-FILE-1, REQ-FILE-3 for the program's own files.
    /// Technique: equivalence partitioning -- a file made, replaced, and a
    /// directory in its place. Oracle: specification -- whole and its
    /// owner's alone; a directory is not written over, and the refusal is
    /// said as GIO's failure in the system's words.
    #[test]
    fn a_file_of_the_program_is_replaced_whole_and_private() {
        let directory = tempfile::TempDir::new()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let path = directory.path().join("kept");
        let context = glib::MainContext::new();
        for contents in [&b"first"[..], b"second, longer than the first"] {
            context
                .block_on(replaced_privately(path.clone(), contents.to_vec()))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let read = std::fs::read(&path)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            assert_eq!(read, contents);
            let mode = std::fs::metadata(&path)
                .map_or(0, |metadata| metadata.permissions().mode() & 0o7777);
            assert_eq!(mode, 0o600, "the owner's alone");
        }
        let in_the_way = directory.path().join("in the way");
        std::fs::create_dir_all(in_the_way.join("inside"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let refused = context
            .block_on(replaced_privately(in_the_way.clone(), b"x".to_vec()))
            .map(|()| "replaced")
            .expect_err("a directory is not written over");
        assert!(in_the_way.join("inside").is_dir());
        let message = atomos_error::said(&refused);
        let said = gio_error(refused);
        assert!(said.matches(gio::IOErrorEnum::Failed));
        assert_eq!(said.message(), message);
    }
}
