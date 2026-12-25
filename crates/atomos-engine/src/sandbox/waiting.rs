// SPDX-License-Identifier: Apache-2.0

//! The read end of the pipe the tree comes back through, waited on as the
//! kernel tells it: opened before anybody writes to it, read once a writer
//! came, and given up once the inside ended with none.

/// The read end of the pipe the tree comes back through.
///
/// Opened before anybody writes to it, so a read at first finds nobody there
/// -- and returns nothing at once, which is not the end. Until the inside has
/// opened it, a read waits for the kernel's word on either of two pipes
/// (`poll(2)`): this one, which says nothing until a writer came -- it is
/// readable once one wrote, or hung up once one came and went (`pipe(7)`,
/// Linux's `pipe_poll`: no hang-up before a first writer) -- and `ended`,
/// whose writer is let go when the inside has ended. Once a writer came, a
/// read waits for what it writes, and nothing means it is done; where the
/// inside ended and no writer ever came, nothing came back.
pub(super) struct Waiting<'a> {
    /// The named pipe, opened not to block.
    pub(super) pipe: &'a std::fs::File,
    /// Readable, hung up, once the inside has ended.
    pub(super) ended: &'a std::io::PipeReader,
    /// Whether reads wait for the writer now, a writer having come.
    pub(super) waits: bool,
}

impl std::io::Read for Waiting<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        use atomos_syscall::event::{PollFd, PollFlags};

        if !self.waits {
            let mut asked = [
                PollFd::new(self.pipe, PollFlags::IN),
                PollFd::new(self.ended, PollFlags::IN),
            ];
            atomos_syscall::event::poll_until(&mut asked, None)?;
            if asked[0].revents().is_empty() {
                // The inside ended, and nobody ever opened the pipe.
                return Ok(0);
            }
            // Somebody has: from here on a read waits for it, however long
            // the programs take.
            atomos_syscall::fs::fcntl_setfl(self.pipe, atomos_syscall::fs::OFlags::empty())?;
            self.waits = true;
        }
        std::io::Read::read(&mut &*self.pipe, buffer)
    }
}

#[cfg(test)]
mod tests {
    use super::Waiting;

    /// The pipe the tree comes back through, made as a run makes it, in a
    /// directory of its own; and the pipe the inside's end is told by.
    fn pipes() -> (
        tempfile::TempDir,
        std::path::PathBuf,
        std::fs::File,
        (std::io::PipeReader, std::io::PipeWriter),
    ) {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let path = directory.path().join("result");
        let pipe = super::super::named_pipe(&path).expect("a named pipe");
        (directory, path, pipe, std::io::pipe().expect("a pipe"))
    }

    /// State transition, oracle `pipe(7)` and `poll(2)`: an inside that
    /// ended without ever opening the pipe gave back nothing -- the read
    /// woken by the end's word, not by a look again.
    #[test]
    fn an_inside_that_ended_without_a_writer_gave_back_nothing() {
        use std::io::Read as _;

        let (_directory, _path, pipe, (ended, inside)) = pipes();
        let (reading, read) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let mut buffer = [0_u8; 8];
                let mut waiting = Waiting {
                    pipe: &pipe,
                    ended: &ended,
                    waits: false,
                };
                reading
                    .send(waiting.read(&mut buffer).map_err(|error| error.kind()))
                    .expect("the test listens");
            });
            drop(inside);
        });
        assert_eq!(read.recv().expect("read"), Ok(0));
    }

    /// State transition, oracle `pipe(7)`: a writer that came while the
    /// inside runs is waited for -- what it writes later is read whole, and
    /// its close is the end -- and the inside's end after it changes
    /// nothing of what was read.
    #[test]
    fn what_a_writer_writes_is_read_whole_however_late_it_writes() {
        use std::io::{Read as _, Write as _};

        let (_directory, path, pipe, (ended, inside)) = pipes();
        let mut writer = std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("the writer comes");
        let (opened, open) = std::sync::mpsc::channel::<()>();
        let read = std::thread::scope(|scope| {
            let reading = scope.spawn(|| {
                let mut waiting = Waiting {
                    pipe: &pipe,
                    ended: &ended,
                    waits: false,
                };
                let mut first = [0_u8; 5];
                waiting.read_exact(&mut first).expect("what it wrote first");
                opened.send(()).expect("the writer listens");
                let mut rest = Vec::new();
                waiting
                    .read_to_end(&mut rest)
                    .expect("the rest, to its close");
                (first, rest)
            });
            writer.write_all(b"first").expect("written");
            open.recv().expect("the first read");
            writer.write_all(b" and then the rest").expect("written");
            drop(writer);
            let read = reading.join().expect("the reader ended");
            drop(inside);
            read
        });
        assert_eq!(&read.0, b"first");
        assert_eq!(read.1, b" and then the rest");
    }
}
