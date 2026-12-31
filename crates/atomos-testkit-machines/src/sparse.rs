// SPDX-License-Identifier: Apache-2.0

//! Whether two files hold the same bytes, compared a mebibyte at a time and
//! only where either of them holds data: a raw disk of twenty gigabytes, a
//! hole but for what it holds, is compared for what it holds, never read
//! whole into a test's memory (archreview-r83 R83-17 (g): such a read took
//! about 20 GB of a gate machine's memory, and failed under a cap of 8 GiB).
//! A hole reads as noughts, as the kernel reads it, so a hole and a stretch
//! of noughts written out are the same bytes: what is compared is what a
//! reader of the file reads, never how the file system keeps it.

use std::fs::File;
use std::os::unix::fs::FileExt as _;
use std::path::Path;

use atomos_syscall::fs::{SeekFrom, seek};
use atomos_syscall_process::Errno;

/// The most bytes of each file read at once.
const PIECE: u64 = 1 << 20;

/// Whether the files at `one` and `other` are as long as each other and
/// hold the same bytes: read a piece of at most a mebibyte at a time, from
/// where either has data to where either changes between data and a hole,
/// and never where both have a hole.
///
/// # Panics
///
/// Where a file cannot be opened, measured or read, or the kernel refuses
/// to say where its data lies: the test's failure.
#[must_use]
pub fn same_bytes(one: &Path, other: &Path) -> bool {
    let (one, other) = (opened(one), opened(other));
    let length = one.metadata().expect("its length").len();
    if other.metadata().expect("its length").len() != length {
        return false;
    }
    let piece = usize::try_from(PIECE).expect("a mebibyte");
    let (mut mine, mut theirs) = (vec![0; piece], vec![0; piece]);
    let mut at = 0;
    loop {
        let from = data_from(&one, at, length).min(data_from(&other, at, length));
        if from == length {
            return true;
        }
        let to = changes(&one, from, length)
            .min(changes(&other, from, length))
            .min(from + PIECE);
        assert!(to > from, "the file system says data and a hole at {from}");
        let take = usize::try_from(to - from).expect("a mebibyte at the most");
        one.read_exact_at(&mut mine[..take], from).expect("read");
        other
            .read_exact_at(&mut theirs[..take], from)
            .expect("read");
        if mine[..take] != theirs[..take] {
            return false;
        }
        at = to;
    }
}

/// The file at `path`, opened to be read.
fn opened(path: &Path) -> File {
    File::open(path).unwrap_or_else(|why| panic!("{}: {why}", path.display()))
}

/// Where `file`'s first data at or after `at` begins, or its `length`
/// where it has none there: the kernel's `ENXIO` past the last data.
fn data_from(file: &File, at: u64, length: u64) -> u64 {
    match seek(file, SeekFrom::Data(at)) {
        Ok(data) => data,
        Err(Errno::NXIO) => length,
        Err(why) => panic!("where the data lies: {why}"),
    }
}

/// Where `file` changes, after `from`, from what it holds at `from`: the
/// hole after its data, or the data after its hole -- its `length` at the
/// latest.
fn changes(file: &File, from: u64, length: u64) -> u64 {
    match data_from(file, from, length) {
        data if data > from => data,
        _ => seek(file, SeekFrom::Hole(from)).expect("a hole at the end at the latest"),
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::FileExt as _;
    use std::path::{Path, PathBuf};

    use super::{PIECE, same_bytes};

    /// A file of `length` bytes at `path`, a hole but for each of
    /// `written`'s bytes at its offset.
    fn sparse(path: &Path, length: u64, written: &[(u64, &[u8])]) -> PathBuf {
        let file = std::fs::File::create(path).expect("created");
        file.set_len(length).expect("its length");
        for (at, bytes) in written {
            file.write_all_at(bytes, *at).expect("written");
        }
        path.to_owned()
    }

    #[test]
    fn files_that_read_the_same_are_the_same_whatever_holes_they_keep() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        // Data across a piece's edge, and a stretch of noughts written out
        // in one where the other keeps a hole.
        let across = vec![7; usize::try_from(PIECE).expect("a mebibyte") + 3];
        let noughts = vec![0; 8192];
        let length = 64 << 20;
        let one = sparse(&at.join("one"), length, &[(PIECE - 1, &across)]);
        let other = sparse(
            &at.join("other"),
            length,
            &[(PIECE - 1, &across), (32 << 20, &noughts)],
        );
        assert!(same_bytes(&one, &other));
        assert!(same_bytes(&other, &one));
        // Two holes alike, and two empty files.
        let hole = sparse(&at.join("hole"), length, &[]);
        let again = sparse(&at.join("again"), length, &[]);
        assert!(same_bytes(&hole, &again));
        let empty = sparse(&at.join("empty"), 0, &[]);
        assert!(same_bytes(&empty, &sparse(&at.join("void"), 0, &[])));
    }

    #[test]
    fn a_byte_that_differs_anywhere_or_another_length_tells_two_files_apart() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let length = 64 << 20;
        let data = vec![7; usize::try_from(PIECE).expect("a mebibyte") * 2];
        let one = sparse(&at.join("one"), length, &[(4096, &data)]);
        // A byte past the first piece of the same stretch of data.
        let within = sparse(
            &at.join("within"),
            length,
            &[(4096, &data), (4096 + PIECE + 5, b"X")],
        );
        assert!(!same_bytes(&one, &within));
        // A byte where the other has a hole, either way round, and in the
        // file's last byte.
        let beyond = sparse(
            &at.join("beyond"),
            length,
            &[(4096, &data), (48 << 20, b"X")],
        );
        assert!(!same_bytes(&one, &beyond));
        assert!(!same_bytes(&beyond, &one));
        let last = sparse(
            &at.join("last"),
            length,
            &[(4096, &data), (length - 1, b"X")],
        );
        assert!(!same_bytes(&one, &last));
        // The same bytes, and a hole longer.
        let longer = sparse(&at.join("longer"), length + 1, &[(4096, &data)]);
        assert!(!same_bytes(&one, &longer));
    }

    #[test]
    #[should_panic(expected = "absent: No such file or directory")]
    fn a_file_that_cannot_be_opened_fails_the_test_and_says_which() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let here = sparse(&at.join("here"), 1, &[]);
        let _ = same_bytes(&here, &at.join("absent"));
    }

    #[test]
    #[should_panic(expected = "where the data lies: Invalid argument (os error 22)")]
    fn a_file_that_cannot_say_where_its_data_lies_fails_the_test() {
        // A file of procfs is sought only from its start or from where it
        // is (fs/seq_file.c, `seq_lseek`): the kernel refuses `SEEK_DATA`
        // with `EINVAL`, never the `ENXIO` that says no data follows.
        let status = Path::new("/proc/self/status");
        let _ = same_bytes(status, status);
    }
}
