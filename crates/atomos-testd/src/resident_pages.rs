// SPDX-License-Identifier: Apache-2.0

//! `resident-pages <snapshot>`: which of the system's files are in memory,
//! page by page as the kernel says (`mincore(2)`), and which have more of
//! their pages in memory than a snapshot of before had -- what a QEMU test
//! of the way to sleep reads back to see what the way read from the disk
//! (decision 0400, the test `the_way_to_sleep_and_back_reads_no_disk`).
//!
//! Every regular file under `/usr` and `/etc` -- the system's, read from
//! its slot -- is mapped and asked; mapping a file reads none of it, and
//! asking brings no page in. Where `<snapshot>` does not exist yet, the
//! counts are written to it, a line `<pages in memory>\t<path>` a file;
//! where it does, each file whose count grew is said on standard output as
//! `TESTD grown\t<pages before>\t<pages now>\t<path>`, and then
//! `TESTD resident-pages\t<files grown>\t<pages grown>`.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;
use std::process::ExitCode;

use atomos_error::said;
use atomos_syscall::memory::Mapping;

/// The trees of the system's own files that are asked.
const TREES: [&str; 2] = ["/usr", "/etc"];

/// The verb: what it says gathered, then printed whole.
#[expect(
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
pub(crate) fn resident_pages(arguments: &[String]) -> ExitCode {
    let mut said = Vec::new();
    let answered = answered(arguments, &TREES, &mut said);
    print!("{}", String::from_utf8_lossy(&said));
    crate::exited("resident-pages", answered)
}

/// The arguments read and the snapshot written or compared, over `trees`,
/// what grew said to `out`.
fn answered(
    arguments: &[String],
    trees: &[&str],
    out: &mut impl std::io::Write,
) -> Result<(), String> {
    let [snapshot] = arguments else {
        return Err("resident-pages takes the path of its snapshot".to_owned());
    };
    let snapshot = Path::new(snapshot);
    let now = counted(trees);
    if !snapshot.exists() {
        let text = now.iter().fold(String::new(), |mut text, (path, pages)| {
            let _ = writeln!(text, "{pages}\t{path}");
            text
        });
        return std::fs::write(snapshot, text)
            .map_err(|error| format!("{}: {}", snapshot.display(), said(&error)));
    }
    let before = std::fs::read_to_string(snapshot)
        .map_err(|error| format!("{}: {}", snapshot.display(), said(&error)))?;
    let before = read(&before)?;
    let (mut files, mut pages) = (0_usize, 0_usize);
    let mut grown = String::new();
    for (path, after) in &now {
        let earlier = before.get(path).copied().unwrap_or(0);
        if *after > earlier {
            let _ = writeln!(grown, "TESTD grown\t{earlier}\t{after}\t{path}");
            files += 1;
            pages += after - earlier;
        }
    }
    let _ = writeln!(grown, "TESTD resident-pages\t{files}\t{pages}");
    let written = out.write_all(grown.as_bytes()).and_then(|()| out.flush());
    written.map_err(|error| said(&error))
}

/// A snapshot's lines read back.
fn read(text: &str) -> Result<BTreeMap<String, usize>, String> {
    text.lines()
        .map(|line| {
            let (pages, path) = line
                .split_once('\t')
                .ok_or_else(|| format!("a snapshot's line without its count: {line:?}"))?;
            let pages = pages
                .parse()
                .map_err(|_| format!("a snapshot's line without its count: {line:?}"))?;
            Ok((path.to_owned(), pages))
        })
        .collect()
}

/// Each regular file under `trees` with a byte, and how many of its pages
/// are in memory; a file that cannot be opened or mapped is passed by, as
/// nothing the system reads either.
fn counted(trees: &[&str]) -> BTreeMap<String, usize> {
    let mut out = BTreeMap::new();
    let mut directories: Vec<std::path::PathBuf> = trees.iter().map(Into::into).collect();
    while let Some(directory) = directories.pop() {
        let Ok(entries) = std::fs::read_dir(&directory) else {
            continue;
        };
        let typed = entries
            .flatten()
            .filter_map(|entry| entry.file_type().ok().map(|kind| (entry, kind)));
        for (entry, kind) in typed {
            let path = entry.path();
            if kind.is_dir() {
                directories.push(path);
            } else if kind.is_file()
                && let Some(pages) = resident(&path)
            {
                out.insert(path.display().to_string(), pages);
            }
        }
    }
    out
}

/// How many pages of the file at `path` are in memory, where it can be
/// mapped.
fn resident(path: &Path) -> Option<usize> {
    let file = std::fs::File::open(path).ok()?;
    let length = usize::try_from(file.metadata().ok()?.len()).ok()?;
    if length == 0 {
        return None;
    }
    Mapping::of(&file, length).ok()?.resident().ok()
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use super::{answered, counted, read};

    #[test]
    fn a_snapshot_is_written_then_what_grew_since_is_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let tree = directory.path().join("tree");
        std::fs::create_dir_all(tree.join("lib")).expect("a tree");
        let page = atomos_syscall_process::memory::page_size().expect("a page size");
        let mut file = std::fs::File::create(tree.join("lib/a")).expect("a file");
        file.write_all(&vec![1; 3 * page]).expect("written");
        std::fs::File::create(tree.join("empty")).expect("an empty file");
        let tree_name = tree.display().to_string();
        let counts = counted(&[&tree_name]);
        // A file just written is in memory whole; an empty one is no file
        // with a page.
        assert_eq!(
            counts.into_iter().collect::<Vec<_>>(),
            [(tree.join("lib/a").display().to_string(), 3)]
        );
        let snapshot = directory.path().join("snapshot");
        let snapshot_name = snapshot.display().to_string();
        let mut out = Vec::new();
        answered(
            std::slice::from_ref(&snapshot_name),
            &[&tree_name],
            &mut out,
        )
        .expect("written");
        assert_eq!(out, b"", "a snapshot written says nothing");
        assert_eq!(
            std::fs::read_to_string(&snapshot).expect("the snapshot"),
            format!("3\t{}\n", tree.join("lib/a").display())
        );
        // Compared again: nothing grew, and that is said.
        answered(
            std::slice::from_ref(&snapshot_name),
            &[&tree_name],
            &mut out,
        )
        .expect("compared");
        assert_eq!(
            String::from_utf8(out).expect("text"),
            "TESTD resident-pages\t0\t0\n"
        );
        // A snapshot of before the file was in memory: it grew, by its three
        // pages.
        let path = tree.join("lib/a").display().to_string();
        std::fs::write(&snapshot, format!("0\t{path}\n")).expect("an earlier snapshot");
        let mut out = Vec::new();
        answered(
            std::slice::from_ref(&snapshot_name),
            &[&tree_name],
            &mut out,
        )
        .expect("compared");
        assert_eq!(
            String::from_utf8(out).expect("text"),
            format!("TESTD grown\t0\t3\t{path}\nTESTD resident-pages\t1\t3\n")
        );
    }

    #[test]
    fn a_snapshot_not_written_or_not_read_is_said_and_a_tree_not_there_has_no_file() {
        let directory = tempfile::tempdir().expect("a directory");
        let none = directory.path().join("none");
        let none_name = none.display().to_string();
        assert_eq!(counted(&[&none_name]).len(), 0);
        // Below a directory that is not there, it cannot be written.
        let unwritable = none.join("snapshot").display().to_string();
        let why = answered(std::slice::from_ref(&unwritable), &[], &mut Vec::new())
            .expect_err("not written");
        assert!(why.starts_with(&format!("{unwritable}: ")), "{why}");
        // A directory where it belongs is there, and cannot be read.
        let unreadable = directory.path().display().to_string();
        let why = answered(std::slice::from_ref(&unreadable), &[], &mut Vec::new())
            .expect_err("not read");
        assert!(why.starts_with(&format!("{unreadable}: ")), "{why}");
    }

    #[test]
    fn a_snapshot_s_line_is_read_back_or_refused() {
        assert_eq!(
            read("3\t/usr/lib/a\n0\t/etc/b\n")
                .expect("read")
                .into_iter()
                .collect::<Vec<_>>(),
            [("/etc/b".to_owned(), 0), ("/usr/lib/a".to_owned(), 3)]
        );
        assert!(read("x\t/usr/lib/a\n").is_err());
        assert!(read("/usr/lib/a\n").is_err());
    }

    #[test]
    fn the_verb_takes_one_snapshot() {
        assert_eq!(
            answered(&[], &[], &mut Vec::new()),
            Err("resident-pages takes the path of its snapshot".to_owned())
        );
    }
}
