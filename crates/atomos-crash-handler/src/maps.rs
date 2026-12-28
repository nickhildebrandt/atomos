// SPDX-License-Identifier: Apache-2.0

//! A process's `maps` file (proc(5), `/proc/<pid>/maps`): one mapping a
//! line, `start-end perms offset device inode`, then, after spaces, the
//! mapped file's path or a pseudo-path such as `[stack]`, or nothing. Of
//! it, the handler keeps the one mapping that holds an address -- the
//! instruction a crash was at -- and nothing of any other line: the paths
//! of the others name what else the process had mapped, a person's
//! documents among them.
//!
//! It is read in two steps. As root, [`ranged`] reads of each line its
//! first two words alone, the range and the permissions, which the kernel
//! writes and nobody shapes -- all that `map_files/<start-end>` needs --
//! and keeps the chosen line's bytes unread. The path in them, which the
//! crashed process's user named, is read by [`holding`] in the confined
//! reading helper alone (`crate::reading`). The kernel writes a newline in
//! a path as `\012` (`fs/proc/task_mmu.c`, `show_map_vma`), so that a
//! line is always one mapping's.

/// The mapping that holds an address, as root reads it: its range and its
/// permissions, and its line's bytes, unread.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ranged<'a> {
    /// Its first address.
    pub start: u64,
    /// The address after its last.
    pub end: u64,
    /// Whether its instructions may run (`x`).
    pub executable: bool,
    /// The line, the path in it among the rest: for the reading helper.
    pub line: &'a [u8],
}

impl Ranged<'_> {
    /// Its name under `/proc/<pid>/map_files`, which opens the very file
    /// mapped: `start-end` in lower-case hexadecimal, as the kernel names
    /// it (`fs/proc/base.c`, `proc_map_files_readdir`).
    #[must_use]
    pub fn map_file(&self) -> String {
        format!("{:x}-{:x}", self.start, self.end)
    }
}

/// The mapping of `text`, a `maps` file's bytes, that holds `address`, as
/// root reads it ([`Ranged`]): of each line the range and the permissions
/// alone -- the line's first two words, the kernel's -- and nothing after
/// them; a line whose first two words do not read is no mapping of the
/// address.
#[must_use]
pub fn ranged(text: &[u8], address: u64) -> Option<Ranged<'_>> {
    text.split(|byte| *byte == b'\n').find_map(|line| {
        let mut words = line.splitn(3, |byte| *byte == b' ');
        let range = words.next()?;
        let permissions = words.next()?;
        words.next()?;
        let mut ends = range.splitn(2, |byte| *byte == b'-');
        let start = hexadecimal_bytes(ends.next()?)?;
        let end = hexadecimal_bytes(ends.next()?)?;
        (start <= address && address < end).then_some(Ranged {
            start,
            end,
            executable: permissions.get(2) == Some(&b'x'),
            line,
        })
    })
}

/// `word`'s bytes read as hexadecimal digits alone.
fn hexadecimal_bytes(word: &[u8]) -> Option<u64> {
    hexadecimal(std::str::from_utf8(word).ok()?)
}

/// The mapping that holds an address, as the reading helper reads its line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mapping<'a> {
    /// Its first address.
    pub start: u64,
    /// The address after its last.
    pub end: u64,
    /// Whether its instructions may run (`x`).
    pub executable: bool,
    /// Where in its file it begins, in bytes.
    pub offset: u64,
    /// What it maps, as the file says it: a file's path, a pseudo-path in
    /// brackets, or `None` for anonymous memory.
    pub path: Option<&'a str>,
}

impl Mapping<'_> {
    /// Whether it maps a file of the file system ([`a_file_s`]), rather
    /// than memory of the process's own or the kernel's.
    #[must_use]
    pub fn of_a_file(&self) -> bool {
        self.path.is_some_and(a_file_s)
    }

    /// The offset in its file of `address`, an address it holds.
    #[must_use]
    pub fn file_offset(&self, address: u64) -> u64 {
        self.offset
            .saturating_add(address.saturating_sub(self.start))
    }
}

/// Whether `path`, as `maps` or a process's `exe` link says it, is a file
/// of the file system, whose name a person chose to install: an absolute
/// path, but not one of the kernel's names for memory that only looks like
/// a file -- `/memfd:<name>` for `memfd_create(2)`, whose name the
/// program picked as it ran, `/SYSV<key>` for System V shared memory, and
/// a device under `/dev/`, such as a graphics card's mapped memory.
#[must_use]
pub fn a_file_s(path: &str) -> bool {
    path.starts_with('/')
        && !["/memfd:", "/SYSV", "/dev/"]
            .iter()
            .any(|kernel_s| path.starts_with(kernel_s))
}

/// The mapping of `text`, a `maps` file's bytes, that holds `address`,
/// where one does; lines that do not read are passed over, as no mapping
/// of the address -- one whose path is not UTF-8 among them, a person's
/// document of a name in another encoding: the kernel writes a path's
/// bytes as they are, and only the line chosen needs to read.
#[must_use]
pub fn holding(text: &[u8], address: u64) -> Option<Mapping<'_>> {
    text.split(|byte| *byte == b'\n')
        .filter_map(|line| std::str::from_utf8(line).ok())
        .filter_map(mapping)
        .find(|mapping| mapping.start <= address && address < mapping.end)
}

/// One line of the file, where it reads.
fn mapping(line: &str) -> Option<Mapping<'_>> {
    let (range, rest) = line.split_once(' ')?;
    let (start, end) = range.split_once('-')?;
    let (permissions, rest) = rest.split_once(' ')?;
    let (offset, rest) = rest.split_once(' ')?;
    let (_device, rest) = rest.split_once(' ')?;
    let (_inode, path) = rest.split_once(' ').unwrap_or((rest, ""));
    let path = path.trim_start_matches(' ');
    Some(Mapping {
        start: hexadecimal(start)?,
        end: hexadecimal(end)?,
        executable: permissions.as_bytes().get(2) == Some(&b'x'),
        offset: hexadecimal(offset)?,
        path: (!path.is_empty()).then_some(path),
    })
}

/// `word` read as hexadecimal digits alone.
fn hexadecimal(word: &str) -> Option<u64> {
    if word.is_empty() || !word.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(word, 16).ok()
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Mapping, Ranged, a_file_s, holding, ranged};

    /// A process's mappings as a 6.12 kernel writes them: its program, a
    /// library, a document mapped to be read, its heap and its stack.
    const MAPS: &str = "\
5612a0000000-5612a0002000 r--p 00000000 fd:01 1234                       /usr/bin/editor
5612a0002000-5612a0009000 r-xp 00002000 fd:01 1234                       /usr/bin/editor
5612a1000000-5612a1021000 rw-p 00000000 00:00 0                          [heap]
7f10c0000000-7f10c0010000 r--s 00000000 fd:02 98765                      /home/ada/Letters/a letter.txt
7f10c2028000-7f10c21a0000 r-xp 00028000 fd:01 4321                       /usr/lib/x86_64-linux-gnu/libc.so.6
7ffc10000000-7ffc10021000 rw-p 00000000 00:00 0                          [stack]
7ffc10100000-7ffc10102000 r-xp 00000000 00:00 0                          [vdso]
";

    #[test]
    fn the_mapping_that_holds_an_address_is_read_with_its_file() {
        let library = holding(MAPS.as_bytes(), 0x7f10_c203_0000).expect("libc's");
        assert_eq!(
            library,
            Mapping {
                start: 0x7f10_c202_8000,
                end: 0x7f10_c21a_0000,
                executable: true,
                offset: 0x28000,
                path: Some("/usr/lib/x86_64-linux-gnu/libc.so.6"),
            }
        );
        assert!(library.of_a_file());
        assert_eq!(library.file_offset(0x7f10_c203_0000), 0x30000);
        let document = holding(MAPS.as_bytes(), 0x7f10_c000_0010).expect("the document's");
        assert_eq!(document.path, Some("/home/ada/Letters/a letter.txt"));
        assert!(!document.executable);
    }

    #[test]
    fn root_reads_of_the_mapping_its_range_and_permissions_and_keeps_its_line() {
        // Requirement (crashsecrets2, coretech-r35): as root, the handler
        // reads of `maps` only what the kernel writes. Technique: the
        // mappings above, by address. Oracle: the range, the permissions,
        // the name under map_files and the very line.
        let library = ranged(MAPS.as_bytes(), 0x7f10_c203_0000).expect("libc's");
        let line = MAPS
            .lines()
            .find(|line| line.ends_with("libc.so.6"))
            .expect("libc's line");
        assert_eq!(
            library,
            Ranged {
                start: 0x7f10_c202_8000,
                end: 0x7f10_c21a_0000,
                executable: true,
                line: line.as_bytes(),
            }
        );
        assert_eq!(library.map_file(), "7f10c2028000-7f10c21a0000");
        let document = ranged(MAPS.as_bytes(), 0x7f10_c000_0010).expect("the document's");
        assert!(!document.executable);
        assert_eq!(ranged(MAPS.as_bytes(), 0), None);
        assert_eq!(ranged(MAPS.as_bytes(), 0x5612_a000_9000), None);
    }

    #[test]
    fn a_path_root_reads_past_is_never_taken_for_a_mapping() {
        // Requirement (crashsecrets2, coretech-r35): a path the crashed
        // process's user named -- here one that holds the words of a line,
        // and bytes that are no UTF-8 -- changes nothing of what root reads.
        // Technique: hostile paths on the line of the crash site and on a
        // line before it. Oracle: the same range and permissions, and the
        // line kept as its bytes.
        let hostile: &[u8] = b"/home/ada/) R 1 2 3 5000-6000 r-xp 0 00:00 0 /x\xe9";
        let mut text = b"7f0000000000-7f0000001000 r--s 00000000 fd:02 9 ".to_vec();
        text.extend_from_slice(hostile);
        text.push(b'\n');
        let mut line = b"1000-2000 r-xp 00000000 fd:01 7 ".to_vec();
        line.extend_from_slice(hostile);
        text.extend_from_slice(&line);
        text.push(b'\n');
        let site = ranged(&text, 0x1800).expect("the site");
        assert_eq!(
            (site.start, site.end, site.executable),
            (0x1000, 0x2000, true)
        );
        assert_eq!(site.line, line.as_slice());
        assert_eq!(ranged(&text, 0x5800), None);
        assert_eq!(
            ranged(&text, 0x7f00_0000_0010).map(|found| found.executable),
            Some(false)
        );
    }

    #[test]
    fn a_line_whose_first_words_do_not_read_is_no_mapping_for_root() {
        for line in [
            "",
            "1000-2000",
            "1000-2000 r-xp",
            "1000 r-xp 0 00:00 0 /a",
            "x000-2000 r-xp 0 00:00 0 /a",
            "1000-g000 r-xp 0 00:00 0 /a",
            "-2000 r-xp 0 00:00 0 /a",
            "1000- r-xp 0 00:00 0 /a",
        ] {
            assert_eq!(ranged(line.as_bytes(), 0x1800), None, "{line:?}");
        }
        assert_eq!(
            ranged(b"1000-2000 r 0", 0x1800).map(|mapping| mapping.executable),
            Some(false)
        );
    }

    #[test]
    fn memory_of_no_file_is_said_so_and_an_address_outside_every_mapping_has_none() {
        let heap = holding(MAPS.as_bytes(), 0x5612_a100_0000).expect("the heap");
        assert_eq!(heap.path, Some("[heap]"));
        assert!(!heap.of_a_file());
        let vdso = holding(MAPS.as_bytes(), 0x7ffc_1010_0000).expect("the vdso");
        assert!(vdso.executable && !vdso.of_a_file());
        assert_eq!(holding(MAPS.as_bytes(), 0), None);
        assert_eq!(holding(MAPS.as_bytes(), 0x5612_a000_9000), None);
        let anonymous = holding(b"1000-2000 r-xp 00000000 00:00 0\n", 0x1800).expect("one");
        assert_eq!(anonymous.path, None);
        assert!(!anonymous.of_a_file());
    }

    #[test]
    fn memory_the_kernel_names_like_a_file_is_no_file() {
        for path in [
            "/memfd:secret-name (deleted)",
            "/SYSV00000000 (deleted)",
            "/dev/dri/renderD128",
            "/dev/zero (deleted)",
            "[vvar]",
            "",
        ] {
            assert!(!a_file_s(path), "{path:?}");
        }
        for path in [
            "/usr/lib/libz.so.1",
            "/opt/devices/a.so",
            "/usr/bin/editor (deleted)",
        ] {
            assert!(a_file_s(path), "{path:?}");
        }
    }

    #[test]
    fn a_path_not_utf8_hides_its_own_line_alone() {
        // Requirement (crashsecrets, review finding 6): a document of a
        // Latin-1 name mapped anywhere leaves the crash site read.
        // Technique: maps with such a line before the library's. Oracle:
        // the mapping found, and none for the unreadable line's address.
        let mut text =
            b"7f0000000000-7f0000001000 r--s 00000000 fd:02 9 /home/ada/caf\xe9.txt\n".to_vec();
        text.extend_from_slice(MAPS.as_bytes());
        let library = holding(&text, 0x7f10_c203_0000).expect("libc's");
        assert_eq!(library.path, Some("/usr/lib/x86_64-linux-gnu/libc.so.6"));
        assert_eq!(holding(&text, 0x7f00_0000_0010), None);
    }

    #[test]
    fn a_line_that_does_not_read_holds_nothing() {
        for line in [
            "",
            "1000-2000",
            "1000 r-xp 0 00:00 0 /a",
            "1000-2000 r-xp",
            "1000-2000 r-xp 0",
            "1000-2000 r-xp 0 00:00",
            "x000-2000 r-xp 0 00:00 0 /a",
            "1000-g000 r-xp 0 00:00 0 /a",
            "1000-2000 r-xp -1 00:00 0 /a",
            "1000-2000 r-xp 10000000000000000 00:00 0 /a",
            "-2000 r-xp 0 00:00 0 /a",
        ] {
            assert_eq!(holding(line.as_bytes(), 0x1800), None, "{line:?}");
        }
        assert_eq!(
            holding(b"1000-2000 r 0 00:00 0 /a", 0x1800).map(|mapping| mapping.executable),
            Some(false)
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        #[test]
        fn a_held_address_lies_in_its_mapping(text in "\\PC{0,300}", address in any::<u64>()) {
            if let Some(mapping) = holding(text.as_bytes(), address) {
                prop_assert!(mapping.start <= address && address < mapping.end);
            }
        }

        #[test]
        fn root_s_mapping_holds_its_address_and_agrees_with_the_helper_s(
            text in proptest::collection::vec(any::<u8>(), 0..300),
            address in any::<u64>(),
        ) {
            if let Some(found) = ranged(&text, address) {
                prop_assert!(found.start <= address && address < found.end);
                if let Some(mapping) = holding(found.line, address) {
                    prop_assert_eq!((mapping.start, mapping.end), (found.start, found.end));
                    prop_assert_eq!(mapping.executable, found.executable);
                }
            }
        }
    }
}
