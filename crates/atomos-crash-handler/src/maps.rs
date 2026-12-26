// SPDX-License-Identifier: Apache-2.0

//! A process's `maps` file (proc(5), `/proc/<pid>/maps`): one mapping a
//! line, `start-end perms offset device inode`, then, after spaces, the
//! mapped file's path or a pseudo-path such as `[stack]`, or nothing. Of
//! it, the handler keeps the one mapping that holds an address -- the
//! instruction a crash was at -- and nothing of any other line: the paths
//! of the others name what else the process had mapped, a person's
//! documents among them.

/// The mapping that holds an address.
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
    /// Its name under `/proc/<pid>/map_files`, which opens the very file
    /// mapped: `start-end` in lower-case hexadecimal, as the kernel names
    /// it (`fs/proc/base.c`, `proc_map_files_readdir`).
    #[must_use]
    pub fn map_file(&self) -> String {
        format!("{:x}-{:x}", self.start, self.end)
    }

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

    use super::{Mapping, a_file_s, holding};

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
        assert_eq!(library.map_file(), "7f10c2028000-7f10c21a0000");
        assert_eq!(library.file_offset(0x7f10_c203_0000), 0x30000);
        let document = holding(MAPS.as_bytes(), 0x7f10_c000_0010).expect("the document's");
        assert_eq!(document.path, Some("/home/ada/Letters/a letter.txt"));
        assert!(!document.executable);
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
    }
}
