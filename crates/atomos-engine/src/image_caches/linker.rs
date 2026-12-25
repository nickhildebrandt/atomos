// SPDX-License-Identifier: Apache-2.0

//! The dynamic linker's cache, `/etc/ld.so.cache`, made as glibc's
//! `ldconfig -X` makes it (roadmap M15.102): every library of the
//! directories `/etc/ld.so.conf` names and of the system's, by its soname,
//! in the order the loader searches it.
//!
//! **What it is made from.** `/etc/ld.so.conf` and every file it includes,
//! then each directory they name, in their order, and the loader's own four
//! (`/lib/x86_64-linux-gnu`, `/usr/lib/x86_64-linux-gnu`, `/lib`,
//! `/usr/lib`, as `ld.so --help` names its system search path). A directory
//! met again under another name -- `/lib` is `usr/lib` on a merged `/usr` --
//! is read once, under the name it was met by first, which the cache
//! records; one the image does not hold is passed over.
//!
//! **What is a library.** As `ldconfig`'s `search_dir` decides: a name that
//! begins `lib` or `ld-` and holds `.so`, that is no temporary file of
//! dpkg, RPM or prelink, and leads to a 64-bit ELF object with a dynamic
//! segment. Its soname is its `DT_SONAME`, or its own name without one. A
//! link is judged by its own name, not its target's: one named by the
//! soname, or by the soname's start up to `.so` -- the link editor's name,
//! `libz.so` for `libz.so.1` -- is cached under its own name, as `ldconfig`
//! does it; any other link is the file it leads to. A soname several files
//! and links give is cached once: the cache names each as the directory's
//! path and its soname, the link the package laid, which an update of the
//! library moves.
//!
//! **The file.** glibc's format 1.1 (`elf/cache.c`, `sysdeps/generic/
//! dl-cache.h`): a header, one entry per library -- its flags, its soname
//! and its path as offsets into the strings from the file's start -- and
//! the strings. The entries are in the order the loader's binary search
//! takes them: by soname descending, numbers compared as numbers
//! (`_dl_cache_libcmp`), then by flags, an earlier directory's first where
//! both are equal. No extension: the generator's name is `ldconfig`'s to
//! say, and libraries of a `glibc-hwcaps` directory, the extension's other
//! part, are refused until an image needs them.

use std::cmp::Ordering;
use std::collections::BTreeSet;

use atomos_modulekit::rootfs::{Content, Rootfs};

use super::view::{Is, View};
use super::{Error, extension};

/// Where the loader reads the cache.
pub(crate) const CACHE: &str = "/etc/ld.so.cache";

/// The configuration that names the directories, and what it includes.
const CONFIGURATION: &str = "/etc/ld.so.conf";

/// The loader's system search path, as Debian's glibc builds it for
/// x86-64: what `ldconfig` always reads after the configuration's.
const SYSTEM: [&str; 4] = [
    "/lib/x86_64-linux-gnu",
    "/usr/lib/x86_64-linux-gnu",
    "/lib",
    "/usr/lib",
];

/// The format's identification and version, in its first bytes.
const MAGIC: &[u8] = b"glibc-ld.so.cache1.1";

/// The header's length, and an entry's.
const HEADER: usize = 48;
/// See [`HEADER`].
const ENTRY: usize = 24;

/// The header's flag that says the file is little-endian.
const LITTLE_ENDIAN: u8 = 2;

/// `FLAG_ELF_LIBC6 | FLAG_X8664_LIB64`: a 64-bit x86 library of glibc's.
const X86_64_LIBRARY: i32 = 0x0303;

/// How many rounds of includes the configuration may take, each finding the
/// files the last round's named: more is a loop of directories.
const DEPTH: usize = 16;

/// The directory a library directory's optimised builds are in, which the
/// cache's extension names and this cache does not write.
const HWCAPS: &str = "glibc-hwcaps";

/// The configuration's files, in the order `ldconfig` reads them, and the
/// directories they name.
#[derive(Debug, Default)]
struct Configured {
    /// Every configuration file read.
    files: Vec<String>,
    /// The directories an `include` lists the files of.
    including: Vec<String>,
    /// The library directories, as written.
    directories: Vec<String>,
}

/// What the cache is made from: the configuration's files, and the
/// directories it and the loader name.
///
/// # Errors
///
/// [`Error::Unread`] for a line of the configuration this cache does not
/// read.
pub(crate) fn view(tree: &Rootfs) -> Result<View<'_>, Error> {
    let mut files = vec![CONFIGURATION.to_owned()];
    let mut including = Vec::new();
    // Each round reads what the last one found to include, until nothing
    // new is found: the files an `include` names are known only once the
    // file that says it is read.
    // A chain as deep as a file may be needs a round per file, and one
    // more to find nothing new.
    for _ in 0..=DEPTH + 1 {
        let configured = configured(&View::of(tree, &files, &including))?;
        if configured.files == files && configured.including == including {
            let mut directories = configured.including;
            directories.extend(configured.directories);
            directories.extend(SYSTEM.iter().map(|directory| (*directory).to_owned()));
            return Ok(View::of(tree, &files, &directories));
        }
        (files, including) = (configured.files, configured.including);
    }
    Err(Error::Unread {
        path: CONFIGURATION.to_owned(),
        line: 0,
        why: "its files include one another more than 16 deep",
    })
}

/// The configuration as `view` holds it.
fn configured(view: &View<'_>) -> Result<Configured, Error> {
    let mut configured = Configured::default();
    read_file(view, CONFIGURATION, &mut Vec::new(), &mut configured)?;
    Ok(configured)
}

/// The configuration file `path`, as `ldconfig`'s `parse_conf` reads it:
/// a comment from `#` on, an `include` of the files that match each of its
/// patterns, in their names' order, and every other line a directory. A
/// file the view does not hold says nothing, as `ldconfig` reads none. A
/// file read already adds nothing, as `ldconfig` passes over a directory
/// named twice, so each is read once; one that includes itself, through
/// `chain` -- the files that include it -- is refused.
fn read_file(
    view: &View<'_>,
    path: &str,
    chain: &mut Vec<String>,
    into: &mut Configured,
) -> Result<(), Error> {
    let Some(bytes) = view.read(path) else {
        return Ok(());
    };
    let refused = |why| {
        Err(Error::Unread {
            path: path.to_owned(),
            line: 0,
            why,
        })
    };
    if chain.iter().any(|including| including == path) {
        return refused("it includes itself, through the files it includes");
    }
    if into.files.iter().any(|read| read == path) {
        return Ok(());
    }
    into.files.push(path.to_owned());
    let text = std::str::from_utf8(bytes).map_err(|_| Error::Unread {
        path: path.to_owned(),
        line: 0,
        why: "it is not UTF-8",
    })?;
    for (number, line) in text.lines().enumerate() {
        let unread = |why| Error::Unread {
            path: path.to_owned(),
            line: number + 1,
            why,
        };
        let line = line.split('#').next().unwrap_or_default().trim();
        if line.is_empty() {
            continue;
        }
        let word = |name: &str| {
            line.get(..name.len())
                .filter(|start| start.eq_ignore_ascii_case(name))
                .and_then(|_| line[name.len()..].strip_prefix([' ', '\t']))
        };
        if let Some(patterns) = word("include").filter(|_| line.starts_with("include")) {
            for pattern in patterns.split_whitespace() {
                chain.push(path.to_owned());
                let read = included(view, (path, number + 1), pattern, chain, into);
                chain.pop();
                read?;
            }
        } else if word("hwcap").is_some() {
            return Err(unread(
                "an `hwcap` line names a subdirectory glibc no longer reads",
            ));
        } else if line.contains('=') {
            return Err(unread(
                "a directory with a library type is libc5's, which no image has",
            ));
        } else {
            let trimmed = line.trim_end_matches('/');
            into.directories
                .push(if trimmed.is_empty() { "/" } else { trimmed }.to_owned());
        }
    }
    Ok(())
}

/// The files `pattern` -- a path whose last part may hold glob(7)'s `*`,
/// `?` and `[...]` -- matches, relative to the directory of `path`, whose
/// `line` says it, where it is not absolute, each read in its name's order.
/// A file it includes that is not read is refused by its own place.
fn included(
    view: &View<'_>,
    (path, line): (&str, usize),
    pattern: &str,
    chain: &mut Vec<String>,
    into: &mut Configured,
) -> Result<(), Error> {
    let absolute = if pattern.starts_with('/') {
        pattern.to_owned()
    } else {
        let here = path.rsplit_once('/').map_or("", |(here, _)| here);
        format!("{here}/{pattern}")
    };
    let (directory, name) = absolute.rsplit_once('/').unwrap_or(("", &absolute));
    if directory.contains(['*', '?', '[']) {
        return Err(Error::Unread {
            path: path.to_owned(),
            line,
            why: "an `include` with a pattern in a directory's name is not read",
        });
    }
    let directory = if directory.is_empty() { "/" } else { directory };
    into.including.push(directory.to_owned());
    let Some(key) = view.directory(directory) else {
        return Ok(());
    };
    let matched: Vec<String> = view
        .children(&key)
        .map(|(child, _)| child)
        .filter(|child| glob_matches(name.as_bytes(), child.as_bytes()))
        .map(|child| format!("{}/{child}", directory.trim_end_matches('/')))
        .filter(|file| view.is(file) == Is::File)
        .collect();
    for file in matched {
        read_file(view, &file, chain, into)?;
    }
    Ok(())
}

/// Whether `name` matches the glob(7) `pattern`: `*` any run, `?` any one
/// byte, `[...]` one of a set, `!` or `^` first for its complement, `-`
/// between two for a range; a leading `.` only by a `.` written out.
fn glob_matches(pattern: &[u8], name: &[u8]) -> bool {
    if name.first() == Some(&b'.') && pattern.first() != Some(&b'.') {
        return false;
    }
    matches_from(pattern, name)
}

/// [`glob_matches`] without the rule for a leading `.`: each `*` matched as
/// little as it can, and widened by one where what follows fails, from the
/// last `*` alone -- every other item matches one byte, so no earlier `*`
/// can do better -- in time of the pattern's length times the name's.
fn matches_from(pattern: &[u8], name: &[u8]) -> bool {
    let (mut at, mut byte) = (0, 0);
    // The pattern after the last `*`, and the name where it began to match.
    let mut star: Option<(usize, usize)> = None;
    while byte < name.len() {
        let next = match pattern.get(at) {
            Some(b'*') => {
                star = Some((at + 1, byte));
                at += 1;
                continue;
            }
            Some(b'?') => Some(at + 1),
            Some(b'[') => match bracket(&pattern[at + 1..], name[byte]) {
                Some((true, after)) => Some(pattern.len() - after.len()),
                Some((false, _)) => None,
                // No closing `]`: the `[` is itself.
                None => (name[byte] == b'[').then_some(at + 1),
            },
            Some(expected) => (*expected == name[byte]).then_some(at + 1),
            None => None,
        };
        match (next, star) {
            (Some(next), _) => {
                at = next;
                byte += 1;
            }
            (None, Some((after, began))) => {
                star = Some((after, began + 1));
                (at, byte) = (after, began + 1);
            }
            (None, None) => return false,
        }
    }
    pattern[at..].iter().all(|item| *item == b'*')
}

/// Whether `byte` is in the set that `pattern` begins after its `[`, and
/// what follows the set's `]`; `None` where the set is not closed.
fn bracket(pattern: &[u8], byte: u8) -> Option<(bool, &[u8])> {
    let (negated, mut rest) = match pattern.split_first() {
        Some((b'!' | b'^', rest)) => (true, rest),
        _ => (false, pattern),
    };
    let mut found = false;
    let mut first = true;
    loop {
        let (low, after) = rest.split_first()?;
        if *low == b']' && !first {
            return Some((found != negated, after));
        }
        first = false;
        if let [b'-', high, beyond @ ..] = after
            && *high != b']'
        {
            found |= (*low..=*high).contains(&byte);
            rest = beyond;
        } else {
            found |= *low == byte;
            rest = after;
        }
    }
}

/// One library of the cache.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Cached {
    /// The name the loader asks for.
    soname: String,
    /// Where it is: a directory's path and the soname.
    path: String,
}

/// `ldconfig`'s `_dl_cache_libcmp`: names compared byte by byte as C's
/// `char` is on x86-64, signed, and a run of digits as the number it
/// writes; a digit sorts after anything else. The ordering is the sign of
/// glibc's answer, a number compared exactly where glibc's `int` would
/// overflow past 2^31 -- which no soname writes -- so that it is a total
/// order a sort can trust.
fn compared(one: &[u8], other: &[u8]) -> Ordering {
    let at = |name: &[u8], index: usize| name.get(index).copied().unwrap_or(0);
    let signed = |byte: u8| i32::from(byte.cast_signed());
    let digit = |byte: u8| byte.is_ascii_digit();
    let (mut first, mut second) = (0_usize, 0_usize);
    while at(one, first) != 0 {
        let (left, right) = (at(one, first), at(other, second));
        if digit(left) {
            if !digit(right) {
                return Ordering::Greater;
            }
            let (left_value, right_value) = (number(one, &mut first), number(other, &mut second));
            let order = left_value
                .len()
                .cmp(&right_value.len())
                .then_with(|| left_value.cmp(right_value));
            if order != Ordering::Equal {
                return order;
            }
        } else if digit(right) {
            return Ordering::Less;
        } else if left != right {
            return (signed(left) - signed(right)).cmp(&0);
        } else {
            first += 1;
            second += 1;
        }
    }
    (signed(at(one, first)) - signed(at(other, second))).cmp(&0)
}

/// The run of digits of `name` from `index` on, as the number it writes:
/// without its leading zeros, so that a longer run is a larger number and
/// two of one length compare as their bytes do. `index` is moved past it.
fn number<'a>(name: &'a [u8], index: &mut usize) -> &'a [u8] {
    let start = *index;
    while name.get(*index).is_some_and(u8::is_ascii_digit) {
        *index += 1;
    }
    let digits = &name[start..*index];
    let significant = digits
        .iter()
        .position(|digit| *digit != b'0')
        .unwrap_or(digits.len());
    &digits[significant..]
}

/// Whether `name` is one `ldconfig` looks at: a library's, or the loader's.
fn is_library_name(name: &str) -> bool {
    (name.starts_with("lib") || name.starts_with("ld-")) && name.contains(".so")
}

/// Whether `name` is a file a package manager or prelink has not finished
/// writing, which `ldconfig` passes over.
fn is_temporary(name: &str) -> bool {
    name.contains(';') || extension(name) == Some("tmp") || name.contains(".#prelink#.")
}

/// The libraries of the directory `path` the view leads to as `key`, as
/// `ldconfig`'s `search_dir` finds them.
fn libraries(view: &View<'_>, path: &str, key: &str) -> Result<Vec<Cached>, Error> {
    // Each soname once: which of its files `ldconfig` keeps matters to the
    // links it makes, never to the cache, which names the soname's path.
    let mut sonames = BTreeSet::new();
    let inside = path.trim_end_matches('/');
    for (name, entry) in view.children(key) {
        if name == HWCAPS && view.is(&format!("{inside}/{name}")) == Is::Directory {
            return Err(Error::Hwcaps {
                directory: format!("{inside}/{HWCAPS}"),
            });
        }
        if !is_library_name(name) || is_temporary(name) {
            continue;
        }
        let file = format!("{inside}/{name}");
        let Some((_, bytes)) = view.file(&file) else {
            continue;
        };
        // As `ldconfig`'s `process_file` weighs it, by the header and the
        // dynamic section alone: a 64-bit x86 object with a dynamic section
        // is a library, by its own name where it says no soname; a 32-bit
        // x86 one, which it would cache too, is of no image; anything else
        // -- another machine's, or not whole -- it passes over.
        let soname = match atomos_image::elf::soname(bytes) {
            Ok(soname) => soname.unwrap_or_else(|| name.to_owned()),
            Err(atomos_image::elf::Error::Not64Bit) => return Err(Error::Narrow { path: file }),
            Err(_) => continue,
        };
        // A link keeps its own name where it is the soname, or the name
        // the link editor asks for -- the soname's start up to `.so` --
        // judged by the link's own name, not its target's (`search_dir`'s
        // `real_file_name`); any other link is read as the file it leads to.
        let link = matches!(entry.content, Content::Symlink(_))
            && (name == soname || (extension(name) == Some("so") && soname.starts_with(name)));
        sonames.insert(if link { name.to_owned() } else { soname });
    }
    Ok(sonames
        .into_iter()
        .map(|soname| Cached {
            path: format!("{inside}/{soname}"),
            soname,
        })
        .collect())
}

/// The cache, made from `view` alone.
///
/// # Errors
///
/// [`Error::Unread`] for a configuration line or a soname this cache does
/// not read, [`Error::Hwcaps`] for a `glibc-hwcaps` directory,
/// [`Error::Narrow`] for a 32-bit x86 library, and [`Error::Oversized`] for
/// a cache past the format's four gigabytes.
pub(crate) fn made(view: &View<'_>) -> Result<Vec<u8>, Error> {
    let configured = configured(view)?;
    let mut seen = Vec::new();
    let mut cached = Vec::new();
    for directory in configured
        .directories
        .iter()
        .map(String::as_str)
        .chain(SYSTEM)
    {
        let Some(key) = view.directory(directory) else {
            continue;
        };
        if seen.contains(&key) {
            continue;
        }
        cached.extend(libraries(view, directory, &key)?);
        seen.push(key);
    }
    // Stable: of two equal, the earlier directory's stays first, as
    // `ldconfig` inserts each after those equal to it.
    cached.sort_by(|one, other| compared(other.soname.as_bytes(), one.soname.as_bytes()));
    written(&cached)
}

/// `at` as the cache's 32-bit words say an offset, a count or a length.
///
/// # Errors
///
/// [`Error::Oversized`] past what a 32-bit word says.
fn offset(at: usize) -> Result<u32, Error> {
    u32::try_from(at).map_err(|_| Error::Oversized {
        what: "the linker's cache",
    })
}

/// The cache's bytes for `cached`, in its order.
fn written(cached: &[Cached]) -> Result<Vec<u8>, Error> {
    let strings_at = HEADER + cached.len() * ENTRY;
    let mut entries = Vec::with_capacity(cached.len() * ENTRY);
    let mut strings = Vec::new();
    for library in cached {
        let path_at = strings_at + strings.len();
        let directory = library.path.len() - library.soname.len();
        let soname_at = offset(path_at + directory)?;
        let path_at = offset(path_at)?;
        strings.extend(library.path.as_bytes());
        strings.push(0);
        entries.extend(X86_64_LIBRARY.to_le_bytes());
        entries.extend(soname_at.to_le_bytes());
        entries.extend(path_at.to_le_bytes());
        // `osversion_unused`, and `hwcap`: none.
        entries.extend([0_u8; 12]);
    }
    let count = offset(cached.len())?;
    let length = offset(strings.len())?;
    let mut file = Vec::with_capacity(strings_at + strings.len());
    file.extend(MAGIC);
    file.extend(count.to_le_bytes());
    file.extend(length.to_le_bytes());
    file.push(LITTLE_ENDIAN);
    // Padding, then the extension's offset -- none -- and three unused
    // words.
    file.extend([0_u8; 3 + 4 + 12]);
    file.extend(entries);
    file.extend(strings);
    Ok(file)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::cmp::Ordering;

    use atomos_modulekit::rootfs::Rootfs;
    use proptest::prelude::*;

    use super::super::Error;
    use super::{CACHE, compared, configured, glob_matches, made, offset, view};

    /// One entry of a cache as the loader reads it: its flags, its soname
    /// and its path.
    type Read = (i32, String, String);

    /// A 64-bit x86 shared library as a linker lays one out, its soname
    /// `soname` where it has one: the ELF header, a loadable segment and the
    /// dynamic one, the dynamic section -- its string table, the table's
    /// size, the soname -- and the strings, loaded at an address past their
    /// place in the file as a real library's are.
    pub(crate) fn library(soname: Option<&str>) -> Vec<u8> {
        const LOADED: u64 = 0x40_0000;
        let mut file = vec![0_u8; 64];
        file[..4].copy_from_slice(b"\x7fELF");
        file[4] = 2;
        file[5] = 1;
        file[6] = 1;
        file[16..18].copy_from_slice(&3_u16.to_le_bytes());
        file[18..20].copy_from_slice(&62_u16.to_le_bytes());
        file[32..40].copy_from_slice(&64_u64.to_le_bytes());
        file[54..56].copy_from_slice(&56_u16.to_le_bytes());
        file[56..58].copy_from_slice(&2_u16.to_le_bytes());
        let dynamic: u64 = 64 + 2 * 56;
        let strings = dynamic + 4 * 16;
        let names = [b"\0", soname.unwrap_or_default().as_bytes(), b"\0"].concat();
        let mut header = |kind: u32, offset: u64, address: u64, length: u64| {
            let mut bytes = vec![0_u8; 56];
            bytes[..4].copy_from_slice(&kind.to_le_bytes());
            bytes[8..16].copy_from_slice(&offset.to_le_bytes());
            bytes[16..24].copy_from_slice(&address.to_le_bytes());
            bytes[32..40].copy_from_slice(&length.to_le_bytes());
            file.extend(bytes);
        };
        header(1, 0, LOADED, 4096);
        header(2, dynamic, LOADED + dynamic, 4 * 16);
        let mut entry = |tag: u64, value: u64| {
            file.extend(tag.to_le_bytes());
            file.extend(value.to_le_bytes());
        };
        entry(5, LOADED + strings);
        entry(10, names.len() as u64);
        match soname {
            Some(_) => entry(14, 1),
            // DT_DEBUG, which names nothing.
            None => entry(21, 0),
        }
        entry(0, 0);
        file.extend(names);
        file
    }

    /// The entries of `cache`, read as glibc's loader reads the format:
    /// the header's count, each entry's offsets from the file's start, and
    /// no processor level (`hwcap`) on any.
    pub(crate) fn entries(cache: &[u8]) -> Vec<Read> {
        assert!(cache.starts_with(b"glibc-ld.so.cache1.1"), "{cache:?}");
        let word = |at: usize| u32::from_le_bytes(cache[at..at + 4].try_into().expect("four"));
        let string = |at: u32| {
            let at = usize::try_from(at).expect("an offset");
            let end = cache[at..]
                .iter()
                .position(|byte| *byte == 0)
                .expect("ended");
            String::from_utf8(cache[at..at + end].to_vec()).expect("UTF-8")
        };
        assert_eq!(cache[28], 2, "little-endian");
        let count = usize::try_from(word(20)).expect("a count");
        let strings = usize::try_from(word(24)).expect("a length");
        // An extension, where `ldconfig` wrote one, after the strings.
        let extension = usize::try_from(word(32)).expect("an offset");
        if extension == 0 {
            assert_eq!(cache.len(), 48 + count * 24 + strings);
        } else {
            assert!(extension >= 48 + count * 24 + strings && extension < cache.len());
        }
        (0..count)
            .map(|index| {
                let at = 48 + index * 24;
                assert_eq!(&cache[at + 12..at + 24], &[0; 12], "no hwcap");
                (
                    i32::from_le_bytes(cache[at..at + 4].try_into().expect("four")),
                    string(word(at + 4)),
                    string(word(at + 8)),
                )
            })
            .collect()
    }

    /// A merged `/usr` with Debian's configuration: two libraries, each with
    /// its soname's link; the development link of one; the C library's
    /// linker script; a temporary file of dpkg's; and a library of a
    /// directory only the configuration names.
    fn tree() -> Rootfs {
        let mut tree = Rootfs::new();
        let write = |tree: &mut Rootfs, path: &str, bytes: &[u8]| {
            tree.write(path, bytes, 0o644).expect("written");
        };
        let link = |tree: &mut Rootfs, path: &str, target: &str| {
            tree.link(path, target).expect("linked");
        };
        link(&mut tree, "/lib", "usr/lib");
        link(&mut tree, "/lib64", "usr/lib64");
        write(
            &mut tree,
            "/etc/ld.so.conf",
            b"include /etc/ld.so.conf.d/*.conf\n",
        );
        write(
            &mut tree,
            "/etc/ld.so.conf.d/x86_64-linux-gnu.conf",
            b"# Multiarch support\n/usr/local/lib/x86_64-linux-gnu\n/lib/x86_64-linux-gnu\n\
              /usr/lib/x86_64-linux-gnu\n",
        );
        write(
            &mut tree,
            "/etc/ld.so.conf.d/libc.conf",
            b"/usr/local/lib/\n",
        );
        write(
            &mut tree,
            "/etc/ld.so.conf.d/.hidden.conf",
            b"/opt/hidden\n",
        );
        let multiarch = "/usr/lib/x86_64-linux-gnu";
        write(
            &mut tree,
            &format!("{multiarch}/libz.so.1.3.1"),
            &library(Some("libz.so.1")),
        );
        link(
            &mut tree,
            &format!("{multiarch}/libz.so.1"),
            "libz.so.1.3.1",
        );
        link(&mut tree, &format!("{multiarch}/libz.so"), "libz.so.1.3.1");
        write(
            &mut tree,
            &format!("{multiarch}/libc.so.6"),
            &library(Some("libc.so.6")),
        );
        write(
            &mut tree,
            &format!("{multiarch}/libc.so"),
            b"/* GNU ld script */\n",
        );
        write(
            &mut tree,
            &format!("{multiarch}/libgone.so.2.dpkg-new.tmp"),
            &library(Some("libgone.so.2")),
        );
        link(&mut tree, &format!("{multiarch}/libz3.so"), "libz3.so.4");
        // A library's name that leads nowhere names nothing to cache.
        link(
            &mut tree,
            &format!("{multiarch}/libdangling.so.1"),
            "libnothing.so.1",
        );
        write(
            &mut tree,
            &format!("{multiarch}/libz3.so.4"),
            &library(Some("libz3.so.4")),
        );
        write(&mut tree, "/usr/local/lib/libown.so", &library(None));
        write(
            &mut tree,
            "/opt/hidden/libhidden.so.1",
            &library(Some("libhidden.so.1")),
        );
        tree
    }

    /// Verifies: REQ-BUILD-6. Technique: partition. Oracle: specification.
    #[test]
    fn the_cache_names_every_library_by_its_soname_in_the_loader_s_order() {
        let tree = tree();
        let cache = made(&view(&tree).expect("read")).expect("made");
        let flags = 0x0303;
        let multiarch = |soname: &str| {
            (
                flags,
                soname.to_owned(),
                format!("/lib/x86_64-linux-gnu/{soname}"),
            )
        };
        assert_eq!(
            entries(&cache),
            [
                multiarch("libz3.so.4"),
                // A development link under its own name, as `ldconfig`
                // caches it, whether it leads to the soname's link or to
                // the file itself.
                multiarch("libz3.so"),
                multiarch("libz.so.1"),
                multiarch("libz.so"),
                (
                    flags,
                    "libown.so".to_owned(),
                    "/usr/local/lib/libown.so".to_owned()
                ),
                multiarch("libc.so.6"),
            ]
        );
        assert_eq!(CACHE, "/etc/ld.so.cache");
        // Each found by the loader's binary search (`search_cache` in
        // glibc's `elf/dl-cache.c`), which takes the order on trust.
        let read = entries(&cache);
        for (_, soname, path) in &read {
            assert_eq!(searched(&read, soname), Some(path.as_str()), "{soname}");
        }
        assert_eq!(searched(&read, "libmissing.so.1"), None);
    }

    /// The path the loader finds `name` at in `entries`, searching as
    /// glibc's `search_cache` does.
    fn searched<'a>(entries: &'a [Read], name: &str) -> Option<&'a str> {
        let (mut left, mut right) = (0_isize, isize::try_from(entries.len()).ok()? - 1);
        while left <= right {
            let middle = isize::midpoint(left, right);
            let (_, key, path) = &entries[usize::try_from(middle).ok()?];
            match compared(name.as_bytes(), key.as_bytes()) {
                Ordering::Equal => return Some(path),
                Ordering::Less => left = middle + 1,
                Ordering::Greater => right = middle - 1,
            }
        }
        None
    }

    /// Verifies: REQ-BUILD-6, REQ-BUILD-10. Technique: metamorphic. Oracle: relation.
    #[test]
    fn the_same_view_gives_the_same_bytes_and_a_file_outside_it_changes_nothing() {
        let mut tree = tree();
        let first = made(&view(&tree).expect("read")).expect("made");
        assert_eq!(made(&view(&tree).expect("read")).expect("made"), first);
        tree.write("/usr/share/doc/unrelated", b"text", 0o644)
            .expect("written");
        tree.write(
            "/opt/hidden/libmore.so.1",
            &library(Some("libmore.so.1")),
            0o644,
        )
        .expect("written");
        assert_eq!(
            view(&tree).expect("read"),
            view(&self::tree()).expect("read")
        );
        tree.write(
            "/usr/lib/x86_64-linux-gnu/libnew.so.7",
            &library(Some("libnew.so.7")),
            0o644,
        )
        .expect("written");
        let grown = entries(&made(&view(&tree).expect("read")).expect("made"));
        assert!(
            grown.iter().any(|(_, soname, _)| soname == "libnew.so.7"),
            "{grown:?}"
        );
    }

    /// Verifies: REQ-BUILD-6. Technique: partition. Oracle: specification.
    #[test]
    fn a_soname_of_several_files_and_links_is_cached_once_by_its_own_path() {
        let mut tree = Rootfs::new();
        tree.write(
            "/usr/lib/libdup.so.1.2",
            &library(Some("libdup.so.1")),
            0o644,
        )
        .expect("written");
        tree.write(
            "/usr/lib/libdup.so.1.10",
            &library(Some("libdup.so.1")),
            0o644,
        )
        .expect("written");
        tree.link("/usr/lib/libdup.so.1", "libdup.so.1.2")
            .expect("linked");
        // The link editor's name, judged by the link's own name although
        // it leads to a file of another, is cached under it.
        tree.link("/usr/lib/libdup.so", "libdup.so.1.10")
            .expect("linked");
        // A link of another name is read as the file it leads to.
        tree.link("/usr/lib/libdup-old.so.1", "libdup.so.1.2")
            .expect("linked");
        let cache = made(&view(&tree).expect("read")).expect("made");
        assert_eq!(
            entries(&cache),
            [
                (
                    0x0303,
                    "libdup.so.1".to_owned(),
                    "/usr/lib/libdup.so.1".to_owned()
                ),
                (
                    0x0303,
                    "libdup.so".to_owned(),
                    "/usr/lib/libdup.so".to_owned()
                )
            ]
        );
    }

    /// Verifies: REQ-BUILD-6. Technique: partition. Oracle: specification.
    #[test]
    fn what_the_cache_does_not_write_is_refused_by_its_place() {
        let refused = |tree: &Rootfs| made(&view(tree).expect("read")).expect_err("refused");
        let mut hwcaps = Rootfs::new();
        hwcaps
            .write(
                "/usr/lib/glibc-hwcaps/x86-64-v3/libz.so.1",
                &library(Some("libz.so.1")),
                0o644,
            )
            .expect("written");
        assert!(
            matches!(refused(&hwcaps), Error::Hwcaps { ref directory } if directory == "/usr/lib/glibc-hwcaps")
        );
        let mut narrow = Rootfs::new();
        let mut bytes = library(Some("libz.so.1"));
        bytes[4] = 1;
        bytes[18..20].copy_from_slice(&3_u16.to_le_bytes());
        narrow
            .write("/usr/lib/libz.so.1", &bytes, 0o644)
            .expect("written");
        assert!(
            matches!(refused(&narrow), Error::Narrow { ref path } if path == "/usr/lib/libz.so.1")
        );
        for (line, why) in [
            ("hwcap 0 nosegneg", "`hwcap`"),
            ("/usr/lib/libc5=libc5", "libc5"),
            ("include /etc/*/x.conf", "pattern in a directory"),
        ] {
            let mut tree = Rootfs::new();
            tree.write(
                "/etc/ld.so.conf",
                format!("# first\n{line}\n").as_bytes(),
                0o644,
            )
            .expect("written");
            let error = view(&tree)
                .and_then(|view| made(&view))
                .expect_err("refused");
            let said = atomos_error::said(&error);
            assert!(
                said.contains("/etc/ld.so.conf:2: ") && said.contains(why),
                "{said}"
            );
        }
    }

    /// Verifies: REQ-BUILD-6. Technique: boundary. Oracle: specification.
    #[test]
    fn a_configuration_that_includes_itself_is_refused_as_a_loop() {
        let mut tree = Rootfs::new();
        tree.write("/etc/ld.so.conf", b"include ld.so.conf\n", 0o644)
            .expect("written");
        let said = atomos_error::said(&view(&tree).expect_err("refused"));
        assert!(said.contains("includes itself"), "{said}");
        // A chain of files in one directory is read to its end, as
        // `ldconfig` reads one.
        let mut tree = Rootfs::new();
        tree.write("/etc/ld.so.conf", b"include c0\n", 0o644)
            .expect("written");
        for link in 0..20 {
            let text = format!("include c{}\n", link + 1);
            tree.write(&format!("/etc/c{link}"), text.as_bytes(), 0o644)
                .expect("written");
        }
        tree.write("/etc/c20", b"/opt/end\n", 0o644)
            .expect("written");
        let chained = configured(&view(&tree).expect("read")).expect("read");
        assert_eq!(chained.directories, ["/opt/end"]);
        // One that leads through more directories than 16, each found only
        // once the file before it is read, is refused as deep.
        let mut tree = Rootfs::new();
        tree.write("/etc/ld.so.conf", b"include /etc/d0/c.conf\n", 0o644)
            .expect("written");
        for link in 0..20 {
            let text = format!("include /etc/d{}/c.conf\n", link + 1);
            tree.write(&format!("/etc/d{link}/c.conf"), text.as_bytes(), 0o644)
                .expect("written");
        }
        let said = atomos_error::said(&view(&tree).expect_err("refused"));
        assert!(said.contains("more than 16 deep"), "{said}");
        // A file that is not text is refused by its name.
        let mut tree = Rootfs::new();
        tree.write("/etc/ld.so.conf", b"/usr/lib\n\xff\n", 0o644)
            .expect("written");
        let said = atomos_error::said(&view(&tree).expect_err("refused"));
        assert!(
            said.contains("/etc/ld.so.conf") && said.contains("not UTF-8"),
            "{said}"
        );
        // The last offset a 32-bit word says, and the first past it.
        assert_eq!(offset(0xffff_ffff).expect("said"), u32::MAX);
        let said = atomos_error::said(&offset(0x1_0000_0000).expect_err("refused"));
        assert!(said.contains("the linker's cache"), "{said}");
        // A file included many times over is read once: lines that name
        // it twenty times, in files that each do so, end at once.
        let mut tree = Rootfs::new();
        let twenty = |pattern: &str, directory: &str| {
            format!(
                "{}\n{directory}\n",
                vec![format!("include {pattern}"); 20].join("\n")
            )
        };
        tree.write(
            "/etc/ld.so.conf",
            twenty("ld.so.conf.d/*", "/usr/local/lib").as_bytes(),
            0o644,
        )
        .expect("written");
        for name in ["a", "b", "c"] {
            tree.write(
                &format!("/etc/ld.so.conf.d/{name}.conf"),
                twenty("/etc/more/*.conf", &format!("/opt/{name}")).as_bytes(),
                0o644,
            )
            .expect("written");
        }
        tree.write("/etc/more/x.conf", b"/opt/x\n", 0o644)
            .expect("written");
        let configured = configured(&view(&tree).expect("read")).expect("read");
        assert_eq!(
            configured.files,
            [
                "/etc/ld.so.conf",
                "/etc/ld.so.conf.d/a.conf",
                "/etc/more/x.conf",
                "/etc/ld.so.conf.d/b.conf",
                "/etc/ld.so.conf.d/c.conf"
            ]
        );
        assert_eq!(
            configured.directories,
            ["/opt/x", "/opt/a", "/opt/b", "/opt/c", "/usr/local/lib"]
        );
    }

    /// Verifies: REQ-BUILD-6. Technique: partition. Oracle: specification.
    #[test]
    fn globs_match_as_glob_7_says() {
        for (pattern, name, matches) in [
            ("*.conf", "libc.conf", true),
            ("*.conf", ".hidden.conf", false),
            (".*.conf", ".hidden.conf", true),
            ("lib?.conf", "libc.conf", true),
            ("[a-c]*", "libc", false),
            ("[!a-c]*", "libc", true),
            ("[^l]*", "libc", false),
            ("[]x]*", "]x", true),
            ("[l", "[l", true),
            ("[l", "l", false),
            ("x", "", false),
            ("?", "", false),
            ("[x]", "", false),
            ("a*b*c", "aXbYbZc", true),
            ("a*b*c", "aXbYbZ", false),
            ("*.conf", "x.conf.conf", true),
            // Glob's worst case, matched in time of its two lengths.
            (
                format!("{}x", "*".repeat(40)).as_str(),
                "y".repeat(60).as_str(),
                false,
            ),
            (
                format!("{}y", "*".repeat(40)).as_str(),
                "y".repeat(60).as_str(),
                true,
            ),
        ] {
            assert_eq!(
                glob_matches(pattern.as_bytes(), name.as_bytes()),
                matches,
                "{pattern} {name}"
            );
        }
    }

    /// Verifies: REQ-BUILD-6. Technique: partition. Oracle: specification.
    #[test]
    fn names_compare_as_the_loader_compares_them() {
        for (one, other, order) in [
            ("libz.so.10", "libz.so.9", Ordering::Greater),
            ("libz.so.1", "libz.so.1", Ordering::Equal),
            ("libz.so.1", "libz.so", Ordering::Greater),
            ("libz.so", "libz.so.1", Ordering::Less),
            ("liba.so.1", "liba.so.x", Ordering::Greater),
            ("liba.so.x", "liba.so.1", Ordering::Less),
            ("libb.so", "liba.so", Ordering::Greater),
            // A byte past ASCII is a negative `char`.
            ("lib\u{e9}.so", "liba.so", Ordering::Less),
        ] {
            assert_eq!(
                compared(one.as_bytes(), other.as_bytes()),
                order,
                "{one} {other}"
            );
        }
    }

    /// The libraries of this machine the oracle copies, by the beginnings of
    /// their names: the C library and its loader, zlib, OpenSSL's, systemd's,
    /// GCC's runtime and C++'s, each with its links.
    const COPIED: [&str; 8] = [
        "libc.so",
        "ld-linux",
        "libz.so",
        "libssl.so",
        "libcrypto.so",
        "libsystemd.so",
        "libgcc_s.so",
        "libstdc++.so",
    ];

    /// Verifies: REQ-BUILD-6. Technique: differential. Oracle: reference.
    #[test]
    #[ignore = "an oracle: needs ldconfig, and the mechanism stage runs it"]
    fn ldconfig_caches_the_same_libraries_by_the_same_names_in_the_same_order() {
        // A root with Debian's configuration, this machine's libraries of
        // COPIED as Debian installs them -- files and links -- and two of the
        // forms the rules name: a library without a soname, and a link to a
        // file whose name is its soname, which `ldconfig` caches under the
        // link's name.
        let root = tempfile::tempdir().expect("a directory");
        let at = |path: &str| root.path().join(path);
        for directory in [
            "usr/lib/x86_64-linux-gnu",
            "usr/local/lib",
            "etc/ld.so.conf.d",
        ] {
            std::fs::create_dir_all(at(directory)).expect("made");
        }
        std::os::unix::fs::symlink("usr/lib", at("lib")).expect("linked");
        for (path, text) in [
            ("etc/ld.so.conf", "include /etc/ld.so.conf.d/*.conf\n"),
            (
                "etc/ld.so.conf.d/libc.conf",
                "# libc default configuration\n/usr/local/lib\n",
            ),
            (
                "etc/ld.so.conf.d/x86_64-linux-gnu.conf",
                "# Multiarch support\n/usr/local/lib/x86_64-linux-gnu\n/lib/x86_64-linux-gnu\n\
                 /usr/lib/x86_64-linux-gnu\n",
            ),
        ] {
            std::fs::write(at(path), text).expect("written");
        }
        let host = std::path::Path::new("/usr/lib/x86_64-linux-gnu");
        for entry in std::fs::read_dir(host).expect("read") {
            let entry = entry.expect("an entry");
            let name = entry.file_name().into_string().expect("UTF-8");
            if !COPIED.iter().any(|beginning| name.starts_with(beginning)) {
                continue;
            }
            let to = at("usr/lib/x86_64-linux-gnu").join(&name);
            let kind = entry.file_type().expect("a kind");
            if kind.is_symlink() {
                let target = std::fs::read_link(entry.path()).expect("a link");
                std::os::unix::fs::symlink(target, to).expect("linked");
            } else if kind.is_file() {
                std::fs::copy(entry.path(), to).expect("copied");
            }
        }
        std::fs::write(at("usr/local/lib/libown.so"), library(None)).expect("written");
        std::fs::write(
            at("usr/local/lib/libfixed.so.2"),
            library(Some("libfixed.so.2")),
        )
        .expect("written");
        std::os::unix::fs::symlink("libfixed.so.2", at("usr/local/lib/libfixed.so"))
            .expect("linked");

        let tree = super::super::tests::rooted(root.path());
        let ours = entries(&made(&view(&tree).expect("read")).expect("made"));
        let ran = atomos_testkit::run::Run::new("/usr/sbin/ldconfig")
            .args(["-X", "-r"])
            .args([root.path()])
            .output()
            .expect("ldconfig runs");
        assert!(
            ran.status.success(),
            "{}",
            String::from_utf8_lossy(&ran.stderr)
        );
        let theirs = entries(&std::fs::read(at("etc/ld.so.cache")).expect("written"));
        assert!(ours.len() > COPIED.len(), "{ours:?}");
        assert_eq!(ours, theirs);
    }

    proptest! {
        /// Verifies: REQ-BUILD-6. Technique: property. Oracle: invariant.
        #[test]
        fn the_loader_s_comparison_is_antisymmetric(
            one in "lib[a-z0-9.]{0,8}",
            other in "lib[a-z0-9.]{0,8}",
        ) {
            prop_assert_eq!(
                compared(one.as_bytes(), other.as_bytes()),
                compared(other.as_bytes(), one.as_bytes()).reverse()
            );
        }

        /// Verifies: REQ-BUILD-6. Technique: property. Oracle: invariant.
        #[test]
        fn the_loader_s_comparison_orders_long_numbers_too(
            names in proptest::collection::vec("lib[a-z]{0,2}[0-9]{0,15}(\\.[0-9]{0,12}){0,2}", 0..10),
        ) {
            let mut sorted = names.clone();
            sorted.sort_by(|one, other| compared(one.as_bytes(), other.as_bytes()));
            let at_most = |one: &String, other: &String| {
                matches!(
                    compared(one.as_bytes(), other.as_bytes()),
                    Ordering::Less | Ordering::Equal
                )
            };
            for (index, one) in sorted.iter().enumerate() {
                for other in &sorted[index..] {
                    prop_assert!(at_most(one, other), "{one} {other}");
                }
            }
        }
    }
}
