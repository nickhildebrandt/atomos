// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-30 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/wutil/mod.rs`; its names, errors and
//! documentation by atomos's rules, its crate paths renamed to atomos's
//! crates, the `printf` macros' one public path the crate's root, and its
//! tests held by the crate's own lock and named by what they show.

pub mod dir_iter;
mod errors;
mod fileid;
mod hex_float;
mod printf;
pub mod wcstod;
pub mod wcstoi;

use std::{
    collections::VecDeque,
    ffi::OsStr,
    fs::{self, canonicalize},
    io,
    os::unix::prelude::*,
};

use atomos_aosh_util::perror;
use atomos_aosh_wcstringutil::join_strings;
use atomos_aosh_widestring::{
    IntoCharIter, L, WExt as _, WString, bytes2wcstring, fish_reserved_codepoint, osstr2wcstring,
    str2bytes_callback, wcs2osstring, wcs2zstring, wstr,
};
use nix::{
    errno::Errno,
    unistd::{self, AccessFlags},
};

use crate::{eprintf, fds::BorrowedFdFile, flog, signal::SigChecker};

pub use errors::*;
pub use fileid::*;
// The crate's short paths to the number readers; their one public path is
// their module's (C-SURFACE-1).
pub(crate) use wcstoi::{
    fish_wcstoi, fish_wcstol, fish_wcstol_radix, fish_wcstoul, wcstoi, wcstoi_opts, wcstoi_partial,
};
// The crate's own path to `sprintf!`, which the prelude and `flogf!` name; the
// macro itself is exported at the crate's root.
pub(crate) use crate::sprintf;

/// Wide character version of `opendir()`: the directory stream of `name`, or null with `errno`
/// set. Note that `opendir()` is guaranteed to set close-on-exec by POSIX (hooray).
#[must_use]
pub fn wopendir(name: &wstr) -> *mut libc::DIR {
    let narrow = wcs2zstring(name);
    unsafe { libc::opendir(narrow.as_ptr()) }
}

/// Wide character version of `stat()`: the metadata of `file_name`, its symbolic links followed.
///
/// # Errors
///
/// The error of `stat`, as [`fs::metadata`] returns it.
pub fn wstat(file_name: &wstr) -> Result<fs::Metadata, io::Error> {
    fs::metadata(wcs2osstring(file_name))
}

/// Wide character version of `lstat()`: the metadata of `file_name` itself, a symbolic link's
/// own.
///
/// # Errors
///
/// The error of `lstat`, as [`fs::symlink_metadata`] returns it.
pub fn lwstat(file_name: &wstr) -> Result<fs::Metadata, io::Error> {
    fs::symlink_metadata(wcs2osstring(file_name))
}

/// Cover over `fstat()`: the metadata of the open file `fd`, which stays open.
///
/// # Errors
///
/// The error of `fstat`, as [`fs::File::metadata`] returns it.
pub fn fstat(fd: RawFd) -> Result<fs::Metadata, io::Error> {
    let file = unsafe { BorrowedFdFile::from_raw_fd(fd) };
    file.metadata()
}

/// Wide character version of `access()`: whether `file_name` may be used as `mode` asks.
///
/// # Errors
///
/// The `errno` of `access`: the access is refused, or the file is not there.
pub fn waccess(file_name: &wstr, mode: AccessFlags) -> Result<(), Errno> {
    nix::unistd::access(wcs2osstring(file_name).as_os_str(), mode)
}

/// Wide character version of `unlink()`: remove the file `file_name`.
///
/// # Errors
///
/// The error of `unlink`, as [`fs::remove_file`] returns it.
pub fn wunlink(file_name: &wstr) -> Result<(), io::Error> {
    fs::remove_file(wcs2osstring(file_name))
}

/// Write `context: <the error's text>` to standard error, as `perror(3)` does, for an error a
/// call through `nix` returned.
pub fn perror_nix(context: &str, error: Errno) {
    eprintf!("%s: %s\n", context, error.desc());
}

/// Write `context: <the error's text>` to standard error, as `perror(3)` does, for an error of
/// the standard library.
pub fn perror_io(context: &str, error: &io::Error) {
    eprintf!("%s: %s\n", context, error);
}

/// Wide character version of `getcwd()`: the working directory, or the empty string when it
/// cannot be read (which is logged).
#[must_use]
pub fn wgetcwd() -> WString {
    match std::env::current_dir() {
        Ok(cwd) => osstr2wcstring(cwd),
        Err(error) => {
            flog!(error, "std::env::current_dir() failed with error:", error);
            WString::new()
        }
    }
}

/// Wide character version of `readlink()`: the target of the symbolic link `file_name`, or none
/// when there is no file there or it is no link (the latter written to standard error).
#[must_use]
pub fn wreadlink(file_name: &wstr) -> Option<WString> {
    _ = lwstat(file_name).ok()?;
    match fs::read_link(wcs2osstring(file_name)) {
        Ok(target) => Some(osstr2wcstring(target)),
        Err(error) => {
            perror_io("readlink", &error);
            None
        }
    }
}

/// Wide character realpath. The last path component does not need to be valid.
///
/// # Errors
///
/// `InvalidInput` for an empty `pathname`; else the error of `realpath` on the directory that
/// holds the last component, as [`fs::canonicalize`] returns it.
pub fn wrealpath(pathname: &wstr) -> Result<WString, io::Error> {
    if pathname.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty path"));
    }

    let mut narrow_path: Vec<u8> = wcs2zstring(pathname).into();

    // Strip trailing slashes. This is treats "/a//" as equivalent to "/a" if /a is a non-directory.
    while narrow_path.len() > 1 && narrow_path.last() == Some(&b'/') {
        narrow_path.pop();
    }

    let narrow_result = canonicalize(OsStr::from_bytes(&narrow_path));

    let real_path = if let Ok(result) = narrow_result {
        result.into_os_string().into_vec()
    } else {
        // Check if everything up to the last path component is valid.
        let separator_index = narrow_path.iter().rposition(|&c| c == b'/');

        if separator_index == Some(0) {
            // If the only separator is the first character then it's an absolute path with a
            // single path component and thus doesn't need conversion.
            narrow_path
        } else {
            let directory = if let Some(separator_index) = separator_index {
                // Only call realpath() on the portion up to the last component.
                canonicalize(OsStr::from_bytes(&narrow_path[0..separator_index]))
            } else {
                // If there is no "/", this is a file in $PWD, so give the realpath to that.
                canonicalize(".")
            }?;

            let last_component_start = separator_index.map_or(0, |index| index + 1);

            let mut real_path = directory.into_os_string().into_vec();

            // This test is to deal with cases such as /../../x => //x.
            if real_path.len() > 1 {
                real_path.push(b'/');
            }

            real_path.extend_from_slice(&narrow_path[last_component_start..]);

            real_path
        }
    };

    Ok(bytes2wcstring(&real_path))
}

/// Given an input path, "normalise" it:
/// 1. Collapse multiple /s into a single /, except maybe at the beginning.
/// 2. .. goes up a level.
/// 3. Remove /./ in the middle.
#[must_use]
pub fn normalise_path(path: &wstr, allow_leading_double_slashes: bool) -> WString {
    // Count the leading slashes.
    let separator = '/';
    let leading_slashes = path.chars().take_while(|&c| c == separator).count();

    let mut new_components = Vec::new();
    for component in path.split(separator) {
        if component.is_empty() || component == "." {
            continue;
        }
        if component != ".." {
            new_components.push(component);
        } else if new_components.last().is_some_and(|last| *last != "..") {
            // '..' with a real path component, drop that path component.
            new_components.pop();
        } else if leading_slashes == 0 {
            // We underflowed the .. and are a relative (not absolute) path.
            new_components.push(L!(".."));
        }
    }
    let mut result = join_strings(&new_components, separator);
    // If we don't allow leading double slashes, collapse them to 1 if there are any.
    let mut kept_slashes = usize::from(leading_slashes > 0);
    // If we do, prepend one or two leading slashes.
    // Yes, three+ slashes are collapsed to one. (!)
    if allow_leading_double_slashes && leading_slashes == 2 {
        kept_slashes = 2;
    }
    for _ in 0..kept_slashes {
        result.insert(0, separator);
    }
    // Ensure ./ normalises to . and not empty.
    if result.is_empty() {
        result.push('.');
    }
    result
}

/// Given an input path `path` and a working directory `wd`, do a "normalising join" in a way
/// appropriate for cd. That is, return effectively wd + path while resolving leading ../s from
/// path. The intent here is to allow 'cd' out of a directory which may no longer exist, without
/// allowing 'cd' into a directory that may not exist; see fish-shell issue 5341.
///
/// # Panics
///
/// When `wd` does not start and end with `/`: every caller hands the Shell's working directory,
/// which does.
#[must_use]
pub fn path_normalise_for_cd(wd: &wstr, path: &wstr) -> WString {
    const SEPARATOR: char = '/';

    // Fast paths.
    assert!(
        wd.as_char_slice().first() == Some(&'/') && wd.as_char_slice().last() == Some(&'/'),
        "Invalid working directory, it must start and end with /"
    );
    if path.is_empty() {
        return wd.to_owned();
    } else if path.as_char_slice().first() == Some(&SEPARATOR) {
        return path.to_owned();
    } else if path.as_char_slice().first() != Some(&'.') {
        return wd.to_owned() + path;
    }

    // Split our strings by the separator.
    let mut wd_components: VecDeque<_> = wd
        .split(SEPARATOR)
        // Remove empty segments from wd_components, especially leading/trailing empties.
        .filter(|component| !component.is_empty())
        .collect();
    let mut path_components = path.split(SEPARATOR).peekable();

    // Erase leading . and .. components from path_components, popping from wd_components as we
    // go.
    while let Some(component) = path_components.peek() {
        if component.is_empty()
            || *component == "."
            || (*component == ".." && wd_components.pop_back().is_some())
        {
            path_components.next();
        } else {
            break;
        }
    }

    // Append un-erased elements to wd_components and join them, prepending with a leading /
    let mut components = wd_components;
    components.extend(path_components);
    let mut result = WString::with_capacity(
        components
            .iter()
            .fold(components.len() + 1, |sum, component| sum + component.len()),
    );
    for component in &components {
        result.push(SEPARATOR);
        result.push_utfstr(*component);
    }
    if result.is_empty() {
        result.push(SEPARATOR);
    }
    result
}

/// Wide character version of `dirname()`.
#[must_use]
pub fn wdirname(mut path: &wstr) -> &wstr {
    // Do not use system-provided dirname (fish-shell issue 7837).
    // On Mac it's not thread safe, and will error for paths exceeding PATH_MAX.
    // This follows OpenGroup dirname recipe.

    // 1: Double-slash stays.
    if path == "//" {
        return path;
    }

    // 2: All slashes => return slash.
    if !path.is_empty() && path.chars().all(|c| c == '/') {
        return L!("/");
    }

    // 3: Trim trailing slashes.
    while path.as_char_slice().last() == Some(&'/') {
        path = path.slice_to(path.char_count() - 1);
    }

    // 4: No slashes left => return period.
    let Some(last_slash) = path.chars().rposition(|c| c == '/') else {
        return L!(".");
    };

    // 5: Remove trailing non-slashes.
    path = path.slice_to(last_slash + 1);

    // 6: Skip as permitted.
    // 7: Remove trailing slashes again.
    while path.as_char_slice().last() == Some(&'/') {
        path = path.slice_to(path.char_count() - 1);
    }

    // 8: Empty => return slash.
    if path.is_empty() {
        return L!("/");
    }
    path
}

/// Wide character version of `basename()`.
#[must_use]
pub fn wbasename(mut path: &wstr) -> &wstr {
    // This follows OpenGroup basename recipe.
    // 1: empty => allowed to return ".". This is what system impls do.
    if path.is_empty() {
        return L!(".");
    }

    // 2: Skip as permitted.
    // 3: All slashes => return slash.
    if !path.is_empty() && path.chars().all(|c| c == '/') {
        return L!("/");
    }

    // 4: Remove trailing slashes.
    while path.as_char_slice().last() == Some(&'/') {
        path = path.slice_to(path.char_count() - 1);
    }

    // 5: Remove up to and including last slash.
    if let Some(last_slash) = path.chars().rposition(|c| c == '/') {
        path = path.slice_from(last_slash + 1);
    }
    path
}

/// Write a wide string to a file descriptor. This avoids doing any additional allocation.
/// Returns nothing when interrupted by ctrl-c or HUP.
pub fn unescape_bytes_and_write_to_fd(input: impl IntoCharIter, fd: RawFd) -> Option<usize> {
    // Helper to perform a write to 'fd', looping as necessary.
    // Return true on success, false on error.
    fn do_write(
        signal_checker: &mut SigChecker,
        fd: RawFd,
        total_written: &mut usize,
        mut bytes: &[u8],
    ) -> bool {
        while !bytes.is_empty() {
            let amount = match unistd::write(unsafe { BorrowedFd::borrow_raw(fd) }, bytes) {
                Ok(amount) => amount,
                Err(error) => {
                    // Some of our builtins emit multiple screens worth of data sent to a pager (the primary
                    // example being the `history` builtin) and receiving SIGINT should be considered normal and
                    // non-exceptional (user request to abort via Ctrl-C), meaning we shouldn't print an error.
                    //
                    // We have two options here: we can either return false without setting errored_ to
                    // true (*this* write will be silently aborted but the onus is on the caller to check
                    // the return value and skip future calls to `append()`) or we can flag the entire
                    // output stream as errored, causing us to both return false and skip any future writes.
                    // We're currently going with the latter, especially seeing as no callers currently
                    // check the result of `append()` (since it was always a void function before).
                    match error {
                        Errno::EINTR => {
                            if !signal_checker.check() {
                                continue;
                            }
                        }
                        Errno::EPIPE => (),
                        _ => perror("write"),
                    }
                    return false;
                }
            };
            *total_written += amount;
            assert!(amount <= bytes.len(), "Wrote more than requested");
            bytes = &bytes[amount..];
        }
        true
    }

    // Accumulate data in a local buffer.
    let mut accumulated = [0u8; 512];
    let mut accumulated_length = 0;
    let accum_capacity = accumulated.len();

    let mut total_written = 0;

    // Helper to flush the accumulation buffer.
    let flush_accum = |signal_checker: &mut SigChecker,
                       total_written: &mut usize,
                       accumulated: &[u8],
                       accumulated_length: &mut usize| {
        if !do_write(
            signal_checker,
            fd,
            total_written,
            &accumulated[..*accumulated_length],
        ) {
            return false;
        }
        *accumulated_length = 0;
        true
    };

    let mut signal_checker = SigChecker::new_sighupintterm();
    let mut success = str2bytes_callback(input, |chunk: &[u8]| {
        if chunk.len() + accumulated_length > accum_capacity {
            // We have to flush.
            if !flush_accum(
                &mut signal_checker,
                &mut total_written,
                &accumulated,
                &mut accumulated_length,
            ) {
                return false;
            }
        }
        if chunk.len() + accumulated_length <= accum_capacity {
            // Accumulate more.
            accumulated[accumulated_length..(accumulated_length + chunk.len())]
                .copy_from_slice(chunk);
            accumulated_length += chunk.len();
            true
        } else {
            // Too much data to even fit, just write it immediately.
            do_write(&mut signal_checker, fd, &mut total_written, chunk)
        }
    });
    // Flush any remaining.
    if success {
        success = flush_accum(
            &mut signal_checker,
            &mut total_written,
            &accumulated,
            &mut accumulated_length,
        );
    }
    if success { Some(total_written) } else { None }
}

const PUA1_START: char = '\u{E000}';
const PUA1_END: char = '\u{F900}';
// const PUA2_START: char = '\u{F0000}';
// const PUA2_END: char = '\u{FFFFE}';
// const PUA3_START: char = '\u{100000}';
// const PUA3_END: char = '\u{10FFFE}';

/// Whether the code point is in a Unicode private use area: the Basic Multilingual Plane's,
/// U+E000 to U+F8FF.
#[must_use]
pub(crate) fn fish_is_pua(c: char) -> bool {
    PUA1_START <= c && c < PUA1_END
}

/// We need this because there are too many implementations that don't return the proper answer for
/// some code points. See fish-shell issue 3050.
#[must_use]
pub fn fish_iswalnum(c: char) -> bool {
    !fish_reserved_codepoint(c) && !fish_is_pua(c) && c.is_alphanumeric()
}

/// Given that `cursor` is a pointer into `base`, return the offset in characters.
/// This emulates C pointer arithmetic:
///    `wstr_offset_in(cursor, base)` is equivalent to C++ `cursor - base`.
///
/// # Panics
///
/// When `cursor` is no subslice of `base`: a caller hands a slice it cut from `base`.
#[must_use]
pub fn wstr_offset_in(cursor: &wstr, base: &wstr) -> usize {
    let cursor = cursor.as_slice();
    let base = base.as_slice();
    // cursor may be a zero-length slice at the end of base,
    // which base.as_ptr_range().contains(cursor.as_ptr()) will reject.
    let base_range = base.as_ptr_range();
    let cursor_range = cursor.as_ptr_range();
    assert!(
        base_range.start <= cursor_range.start && cursor_range.end <= base_range.end,
        "cursor should be a subslice of base"
    );
    let offset = unsafe { cursor.as_ptr().offset_from(base.as_ptr()) };
    assert!(offset >= 0, "offset should be non-negative");
    offset.cast_unsigned()
}

#[cfg(test)]
mod tests {
    use std::{
        fs::OpenOptions,
        io::{Read as _, Seek as _},
        os::{fd::AsRawFd as _, unix::fs::OpenOptionsExt as _},
    };

    use atomos_aosh_widestring::bytes2wcstring;
    use rand::RngExt as _;

    use super::{
        normalise_path, unescape_bytes_and_write_to_fd, wbasename, wdirname, wstr_offset_in,
    };
    use crate::{prelude::*, tests::prelude::*};

    /// `cd`'s join of a path onto the working directory (fish-shell issue 5341).
    mod normalise_for_cd {
        use atomos_aosh_widestring::L;

        use super::super::path_normalise_for_cd;

        #[test]
        fn a_relative_path_is_appended_to_the_working_directory() {
            let wd = L!("/home/user/");
            let path = L!("projects");
            assert_eq!(
                path_normalise_for_cd(wd, path),
                L!("/home/user/projects"),
                "Normalised path for ({wd}, {path})"
            );
        }

        #[test]
        fn an_absolute_path_is_kept_as_it_is() {
            let wd = L!("/home/user/");
            let path = L!("/etc");
            assert_eq!(
                path_normalise_for_cd(wd, path),
                L!("/etc"),
                "Normalised path for ({wd}, {path})"
            );
        }

        #[test]
        fn a_leading_parent_component_leaves_the_working_directory() {
            let wd = L!("/home/user/projects/");
            let path = L!("../docs");
            assert_eq!(
                path_normalise_for_cd(wd, path),
                L!("/home/user/docs"),
                "Normalised path for ({wd}, {path})"
            );
        }

        #[test]
        fn a_leading_current_directory_component_is_dropped() {
            let wd = L!("/home/user/");
            let path = L!("./");
            assert_eq!(
                path_normalise_for_cd(wd, path),
                L!("/home/user"),
                "Normalised path for ({wd}, {path})"
            );
        }

        #[test]
        fn each_leading_parent_component_leaves_one_directory() {
            let wd = L!("/home/user/projects/");
            let path = L!("../../");
            assert_eq!(
                path_normalise_for_cd(wd, path),
                L!("/home"),
                "Normalised path for ({wd}, {path})"
            );
        }

        #[test]
        fn components_after_the_first_ordinary_one_are_kept_as_written() {
            let wd = L!("/home/user/projects/");
            let path = L!("./../other/projects/./.././../docs");
            assert_eq!(
                path_normalise_for_cd(wd, path),
                L!("/home/user/other/projects/./.././../docs"),
                "Normalised path for ({wd}, {path})"
            );
        }

        #[test]
        fn a_parent_of_the_root_is_kept_as_written() {
            let wd = L!("/");
            let path = L!("..");
            assert_eq!(
                path_normalise_for_cd(wd, path),
                L!("/.."),
                "Normalised path for ({wd}, {path})"
            );
        }

        #[test]
        fn leaving_the_last_directory_reaches_the_root() {
            let wd = L!("/foo/");
            let path = L!("..");
            assert_eq!(
                path_normalise_for_cd(wd, path),
                L!("/"),
                "Normalised path for ({wd}, {path})"
            );
        }

        #[test]
        fn an_empty_path_is_the_working_directory() {
            let wd = L!("/home/user/");
            let path = L!("");
            assert_eq!(
                path_normalise_for_cd(wd, path),
                L!("/home/user/"),
                "Normalised path for ({wd}, {path})"
            );
        }

        #[test]
        fn a_trailing_slash_of_the_path_is_kept() {
            let wd = L!("/home/user/projects/");
            let path = L!("docs/");
            assert_eq!(
                path_normalise_for_cd(wd, path),
                L!("/home/user/projects/docs/"),
                "Normalised path for ({wd}, {path})"
            );
        }
    }

    #[test]
    fn normalising_collapses_slashes_and_current_and_parent_components() {
        fn normalised(path: &wstr) -> WString {
            normalise_path(path, true)
        }
        assert_eq!(normalised(L!("")), ".");
        assert_eq!(normalised(L!("..")), "..");
        assert_eq!(normalised(L!("./")), ".");
        assert_eq!(normalised(L!("./.")), ".");
        assert_eq!(normalised(L!("/")), "/");
        assert_eq!(normalised(L!("//")), "//");
        assert_eq!(normalised(L!("///")), "/");
        assert_eq!(normalised(L!("////")), "/");
        assert_eq!(normalised(L!("/.///")), "/");
        assert_eq!(normalised(L!(".//")), ".");
        assert_eq!(normalised(L!("/.//../")), "/");
        assert_eq!(normalised(L!("////abc")), "/abc");
        assert_eq!(normalised(L!("/abc")), "/abc");
        assert_eq!(normalised(L!("/abc/")), "/abc");
        assert_eq!(normalised(L!("/abc/..def/")), "/abc/..def");
        assert_eq!(normalised(L!("//abc/../def/")), "//def");
        assert_eq!(normalised(L!("abc/../abc/../abc/../abc")), "abc");
        assert_eq!(normalised(L!("../../")), "../..");
        assert_eq!(normalised(L!("foo/./bar")), "foo/bar");
        assert_eq!(normalised(L!("foo/../")), ".");
        assert_eq!(normalised(L!("foo/../foo")), "foo");
        assert_eq!(normalised(L!("foo/../foo/")), "foo");
        assert_eq!(normalised(L!("foo/././bar/.././baz")), "foo/baz");
    }

    #[test]
    fn dirname_and_basename_follow_the_open_group_recipes() {
        const PATH_MAX: usize = libc::PATH_MAX as usize;

        // path, dir, base
        struct Case(&'static wstr, &'static wstr, &'static wstr);
        let cases: &[Case] = &[
            Case(L!(""), L!("."), L!(".")),
            Case(L!("foo//"), L!("."), L!("foo")),
            Case(L!("foo//////"), L!("."), L!("foo")),
            Case(L!("/////foo"), L!("/"), L!("foo")),
            Case(L!("//foo/////bar"), L!("//foo"), L!("bar")),
            Case(L!("foo/////bar"), L!("foo"), L!("bar")),
            // Examples given in XPG4.2.
            Case(L!("/usr/lib"), L!("/usr"), L!("lib")),
            Case(L!("usr"), L!("."), L!("usr")),
            Case(L!("/"), L!("/"), L!("/")),
            Case(L!("."), L!("."), L!(".")),
            Case(L!(".."), L!("."), L!("..")),
        ];

        for case in cases {
            let Case(path, expected_dir, expected_base) = *case;
            let dir = wdirname(path);
            assert_eq!(
                dir, expected_dir,
                "\npath: {path:?}, dir: {dir:?}, expected dir: {expected_dir:?}"
            );

            let base = wbasename(path);
            assert_eq!(
                base, expected_base,
                "\npath: {path:?}, base: {base:?}, expected base: {expected_base:?}"
            );
        }

        // Ensure strings which greatly exceed PATH_MAX still work (fish-shell issue 7837).
        let mut long_path = WString::new();
        long_path.reserve(PATH_MAX * 2 + 10);
        while long_path.char_count() <= PATH_MAX * 2 {
            long_path.push_str("/overlong");
        }
        let last_slash = long_path.chars().rposition(|c| c == '/').unwrap();
        let long_path_dir = &long_path[..last_slash];
        assert_eq!(wdirname(&long_path), long_path_dir);
        assert_eq!(wbasename(&long_path), L!("overlong"));
    }

    #[test]
    fn random_bytes_reach_the_descriptor_unchanged() {
        let _serial = serial();
        test_init();
        let temp_file = atomos_aosh_tempfile::new_file().unwrap();
        let mut rng = rand::rng();
        let sizes = [1, 2, 3, 5, 13, 23, 64, 128, 255, 4096, 4096 * 2];
        for &size in &sizes {
            let mut file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o666)
                .open(temp_file.path())
                .unwrap();
            let mut input = Vec::new();
            for _ in 0..size {
                input.push(rng.random());
            }

            let amount =
                unescape_bytes_and_write_to_fd(&bytes2wcstring(&input), file.as_raw_fd()).unwrap();
            assert_eq!(amount, input.len());

            file.seek(std::io::SeekFrom::Start(0)).unwrap();

            let mut contents = vec![];
            file.read_to_end(&mut contents).unwrap();
            assert_eq!(&contents, &input);
        }
    }

    #[test]
    fn a_subslice_s_offset_is_its_distance_from_the_base() {
        let base = L!("hello world");
        assert_eq!(wstr_offset_in(&base[6..], base), 6);
        assert_eq!(wstr_offset_in(&base[0..], base), 0);
        assert_eq!(wstr_offset_in(&base[6..], &base[6..]), 0);
        assert_eq!(wstr_offset_in(&base[base.len()..], base), base.len());
    }
}
