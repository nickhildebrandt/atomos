// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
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
    ptr::NonNull,
};

use atomos_aosh_wcstringutil::join_strings;
use atomos_aosh_widestring::{
    IntoCharIter, L, WExt as _, WString, bytes2wcstring, fish_reserved_codepoint, osstr2wcstring,
    str2bytes_callback, wcs2osstring, wcs2zstring, wstr,
};
use atomos_syscall::fs::{Access, AtFlags, CWD, accessat};
use atomos_syscall_process::Errno;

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

/// The C library's directory stream of `directory`, an open directory the stream takes over and
/// closes with itself (`fdopendir`); the error where it makes none, `directory` then closed.
///
/// # Errors
///
/// The error `fdopendir` set: `ENOTDIR` where `directory` is no directory.
pub fn directory_stream(directory: OwnedFd) -> Result<NonNull<libc::DIR>, io::Error> {
    // SAFETY: `directory` is an open descriptor this function owns; the stream made of it owns it
    // from then on, and where none is made it stays `directory`'s, which closes it. The stream
    // returned is owned by its one caller, `DirIter`, which closes it. (Waits on
    // 00-shellcalls2's `DirEntry::inode`, M3, for atomos-syscall's directory reader.)
    let stream = unsafe { libc::fdopendir(directory.as_raw_fd()) };
    let stream = NonNull::new(stream).ok_or_else(io::Error::last_os_error)?;
    // The stream holds the descriptor now, and closes it with itself.
    _ = directory.into_raw_fd();
    Ok(stream)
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
    // SAFETY: `fd` is a descriptor its caller holds open for the call (`FromRawFd`), never -1;
    // a borrowed file never closes it, which stays its owner's. (Waits on 00-shellcalls2's
    // `dup_number`, M2.)
    let file = unsafe { BorrowedFdFile::from_raw_fd(fd) };
    file.metadata()
}

/// Wide character version of `access()`: whether `file_name` may be used as `mode` asks, by the
/// process's real user and group; [`Access::empty`] asks whether the file is there.
///
/// # Errors
///
/// The `errno` of `access`: the access is refused, or the file is not there.
pub fn waccess(file_name: &wstr, mode: Access) -> Result<(), Errno> {
    accessat(
        CWD,
        wcs2osstring(file_name).as_os_str(),
        mode,
        AtFlags::empty(),
    )
}

/// Wide character version of `unlink()`: remove the file `file_name`.
///
/// # Errors
///
/// The error of `unlink`, as [`fs::remove_file`] returns it.
pub fn wunlink(file_name: &wstr) -> Result<(), io::Error> {
    fs::remove_file(wcs2osstring(file_name))
}

/// The C library's description of `error`, as `strerror(3)` words it: English, since the Shell
/// never sets the C library's locale, which stays the C locale whatever the locale variables
/// say (D-20261227-1936-3; CONTRIBUTING §3, no `setlocale(3)` anywhere). It is the standard
/// library's text of the error without the number it adds.
#[must_use]
pub fn errno_text(error: Errno) -> String {
    os_error_text(&io::Error::from(error))
}

/// `error` said whole: its text, an error number's as [`errno_text`] words it, then the text of
/// each cause under it, each after `: ` (CONTRIBUTING §5d rule 39).
#[must_use]
pub fn said_whole(error: &io::Error) -> String {
    let mut text = os_error_text(error);
    let mut under = std::error::Error::source(error);
    while let Some(cause) = under {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        under = cause.source();
    }
    text
}

/// The C library's description of the error number `error` holds, as [`errno_text`] says it;
/// the standard library's whole text of an error that holds none.
fn os_error_text(error: &io::Error) -> String {
    let said = error.to_string();
    match error.raw_os_error() {
        Some(number) => said
            .strip_suffix(&format!(" (os error {number})"))
            .map_or_else(|| said.clone(), str::to_owned),
        None => said,
    }
}

/// Write `context: <the error's text>` to standard error, as `perror(3)` does, for an error a
/// system call answered.
pub fn perror(context: &str, error: Errno) {
    eprintf!("%s: %s\n", context, errno_text(error));
}

/// [`perror`] for an error a call through `nix` returned, in the same text; it goes with the last
/// caller that calls through `nix`.
pub fn perror_nix(context: &str, error: nix::errno::Errno) {
    eprintf!("%s: %s\n", context, os_error_text(&io::Error::from(error)));
}

/// Write `context: <the error's text>` to standard error, as `perror(3)` does, for an error of
/// the standard library.
pub fn perror_io(context: &str, error: &io::Error) {
    eprintf!("%s: %s\n", context, os_error_text(error));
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

/// Whether a write that failed with `error` is made again: where a signal interrupted it that is
/// not one of SIGHUP, SIGINT and SIGTERM since `signal_checker` last looked. Some of our builtins
/// emit multiple screens worth of data sent to a pager (the primary example being the `history`
/// builtin) and receiving SIGINT should be considered normal and non-exceptional (user request to
/// abort via Ctrl-C), meaning we shouldn't print an error; nor for a reader that went
/// (`EPIPE`). Any other error is printed. A write not made again flags the entire output stream
/// as errored, causing us to both return false and skip any future writes, since no callers
/// check the result of `append()` (it was always a void function before).
fn write_goes_on(error: &io::Error, signal_checker: &mut SigChecker) -> bool {
    match error.kind() {
        io::ErrorKind::Interrupted => !signal_checker.check(),
        io::ErrorKind::BrokenPipe => false,
        _ => {
            eprintf!("%s: %s\n", "write", os_error_text(error));
            false
        }
    }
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
            if fd < 0 {
                // A negative number names no descriptor, whatever a caller was handed (the log's
                // place, or a `fprintf!`'s): the write is refused as `write(2)` refuses it.
                return write_goes_on(&io::Error::from(Errno::BADF), signal_checker);
            }
            // SAFETY: `fd` is no negative number (above), and each caller holds it open while it
            // writes: an output stream's descriptor, the log's, or the one a `fprintf!` names,
            // each a standard stream or a file its owner keeps open; a borrowed file never closes
            // it. Made only where there are bytes to write, as fish wrote nothing to an empty
            // write's descriptor. (Waits on 00-shellcalls2's `dup_number`, M2.)
            let file = unsafe { BorrowedFdFile::from_raw_fd(fd) };
            let mut writer: &fs::File = &file;
            let amount = match io::Write::write(&mut writer, bytes) {
                Ok(amount) => amount,
                Err(error) if write_goes_on(&error, signal_checker) => continue,
                Err(_) => return false,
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
        // Accumulate more: a chunk is one character's bytes, at most four, which the buffer,
        // flushed, always has room for.
        accumulated[accumulated_length..(accumulated_length + chunk.len())].copy_from_slice(chunk);
        accumulated_length += chunk.len();
        true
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
    // The distance of two addresses within one slice, in its elements: the subtraction cannot
    // underflow, as the assertion above holds the cursor at or after the base.
    (cursor_range.start.addr() - base_range.start.addr()) / size_of::<char>()
}

#[cfg(test)]
mod tests {
    use std::{
        fs::OpenOptions,
        io::{Read as _, Seek as _},
        os::{fd::AsRawFd as _, unix::fs::OpenOptionsExt as _},
    };

    use atomos_aosh_widestring::bytes2wcstring;
    use atomos_syscall_process::Errno;
    use rand::RngExt as _;

    use super::{
        errno_text, normalise_path, os_error_text, said_whole, unescape_bytes_and_write_to_fd,
        wbasename, wdirname, wreadlink, wrealpath, write_goes_on, wstr_offset_in,
    };
    use crate::signal::SigChecker;
    use crate::{prelude::*, tests::prelude::*};

    /// Verifies: REQ-SHELL-475. Technique: partition (the error a failed system call left; an
    /// error of no system call). Oracle: specification (POSIX `perror(3)`: the C library's
    /// message for the `errno` the failed call left, `ENOENT` here, without the standard
    /// library's " (os error N)"), the text [`super::perror_io`] writes after the call's name.
    #[test]
    fn the_error_a_failed_call_left_is_said_in_the_c_library_s_words() {
        assert!(std::fs::File::open("/nonexistent/aosh-perror").is_err());
        assert_eq!(
            os_error_text(&std::io::Error::last_os_error()),
            "No such file or directory"
        );
        assert_eq!(os_error_text(&std::io::Error::other("refused")), "refused");
    }

    /// `cd`'s join of a path onto the working directory (fish-shell issue 5341).
    mod normalise_for_cd {
        use atomos_aosh_widestring::L;

        use super::super::path_normalise_for_cd;

        /// Verifies: REQ-SHELL-212. Technique: partition (one form of a path joined onto the
        /// working directory). Oracle: specification (`cd`'s logical path, fish-shell issue 5341).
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

        /// Verifies: REQ-SHELL-212. Technique: partition (one form of a path joined onto the
        /// working directory). Oracle: specification (`cd`'s logical path, fish-shell issue 5341).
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

        /// Verifies: REQ-SHELL-212. Technique: partition (one form of a path joined onto the
        /// working directory). Oracle: specification (`cd`'s logical path, fish-shell issue 5341).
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

        /// Verifies: REQ-SHELL-212. Technique: partition (one form of a path joined onto the
        /// working directory). Oracle: specification (`cd`'s logical path, fish-shell issue 5341).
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

        /// Verifies: REQ-SHELL-212. Technique: partition (one form of a path joined onto the
        /// working directory). Oracle: specification (`cd`'s logical path, fish-shell issue 5341).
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

        /// Verifies: REQ-SHELL-212. Technique: partition (one form of a path joined onto the
        /// working directory). Oracle: specification (`cd`'s logical path, fish-shell issue 5341).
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

        /// Verifies: REQ-SHELL-212. Technique: partition (one form of a path joined onto the
        /// working directory). Oracle: specification (`cd`'s logical path, fish-shell issue 5341).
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

        /// Verifies: REQ-SHELL-212. Technique: partition (one form of a path joined onto the
        /// working directory). Oracle: specification (`cd`'s logical path, fish-shell issue 5341).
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

        /// Verifies: REQ-SHELL-212. Technique: partition (one form of a path joined onto the
        /// working directory). Oracle: specification (`cd`'s logical path, fish-shell issue 5341).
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

        /// Verifies: REQ-SHELL-212. Technique: partition (one form of a path joined onto the
        /// working directory). Oracle: specification (`cd`'s logical path, fish-shell issue 5341).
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

    /// Verifies: REQ-SHELL-212. Technique: partition (runs of slashes, `.` and `..` components).
    /// Oracle: specification (the logical path `cd` keeps).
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

    /// Verifies: REQ-SHELL-165. Technique: partition (the Open Group's examples and their edge
    /// cases). Oracle: specification (POSIX.1-2024 XCU `dirname` and `basename`).
    #[test]
    fn dirname_and_basename_follow_the_open_group_recipes() {
        const PATH_MAX: usize = libc::PATH_MAX as usize;

        // path, dir, base
        struct Case(&'static wstr, &'static wstr, &'static wstr);
        let cases: &[Case] = &[
            Case(L!(""), L!("."), L!(".")),
            Case(L!("//"), L!("//"), L!("/")),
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

    /// Verifies: REQ-SHELL-463. Technique: random (bytes of each length up to two buffers). Oracle:
    /// specification (every byte written, in order).
    #[test]
    fn random_bytes_reach_the_descriptor_unchanged() {
        let _serial = serial();
        test_init();
        let temp_file = crate::tests::prelude::ScratchFile::new();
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

    /// An error of the test's own with a cause under it, or none.
    #[derive(Debug)]
    struct Layer(&'static str, Option<Box<Layer>>);

    impl std::fmt::Display for Layer {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str(self.0)
        }
    }

    impl std::error::Error for Layer {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            self.1
                .as_deref()
                .map(|cause| cause as &(dyn std::error::Error + 'static))
        }
    }

    /// Verifies: REQ-SHELL-466. Technique: partition (an error number, an error number held by
    /// the standard library's error, an error of words with causes under it). Oracle:
    /// specification (the C locale's `strerror` texts, POSIX.1-2024 XSH `open`; each cause after
    /// `: `, CONTRIBUTING §5d rule 39).
    #[test]
    fn an_error_is_said_in_the_c_locale_s_english_with_every_cause() {
        assert_eq!(errno_text(Errno::ISDIR), "Is a directory");
        assert_eq!(
            said_whole(&std::io::Error::from(Errno::NOENT)),
            "No such file or directory"
        );
        let layered = Layer(
            "outer",
            Some(Box::new(Layer(
                "middle",
                Some(Box::new(Layer("inner", None))),
            ))),
        );
        assert_eq!(
            said_whole(&std::io::Error::other(layered)),
            "outer: middle: inner"
        );
    }

    /// Verifies: REQ-SHELL-466. Technique: partition (a descriptor not open for writing, a
    /// negative number, which names no descriptor, a pipe whose reader is gone). Oracle:
    /// specification (no byte counted where the write fails, POSIX.1-2024 XSH `write`: `EBADF`,
    /// `EPIPE`).
    #[test]
    fn a_failed_write_counts_nothing() {
        let _serial = serial();
        test_init();
        let read_only = std::fs::File::open("/dev/null").expect("the null device");
        assert_eq!(
            unescape_bytes_and_write_to_fd(L!("x"), read_only.as_raw_fd()),
            None
        );
        for no_descriptor in [-1, -2] {
            assert_eq!(unescape_bytes_and_write_to_fd(L!("x"), no_descriptor), None);
        }
        let (reader, writer) = std::io::pipe().expect("a pipe");
        drop(reader);
        assert_eq!(
            unescape_bytes_and_write_to_fd(L!("x"), writer.as_raw_fd()),
            None
        );
    }

    /// Verifies: REQ-SHELL-463. Technique: boundary (a subslice at the start, inside and at the
    /// end). Oracle: specification (the distance in characters).
    #[test]
    fn a_subslice_s_offset_is_its_distance_from_the_base() {
        let base = L!("hello world");
        assert_eq!(wstr_offset_in(&base[6..], base), 6);
        assert_eq!(wstr_offset_in(&base[0..], base), 0);
        assert_eq!(wstr_offset_in(&base[6..], &base[6..]), 0);
        assert_eq!(wstr_offset_in(&base[base.len()..], base), base.len());
    }

    /// Verifies: REQ-SHELL-463. Technique: partition (an interruption, a reader gone, another
    /// failure; text wider than the buffer, written as it fills). Oracle: specification (an
    /// interrupted write made again unless a cancelling signal came; no word for a reader gone;
    /// the other failure said; every byte written).
    #[test]
    fn a_write_goes_on_after_an_interruption_alone_and_writes_a_wide_chunk_whole() {
        let _serial = serial();
        test_init();
        let mut signal_checker = SigChecker::new_sighupintterm();
        let interrupted = std::io::Error::from(std::io::ErrorKind::Interrupted);
        assert!(write_goes_on(&interrupted, &mut signal_checker));
        let gone = std::io::Error::from(Errno::PIPE);
        assert!(!write_goes_on(&gone, &mut signal_checker));
        let refused = std::io::Error::from(Errno::NOSPC);
        assert!(!write_goes_on(&refused, &mut signal_checker));

        let temp_file = crate::tests::prelude::ScratchFile::new();
        let wide = "x".repeat(1000);
        let amount =
            unescape_bytes_and_write_to_fd(&WString::from_str(&wide), temp_file.file().as_raw_fd());
        assert_eq!(amount, Some(1000));
        let contents = std::fs::read_to_string(temp_file.path()).expect("the file is read");
        assert_eq!(contents, wide);
    }

    /// Verifies: REQ-SHELL-212. Technique: partition (a link, a plain file, nothing; a missing
    /// name with no directory part, one under the root reached by `..`, an empty path). Oracle:
    /// specification (POSIX.1-2024 XSH `readlink`: `EINVAL` for no link, said; `realpath` of
    /// the directory part, the last component kept as written).
    #[test]
    fn a_link_is_read_and_a_missing_last_component_is_kept_as_written() {
        let _serial = serial();
        test_init();
        let directory = crate::tests::prelude::scratch_directory();
        let plain = directory.path().join("plain");
        std::fs::write(&plain, "plain").expect("a plain file");
        let link = directory.path().join("link");
        std::os::unix::fs::symlink("plain", &link).expect("a link");
        let wide = |path: &std::path::Path| WString::from_str(path.to_str().expect("text"));
        assert_eq!(wreadlink(&wide(&link)), Some(WString::from_str("plain")));
        assert_eq!(wreadlink(&wide(&plain)), None);
        assert_eq!(wreadlink(&wide(&directory.path().join("missing"))), None);

        let here = std::env::current_dir().expect("the working directory");
        let missing = wrealpath(L!("no-such-entry-of-aosh")).expect("kept as written");
        assert_eq!(missing, wide(&here.join("no-such-entry-of-aosh")));
        let under_root = wrealpath(L!("/../no-such-entry-of-aosh")).expect("kept as written");
        assert_eq!(under_root, L!("/no-such-entry-of-aosh"));
        assert_eq!(
            wrealpath(L!("")).map_err(|error| error.kind()),
            Err(std::io::ErrorKind::InvalidInput)
        );
    }
}
