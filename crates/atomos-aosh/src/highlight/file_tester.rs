// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/highlight/file_tester.rs`; macOS's
//! case-insensitive check cut, its names by atomos's rules and its tests split
//! by concern.
//!
//! Whether the tokens of a command line name files, directories and redirection targets that
//! exist and may be used, for highlighting (REQ-SHELL-54). The tests read the file system and so
//! may block: the highlighter runs them on a background thread and shows their answers when
//! they come.

use std::collections::HashSet;

use atomos_aosh_common::{UnescapeFlags, UnescapeStringStyle, unescape_string};
use atomos_aosh_wcstringutil::{string_prefixes_string, string_suffixes_string};
use atomos_aosh_widestring::{
    ANY_CHAR, ANY_STRING, ANY_STRING_RECURSIVE, BRACE_BEGIN, BRACE_END, BRACE_SEP, HOME_DIRECTORY,
    INTERNAL_SEPARATOR, L, PROCESS_EXPAND_SELF, SLICE_BEGIN, SLICE_END, VARIABLE_EXPAND,
    VARIABLE_EXPAND_SINGLE, WExt as _, WString, wstr,
};
use nix::unistd::AccessFlags;

use crate::{
    expand::{ExpandFlags, expand_one, expand_tilde},
    operation_context::OperationContext,
    path::path_apply_working_directory,
    redirection::RedirectionMode,
    threads::assert_is_background_thread,
    wutil::{dir_iter::DirIter, fish_wcstoi, normalise_path, waccess, wbasename, wdirname, wstat},
};

/// How a path is tested.
#[derive(Clone, Copy, Default)]
struct PathFlags {
    /// The path names a directory.
    require_dir: bool,
    /// A leading `~` is the home directory.
    expand_tilde: bool,
    /// The path is normalised before it is resolved, as `cd` does.
    for_cd: bool,
}

/// A test's answer where the token may be used: whether it names an existing file, which the
/// highlighter marks as a valid path.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct IsFile(pub(super) bool);

/// A test's answer where the token may not be used as it stands: an error of the line.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct IsErr;

/// The answer of a test of a token.
type FileTestResult = Result<IsFile, IsErr>;

/// The tester of a line's tokens for files, under the line's working directory and operation.
pub(super) struct FileTester<'src, 'wd, 'opctx> {
    /// The working directory, which relative paths are read against.
    pub(super) working_directory: &'wd wstr,
    /// The operation: its variables and its check for cancellation.
    pub(super) ctx: &'opctx mut OperationContext<'src>,
}

/// Whether a token of `length` characters is longer than a path can be, and so no path to
/// check (fish-shell issue 7837).
fn exceeds_path_max(length: usize) -> bool {
    usize::try_from(libc::PATH_MAX).is_ok_and(|path_max| length > path_max)
}

impl<'src, 'wd, 'opctx> FileTester<'src, 'wd, 'opctx> {
    /// A tester that reads relative paths against `working_directory`, under `ctx`.
    pub(super) fn new(
        working_directory: &'wd wstr,
        ctx: &'opctx mut OperationContext<'src>,
    ) -> Self {
        Self {
            working_directory,
            ctx,
        }
    }

    /// Whether `token`, escaped as a person types it, names an existing file or directory or,
    /// where `prefix`, is the prefix of the name of one; false where the operation is cancelled
    /// or the token holds an expansion.
    pub(super) fn test_path(&self, token: &wstr, prefix: bool) -> bool {
        if exceeds_path_max(token.len()) {
            return false;
        }
        let Some(mut token) = unescape_string(
            token,
            UnescapeStringStyle::Script(UnescapeFlags {
                special: true,
                ..Default::default()
            }),
        ) else {
            return false;
        };
        // The unescaping marks a leading `~` as the home directory; the test expands a `~`.
        if token.char_at(0) == HOME_DIRECTORY {
            token.as_char_slice_mut()[0] = '~';
        }
        is_potential_path(
            &token,
            prefix,
            std::slice::from_ref(&self.working_directory),
            self.ctx,
            PathFlags {
                expand_tilde: true,
                ..Default::default()
            },
        )
    }

    /// Whether `token` names a directory `cd` can enter, through `CDPATH`, or where `is_prefix`
    /// the prefix of one: an error where it does not; a valid answer, but no file, where the
    /// token does not expand without running a command.
    pub(super) fn test_cd_path(&mut self, token: &wstr, is_prefix: bool) -> FileTestResult {
        let mut parameter = token.to_owned();
        if !expand_one(
            &mut parameter,
            ExpandFlags::FAIL_ON_CMDSUBST,
            self.ctx,
            None,
        ) {
            return Ok(IsFile(false));
        }
        if is_potential_cd_path(
            &parameter,
            is_prefix,
            self.working_directory,
            self.ctx,
            PathFlags {
                expand_tilde: true,
                ..Default::default()
            },
        ) {
            Ok(IsFile(true))
        } else {
            Err(IsErr)
        }
    }

    /// Whether `target` may be the target of a redirection of `mode`, and whether it names an
    /// existing file: a descriptor's number or `-`; a readable file that is no directory to
    /// read; to write, a writable file or one its directory lets be made, never one that ends
    /// in `/`, and for `>?` one that does not exist.
    pub(super) fn test_redirection_target(
        &mut self,
        target: &wstr,
        mode: RedirectionMode,
    ) -> FileTestResult {
        if exceeds_path_max(target.len()) {
            return Err(IsErr);
        }
        let mut target = target.to_owned();
        if !expand_one(&mut target, ExpandFlags::FAIL_ON_CMDSUBST, self.ctx, None) {
            return Err(IsErr);
        }
        let target_path = path_apply_working_directory(&target, self.working_directory);
        match mode {
            RedirectionMode::Fd => {
                if target == "-" || fish_wcstoi(&target).is_ok_and(|fd| fd >= 0) {
                    Ok(IsFile(false))
                } else {
                    Err(IsErr)
                }
            }
            // A `<?` target that cannot be read is an error here too, though the redirection
            // runs (from /dev/null).
            RedirectionMode::Input | RedirectionMode::TryInput => {
                if waccess(&target_path, AccessFlags::R_OK).is_ok()
                    && wstat(&target_path).is_ok_and(|metadata| !metadata.file_type().is_dir())
                {
                    Ok(IsFile(true))
                } else {
                    Err(IsErr)
                }
            }
            RedirectionMode::Overwrite | RedirectionMode::Append | RedirectionMode::NoClob => {
                if string_suffixes_string(L!("/"), &target) {
                    return Err(IsErr);
                }
                let (file_exists, file_is_writable) = writability(&target_path);
                if !file_is_writable || (mode == RedirectionMode::NoClob && file_exists) {
                    return Err(IsErr);
                }
                Ok(IsFile(file_exists))
            }
        }
    }
}

/// Whether the file `path` exists, and whether it may be written: an existing file that is no
/// directory where it allows writing, a missing one where its directory allows writing, and
/// none that cannot be examined for another reason (a directory in its path that is a file).
fn writability(path: &wstr) -> (bool, bool) {
    match wstat(path) {
        Ok(metadata) => (
            true,
            !metadata.file_type().is_dir() && waccess(path, AccessFlags::W_OK).is_ok(),
        ),
        Err(error) if error.raw_os_error() == Some(libc::ENOENT) => {
            // A parent that ends in `/` is refused where it is no directory.
            let mut parent = wdirname(path).to_owned();
            if !string_suffixes_string(L!("/"), &parent) {
                parent.push('/');
            }
            (false, waccess(&parent, AccessFlags::W_OK).is_ok())
        }
        Err(_) => (false, false),
    }
}

/// Whether `potential_path_fragment`, unescaped, names an existing file or directory below one
/// of `directories` (the working directory, or `CDPATH`'s) or, `at_cursor`, is the prefix of
/// the name of one -- of a directory alone where `flags` require one. A fragment with an
/// expansion left in it names nothing that can be known; false where the operation is
/// cancelled. This reads the file system.
fn is_potential_path(
    potential_path_fragment: &wstr,
    at_cursor: bool,
    directories: &[&wstr],
    ctx: &OperationContext<'_>,
    flags: PathFlags,
) -> bool {
    assert_is_background_thread();
    if ctx.check_cancel() {
        return false;
    }

    let mut path_fragment = potential_path_fragment.to_owned();
    if flags.expand_tilde {
        expand_tilde(&mut path_fragment, ctx.vars());
    }
    for character in path_fragment.as_char_slice_mut() {
        match *character {
            PROCESS_EXPAND_SELF
            | VARIABLE_EXPAND
            | VARIABLE_EXPAND_SINGLE
            | BRACE_BEGIN
            | BRACE_END
            | BRACE_SEP
            | ANY_CHAR
            | ANY_STRING
            | ANY_STRING_RECURSIVE => return false,
            SLICE_BEGIN => *character = '[',
            SLICE_END => *character = ']',
            _ => {}
        }
    }
    path_fragment.retain(|character| character != INTERNAL_SEPARATOR);
    if path_fragment.is_empty() {
        return false;
    }

    // An absolute path is the same under every directory of CDPATH: it is tested once.
    let mut checked_paths = HashSet::new();
    for working_directory in directories {
        if ctx.check_cancel() {
            return false;
        }
        let mut path = path_apply_working_directory(&path_fragment, working_directory);
        let must_be_full_dir = path.chars().next_back() == Some('/');
        if flags.for_cd {
            path = normalise_path(&path, true);
        }
        if !checked_paths.insert(path.clone()) {
            continue;
        }
        // A path that ends in `/`, or one away from the cursor, is being typed no more: it is
        // tested whole. One at the cursor is the prefix of a name in its directory.
        let found = if must_be_full_dir || !at_cursor {
            wstat(&path).is_ok_and(|metadata| !at_cursor || metadata.file_type().is_dir())
        } else {
            prefixes_an_entry(&path, flags.require_dir, ctx)
        };
        if found {
            return true;
        }
    }
    false
}

/// Whether the last component of `path` is the prefix of an entry of the directory before it
/// -- of a directory where `require_dir` -- or `path` is the root written with slashes alone.
fn prefixes_an_entry(path: &wstr, require_dir: bool, ctx: &OperationContext<'_>) -> bool {
    let directory = wdirname(path);
    let fragment = wbasename(path);
    if directory == "/" && fragment == "/" {
        return true;
    }
    let Ok(mut entries) = DirIter::new(directory) else {
        return false;
    };
    while let Some(entry) = entries.next() {
        let Ok(entry) = entry else { continue };
        if ctx.check_cancel() {
            return false;
        }
        if (!require_dir || entry.is_dir()) && string_prefixes_string(fragment, entry.name()) {
            return true;
        }
    }
    false
}

/// Whether the unescaped `path` names a directory `cd` can enter, or at the cursor the prefix of
/// one: below the working directory alone where it begins with `./`, else below each directory
/// of `CDPATH` (an empty one the working directory) and the working directory.
fn is_potential_cd_path(
    path: &wstr,
    at_cursor: bool,
    working_directory: &wstr,
    ctx: &OperationContext<'_>,
    flags: PathFlags,
) -> bool {
    let flags = PathFlags {
        require_dir: true,
        for_cd: true,
        ..flags
    };
    if string_prefixes_string(L!("./"), path) {
        return is_potential_path(path, at_cursor, &[working_directory], ctx, flags);
    }

    let mut directories: Vec<WString> = vec![];
    let mut have_working_directory = false;
    if let Some(cdpath) = ctx.vars().get_unless_empty(L!("CDPATH")) {
        for directory in cdpath.as_list() {
            let directory = if directory.is_empty() {
                L!(".")
            } else {
                directory.as_utfstr()
            };
            have_working_directory |= directory == L!(".");
            directories.push(path_apply_working_directory(directory, working_directory));
        }
    }
    if !have_working_directory {
        directories.push(path_apply_working_directory(L!("."), working_directory));
    }
    let directories: Vec<&wstr> = directories.iter().map(WString::as_utfstr).collect();
    is_potential_path(path, at_cursor, &directories, ctx, flags)
}

#[cfg(test)]
mod tests {
    use std::fs::{self, File, Permissions, create_dir_all};
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::PathBuf;

    use atomos_aosh_widestring::osstr2wcstring;
    use atomos_syscall_process::temporary::TemporaryDirectory;

    use super::{FileTester, IsErr, IsFile, PathFlags, is_potential_path};
    use crate::env::{EnvMode, EnvStack, EnvVar, EnvVarFlags, Environment};
    use crate::operation_context::{EXPANSION_LIMIT_DEFAULT, OperationContext};
    use crate::prelude::*;
    use crate::redirection::RedirectionMode;
    use crate::tests::prelude::*;

    /// A directory of its own for a test, removed when it ends.
    fn temp_dir() -> TemporaryDirectory {
        crate::tests::prelude::scratch_directory()
    }

    /// The path of `name` in `tempdir`.
    fn filepath(tempdir: &TemporaryDirectory, name: &str) -> PathBuf {
        tempdir.path().join(name)
    }

    /// A temporary directory holding the file `file.txt` and the directory `somedir`, as its
    /// text.
    fn directory_with_file_and_subdirectory() -> (TemporaryDirectory, WString) {
        let tempdir = temp_dir();
        File::create(filepath(&tempdir, "file.txt")).unwrap();
        File::create(filepath(&tempdir, "x[1]")).unwrap();
        create_dir_all(filepath(&tempdir, "somedir")).unwrap();
        let working_directory = osstr2wcstring(tempdir.path());
        (tempdir, working_directory)
    }

    /// Verifies: REQ-SHELL-54. Technique: partition. Oracle: specification.
    #[test]
    fn a_path_is_valid_where_it_or_at_the_cursor_its_prefix_exists() {
        test_init();
        let (_tempdir, working_directory) = directory_with_file_and_subdirectory();
        let ctx = &mut OperationContext::empty();
        let tester = FileTester::new(&working_directory, ctx);
        for (token, prefix, expected) in [
            ("file.txt", false, true),
            ("file.txt", true, true),
            ("fi", false, false),
            ("fi", true, true),
            ("file.txt-more", false, false),
            ("file.txt-more", true, false),
            ("ffiledfk.txt", false, false),
            ("ffiledfk.txt", true, false),
            // Directories are files too.
            ("somedir", false, true),
            ("somedir", true, true),
            ("some", false, false),
            ("some", true, true),
            // Brackets are a file name's characters.
            ("x[1]", false, true),
            // A token of nothing names nothing, an expansion nothing known.
            ("\"\"", false, false),
            ("{file,some}.txt", false, false),
            // A token longer than a path can be is none (fish-shell issue 7837).
            (&"x".repeat(5000), false, false),
            // A token that does not unescape is none.
            ("\\U110000", false, false),
        ] {
            assert_eq!(
                tester.test_path(&WString::from_str(token), prefix),
                expected,
                "{token}, prefix {prefix}"
            );
        }
    }

    /// Verifies: REQ-SHELL-54. Technique: partition. Oracle: specification.
    #[test]
    fn a_cd_path_that_names_no_directory_is_an_error() {
        test_init();
        let (_tempdir, working_directory) = directory_with_file_and_subdirectory();
        let ctx = &mut OperationContext::empty();
        let mut tester = FileTester::new(&working_directory, ctx);
        for (token, prefix, expected) in [
            ("somedir", false, Ok(IsFile(true))),
            ("somedir", true, Ok(IsFile(true))),
            ("some", false, Err(IsErr)),
            ("some", true, Ok(IsFile(true))),
            ("notdir", false, Err(IsErr)),
            ("notdir", true, Err(IsErr)),
            ("./somedir", false, Ok(IsFile(true))),
            ("./notdir", false, Err(IsErr)),
            // A token that expands only by running a command is no error.
            ("(echo somedir)", false, Ok(IsFile(false))),
        ] {
            assert_eq!(
                tester.test_cd_path(&WString::from_str(token), prefix),
                expected,
                "{token}, prefix {prefix}"
            );
        }
    }

    /// Verifies: REQ-SHELL-54. Technique: partition. Oracle: specification.
    #[test]
    fn an_input_redirection_needs_a_readable_file() {
        test_init();
        let (tempdir, working_directory) = directory_with_file_and_subdirectory();
        let file_path = filepath(&tempdir, "file.txt");
        let ctx = &mut OperationContext::empty();
        let mut tester = FileTester::new(&working_directory, ctx);
        for mode in [RedirectionMode::Input, RedirectionMode::TryInput] {
            for (target, expected) in [
                ("file.txt", Ok(IsFile(true))),
                ("notfile.txt", Err(IsErr)),
                ("bogus_path/file.txt", Err(IsErr)),
                ("somedir", Err(IsErr)),
            ] {
                assert_eq!(
                    tester.test_redirection_target(&WString::from_str(target), mode),
                    expected,
                    "{target}, {mode:?}"
                );
            }
        }
        fs::set_permissions(&file_path, Permissions::from_mode(0o200)).unwrap();
        assert_eq!(
            tester.test_redirection_target(L!("file.txt"), RedirectionMode::Input),
            Err(IsErr)
        );
        // A target longer than a path can be, or one that expands only by running a command.
        let overlong = WString::from_str(&"x".repeat(5000));
        for target in [overlong.as_utfstr(), L!("(echo file.txt)")] {
            assert_eq!(
                tester.test_redirection_target(target, RedirectionMode::Input),
                Err(IsErr)
            );
        }
    }

    /// Verifies: REQ-SHELL-54. Technique: partition. Oracle: specification.
    #[test]
    fn an_output_redirection_needs_a_writable_file_or_directory() {
        test_init();
        let (tempdir, working_directory) = directory_with_file_and_subdirectory();
        let file_path = filepath(&tempdir, "file.txt");
        let dir_path = filepath(&tempdir, "somedir");
        let ctx = &mut OperationContext::empty();
        let mut tester = FileTester::new(&working_directory, ctx);
        let root_is_writable = nix::unistd::access("/", nix::unistd::AccessFlags::W_OK).is_ok();
        for (target, mode, expected) in [
            ("file.txt", RedirectionMode::Overwrite, Ok(IsFile(true))),
            ("file.txt", RedirectionMode::Append, Ok(IsFile(true))),
            ("newfile.txt", RedirectionMode::Overwrite, Ok(IsFile(false))),
            // `>?` refuses an existing file.
            ("file.txt", RedirectionMode::NoClob, Err(IsErr)),
            ("unique.txt", RedirectionMode::NoClob, Ok(IsFile(false))),
            // A directory in the path that is a file.
            ("file.txt/new", RedirectionMode::Overwrite, Err(IsErr)),
            // A new file in the root, which the kernel lets this process write or not.
            (
                "/definitely_not_a_file",
                RedirectionMode::Overwrite,
                [Err(IsErr), Ok(IsFile(false))][usize::from(root_is_writable)],
            ),
        ] {
            assert_eq!(
                tester.test_redirection_target(&WString::from_str(target), mode),
                expected,
                "{target}, {mode:?}"
            );
        }

        let write_modes = [
            RedirectionMode::Overwrite,
            RedirectionMode::Append,
            RedirectionMode::NoClob,
        ];
        for mode in write_modes {
            assert_eq!(
                tester.test_redirection_target(L!("somedir"), mode),
                Err(IsErr),
                "a directory, {mode:?}"
            );
            assert_eq!(
                tester.test_redirection_target(L!("somedir/"), mode),
                Err(IsErr),
                "a path ending in a slash, {mode:?}"
            );
        }
        fs::set_permissions(&file_path, Permissions::from_mode(0o400)).unwrap();
        for mode in write_modes {
            assert_eq!(
                tester.test_redirection_target(L!("file.txt"), mode),
                Err(IsErr),
                "a read-only file, {mode:?}"
            );
        }
        fs::set_permissions(&dir_path, Permissions::from_mode(0o500)).unwrap();
        for mode in write_modes {
            assert_eq!(
                tester.test_redirection_target(L!("somedir/newfile.txt"), mode),
                Err(IsErr),
                "a new file in a read-only directory, {mode:?}"
            );
        }
        fs::set_permissions(&dir_path, Permissions::from_mode(0o700)).unwrap();
    }

    /// Verifies: REQ-SHELL-54. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_descriptor_redirection_needs_a_decimal_number() {
        test_init();
        let ctx = &mut OperationContext::empty();
        let mut tester = FileTester::new(L!("/"), ctx);
        // Decimal, despite a leading 0.
        for target in ["-", "0", "1", "2", "3", "500", "000", "01", "07"] {
            assert_eq!(
                tester.test_redirection_target(&WString::from_str(target), RedirectionMode::Fd),
                Ok(IsFile(false)),
                "{target}"
            );
        }
        for target in [
            "0x2",
            "0x3F",
            "0F",
            "-1",
            "-0009",
            "--",
            "derp",
            "123boo",
            "18446744073709551616",
        ] {
            assert_eq!(
                tester.test_redirection_target(&WString::from_str(target), RedirectionMode::Fd),
                Err(IsErr),
                "{target}"
            );
        }
    }

    /// Verifies: REQ-SHELL-54. Technique: partition. Oracle: specification.
    #[test]
    fn a_potential_path_is_found_under_any_directory_given() {
        let _serial = serial();
        test_init();
        fs::create_dir_all("test/is_potential_path_test/alpha/").unwrap();
        fs::create_dir_all("test/is_potential_path_test/beta/").unwrap();
        fs::write("test/is_potential_path_test/aardvark", []).unwrap();
        fs::write("test/is_potential_path_test/gamma", []).unwrap();

        let directories = [L!("."), L!("test/is_potential_path_test/")];
        let vars = EnvStack::new();
        let ctx = OperationContext::background(&vars, EXPANSION_LIMIT_DEFAULT);
        let any = PathFlags::default();
        let directory = PathFlags {
            require_dir: true,
            ..Default::default()
        };
        let for_cd = PathFlags {
            require_dir: true,
            for_cd: true,
            ..Default::default()
        };
        for (fragment, at_cursor, flags, expected) in [
            ("al", true, directory, true),
            ("alpha/", true, directory, true),
            ("aard", true, any, true),
            ("aard", false, any, false),
            ("alp/", true, for_cd, false),
            ("balpha/", true, directory, false),
            ("aard", true, directory, false),
            ("aarde", true, directory, false),
            ("aarde", true, any, false),
            ("test/is_potential_path_test/aardvark", true, any, true),
            ("test/is_potential_path_test/al", true, directory, true),
            ("test/is_potential_path_test/aardv", true, any, true),
            (
                "test/is_potential_path_test/aardvark",
                true,
                directory,
                false,
            ),
            ("test/is_potential_path_test/al/", true, any, false),
            ("test/is_potential_path_test/ar", true, any, false),
            ("/usr", true, directory, true),
        ] {
            assert_eq!(
                is_potential_path(
                    &WString::from_str(fragment),
                    at_cursor,
                    &directories,
                    &ctx,
                    flags
                ),
                expected,
                "{fragment}, at the cursor {at_cursor}"
            );
        }
    }

    /// Verifies: REQ-SHELL-54. Technique: partition. Oracle: specification.
    #[test]
    fn a_cd_path_is_found_under_each_directory_of_cdpath() {
        test_init();
        let (tempdir, working_directory) = directory_with_file_and_subdirectory();
        create_dir_all(filepath(&tempdir, "somedir/inner")).unwrap();
        // An empty entry is the working directory; the working directory is searched after
        // CDPATH's entries in any case.
        for (cdpath, token, expected) in [
            (["", "/definitely/not/a/dir"], "somedir", Ok(IsFile(true))),
            (["", "/definitely/not/a/dir"], "inner", Err(IsErr)),
            (
                ["somedir", "/definitely/not/a/dir"],
                "somedir",
                Ok(IsFile(true)),
            ),
            (
                ["somedir", "/definitely/not/a/dir"],
                "inner",
                Ok(IsFile(true)),
            ),
        ] {
            let vars = Cdpath(cdpath.iter().copied().map(WString::from_str).collect());
            assert_eq!(vars.get_names(EnvMode::default()), [L!("CDPATH")]);
            let ctx = &mut OperationContext::background(&vars, EXPANSION_LIMIT_DEFAULT);
            let mut tester = FileTester::new(&working_directory, ctx);
            assert_eq!(
                tester.test_cd_path(&WString::from_str(token), false),
                expected,
                "{token} under CDPATH {cdpath:?}"
            );
        }
    }

    /// An environment of the one variable `CDPATH`, its list as given.
    struct Cdpath(Vec<WString>);

    impl Environment for Cdpath {
        fn getf(&self, name: &wstr, _mode: EnvMode) -> Option<EnvVar> {
            (name == "CDPATH").then(|| EnvVar::new_vec(self.0.clone(), EnvVarFlags::default()))
        }

        fn get_names(&self, _flags: EnvMode) -> Vec<WString> {
            vec![L!("CDPATH").to_owned()]
        }
    }

    /// Verifies: REQ-SHELL-54. Technique: boundary. Oracle: specification.
    #[test]
    fn the_root_and_paths_in_no_directory_are_judged_as_written() {
        test_init();
        let ctx = OperationContext::empty();
        let for_cd = PathFlags {
            require_dir: true,
            for_cd: true,
            ..Default::default()
        };
        let any = PathFlags::default();
        let directories = [L!("/"), L!("/")];
        for (fragment, at_cursor, flags, expected) in [
            // `/.` is the root once normalised for `cd`.
            ("/.", true, for_cd, true),
            // A prefix in a directory that does not exist.
            ("/definitely/not/a/dir/x", true, any, false),
            // Tested once, though two directories are given.
            ("/definitely_not_a_file", false, any, false),
        ] {
            assert_eq!(
                is_potential_path(
                    &WString::from_str(fragment),
                    at_cursor,
                    &directories,
                    &ctx,
                    flags
                ),
                expected,
                "{fragment}"
            );
        }
    }

    /// Verifies: REQ-SHELL-54. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_cancelled_path_test_finds_nothing_at_each_of_its_checks() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        test_init();
        let (tempdir, _) = directory_with_file_and_subdirectory();
        let directory = osstr2wcstring(tempdir.path());
        let vars = EnvStack::new();
        // The checks: before anything, before each directory, before each entry of a
        // directory read for a prefix.
        for cancelled_at in 1..=3 {
            let calls = Arc::new(AtomicUsize::new(0));
            let counted = Arc::clone(&calls);
            let ctx = OperationContext::background_with_cancel_checker(
                &vars,
                Box::new(move || counted.fetch_add(1, Ordering::Relaxed) + 1 >= cancelled_at),
                EXPANSION_LIMIT_DEFAULT,
            );
            assert!(
                !is_potential_path(
                    L!("fi"),
                    true,
                    &[directory.as_utfstr()],
                    &ctx,
                    PathFlags::default()
                ),
                "cancelled at check {cancelled_at}"
            );
            assert!(calls.load(Ordering::Relaxed) >= cancelled_at);
        }
    }
}
