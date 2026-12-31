// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/path.rs`; the message catalogue's look-up and
//! every other platform's code cut, its directories the Shell's own, and its
//! names, errors, documentation and tests by atomos's rules.
//!
//! Directory utilities. This library contains functions for locating configuration directories,
//! for testing if a command with a given name can be found in the PATH, and various other
//! path-related issues.

use std::io::{self, ErrorKind};
use std::os::unix::prelude::*;
use std::path::PathBuf;
use std::sync::LazyLock;

use atomos_aosh_widestring::{HOME_DIRECTORY, wcs2osstring, wcs2zstring};
use atomos_syscall::fs::{Access, FileType};
use atomos_syscall_process::Errno;

use crate::env::{EnvMode, EnvSetMode, EnvStack, Environment, FALLBACK_PATH};
use crate::expand::expand_tilde;
use crate::flog::{flog, flogf};
use crate::prelude::*;
use crate::wutil::{normalise_path, path_normalise_for_cd, waccess, wdirname, wstat};

/// One of the Shell's base directories, as its users need it: its path, and whether it could be
/// made and used.
#[derive(Debug)]
pub struct ValidatedPath<'a> {
    /// The directory's path; empty where neither its XDG variable nor `$HOME` names one.
    pub path: &'a wstr,
    /// Whether the directory exists or was made: false where making it failed.
    pub ok: bool,
}

/// Returns the user configuration directory for fish. If the directory or one of its parents
/// doesn't exist, they are first created.
pub fn path_get_config() -> ValidatedPath<'static> {
    CONFIG_DIRECTORY.validated_path()
}

/// Returns the user data directory for fish. If the directory or one of its parents doesn't exist,
/// they are first created.
///
/// Volatile files presumed to be local to the machine, such as the `fish_history` will be stored in this directory.
pub fn path_get_data() -> ValidatedPath<'static> {
    DATA_DIRECTORY.validated_path()
}

/// Returns the user cache directory for fish. If the directory or one of its parents doesn't exist,
/// they are first created.
///
/// Volatile files presumed to be local to the machine such as all the
/// `generated_completions`, will be stored in this directory.
pub fn path_get_cache() -> ValidatedPath<'static> {
    CACHE_DIRECTORY.validated_path()
}

/// Whether a directory is on a file system of another machine, which [`path_remoteness`] judges
/// by the file system's type; locking is disabled on a remote one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirRemoteness {
    /// directory status is unknown
    Unknown,
    /// directory is known local
    Local,
    /// directory is known remote
    Remote,
}

/// Emit any errors if config directories are missing.
/// Use the given environment stack to ensure this only occurs once.
pub fn path_emit_config_directory_messages(vars: &EnvStack) {
    emit_base_directory_messages(
        &[
            (
                &*DATA_DIRECTORY,
                L!("data"),
                L!("can not save history"),
                L!("XDG_DATA_HOME"),
            ),
            (
                &*CONFIG_DIRECTORY,
                L!("config"),
                L!("can not save universal variables or functions"),
                L!("XDG_CONFIG_HOME"),
            ),
            (
                &*CACHE_DIRECTORY,
                L!("cache"),
                L!("can not save caching data"),
                L!("XDG_CACHE_HOME"),
            ),
        ],
        vars,
    );
}

/// Emits the messages [`path_emit_config_directory_messages`] emits for each of `directories`: a
/// base directory, which one it is, what cannot be done without it and its XDG variable.
fn emit_base_directory_messages(
    directories: &[(&BaseDirectory, &wstr, &wstr, &wstr)],
    vars: &EnvStack,
) {
    for &(base_directory, which_dir, custom_error_message, xdg_var) in directories {
        if let Some(error) = &base_directory.error {
            maybe_issue_path_warning(
                which_dir,
                custom_error_message,
                base_directory.used_xdg,
                xdg_var,
                &base_directory.path,
                error,
                vars,
            );
        }
        if base_directory.remoteness == DirRemoteness::Remote {
            flog!(path, which_dir, "path appears to be on a network volume");
        }
    }
}

/// We separate this from `path_create()` for two reasons. First it's only caused if there is a
/// problem, and thus is not central to the behavior of that function. Second, we only want to issue
/// the message once. If the current shell starts a new fish shell (e.g., by running `fish -c` from
/// a function) we don't want that subshell to issue the same warnings.
fn maybe_issue_path_warning(
    which_dir: &wstr,
    custom_error_message: &wstr,
    using_xdg: bool,
    xdg_var: &wstr,
    path: &wstr,
    error: &std::io::Error,
    vars: &EnvStack,
) {
    let warning_var_name = L!("_FISH_WARNED_").to_owned() + which_dir;
    if vars
        .getf(&warning_var_name, EnvMode::GLOBAL_EXPORTED)
        .is_some()
    {
        return;
    }
    vars.set_one(
        &warning_var_name,
        EnvSetMode::new_at_early_startup(EnvMode::GLOBAL_EXPORTED),
        L!("1").to_owned(),
    );

    flog!(error, custom_error_message);
    if path.is_empty() {
        flog!(
            warning_path,
            sprintf!("Unable to locate the %s directory.", which_dir)
        );
        flog!(
            warning_path,
            sprintf!(
                "Please set the %s or HOME environment variable before starting aosh.",
                xdg_var
            )
        );
    } else {
        let env_var = if using_xdg { xdg_var } else { L!("HOME") };
        flog!(
            warning_path,
            sprintf!(
                "Unable to locate %s directory derived from $%s: '%s'.",
                which_dir,
                env_var,
                path
            )
        );
        flog!(
            warning_path,
            sprintf!("The error was '%s'.", error.to_string())
        );
        flog!(
            warning_path,
            sprintf!(
                "Please set $%s to a directory where you have write access.",
                env_var
            )
        );
    }
    eprintf!("\n");
}

/// Finds the path of an executable named `cmd`, by looking in $PATH taken from `vars`.
/// Returns the path if found, none if not.
pub fn path_get_path(cmd: &wstr, vars: &dyn Environment) -> Option<WString> {
    let result = path_try_get_path(cmd, vars);
    if result.error.is_some() {
        None
    } else {
        Some(result.path)
    }
}

/// What [`path_try_get_path`] found for a command: a path, and why it cannot be run if it cannot.
#[derive(Debug)]
pub struct GetPathResult {
    /// None where the path is an executable file; else why not, as `access()` and `stat()` say
    /// it (`ENOENT` where no candidate exists, `EACCES` where one is no executable file).
    pub error: Option<Errno>,
    /// The executable's path, or the best candidate's where none can be run; empty where no
    /// candidate exists.
    pub path: WString,
}
impl GetPathResult {
    fn new(error: Option<Errno>, path: WString) -> Self {
        Self { error, path }
    }
}

/// Finds the path of an executable named `cmd`, by looking in $PATH taken from `vars`.
/// On success, `error` will be none and the path is returned.
/// On failure, we return the "best path" with `error` set appropriately.
/// For example, if we find a non-executable file, we will return its path and `EACCES`.
/// If no candidate path is found, path will be empty and `error` will be set to `ENOENT`.
/// Possible `error` values are taken from `access()`.
pub fn path_try_get_path(cmd: &wstr, vars: &dyn Environment) -> GetPathResult {
    if let Some(path) = vars.get(L!("PATH")) {
        path_get_path_core(cmd, path.as_list())
    } else {
        path_get_path_core(cmd, &FALLBACK_PATH)
    }
}

fn path_check_executable(path: &wstr) -> Result<(), io::Error> {
    waccess(path, Access::EXEC_OK)?;

    let buff = wstat(path)?;

    if buff.file_type().is_file() {
        Ok(())
    } else {
        Err(ErrorKind::PermissionDenied.into())
    }
}

/// Return all the paths that match the given command.
pub fn path_get_paths(cmd: &wstr, vars: &dyn Environment) -> Vec<WString> {
    flogf!(path, "path_get_paths('%s')", cmd);
    let mut paths = vec![];

    // If the command has a slash, it must be an absolute or relative path and thus we don't bother
    // looking for matching commands in the PATH var.
    if cmd.contains('/') && path_check_executable(cmd).is_ok() {
        paths.push(cmd.to_owned());
        return paths;
    }

    let Some(path_var) = vars.get(L!("PATH")) else {
        return paths;
    };
    for path in path_var.as_list() {
        if path.is_empty() {
            continue;
        }
        let mut path = path.clone();
        append_path_component(&mut path, cmd);
        if path_check_executable(&path).is_ok() {
            paths.push(path);
        }
    }

    paths
}

fn path_get_path_core<S: AsRef<wstr>>(cmd: &wstr, paths: &[S]) -> GetPathResult {
    let noent_res = GetPathResult::new(Some(Errno::NOENT), WString::new());
    // Test if the given path can be executed.
    // Return 0 on success, an errno value on failure.
    let test_path = |path: &wstr| -> Result<(), Errno> {
        waccess(path, Access::EXEC_OK)?;
        let status = atomos_syscall::fs::stat(wcs2zstring(path).as_c_str())?;
        if FileType::from_raw_mode(status.st_mode) == FileType::RegularFile {
            Ok(())
        } else {
            Err(Errno::ACCESS)
        }
    };

    if cmd.is_empty() {
        return noent_res;
    }

    // Commands cannot contain NUL byte.
    if cmd.contains('\0') {
        return noent_res;
    }

    // If the command has a slash, it must be an absolute or relative path and thus we don't bother
    // looking for a matching command.
    if cmd.contains('/') {
        return GetPathResult::new(test_path(cmd).err(), cmd.to_owned());
    }

    let mut best = noent_res;
    for next_path in paths {
        let next_path: &wstr = next_path.as_ref();
        if next_path.is_empty() {
            continue;
        }
        let mut proposed_path = next_path.to_owned();
        append_path_component(&mut proposed_path, cmd);
        match test_path(&proposed_path) {
            Ok(()) => {
                // We found one.
                return GetPathResult::new(None, proposed_path);
            }
            Err(error) => {
                if error != Errno::NOENT && best.error == Some(Errno::NOENT) {
                    // Keep the first *interesting* error and path around.
                    // ENOENT isn't interesting because not having a file is the normal case.
                    // Ignore if the parent directory is already inaccessible.
                    if waccess(wdirname(&proposed_path), Access::EXEC_OK).is_ok() {
                        best = GetPathResult::new(Some(error), proposed_path);
                    }
                }
            }
        }
    }
    best
}

/// Returns the full path of the specified directory, using the CDPATH variable as a list of base
/// directories for relative paths.
///
/// \param dir The name of the directory.
/// \param wd The working directory. The working directory must end with a slash.
/// \param vars The environment variables to use (for the CDPATH variable)
/// Return the command, or none if no path resolves to a directory.
///
/// # Panics
///
/// `wd` does not end with a slash, which every caller's working directory does.
pub fn path_get_cdpath(dir: &wstr, wd: &wstr, vars: &dyn Environment) -> Option<WString> {
    if dir.is_empty() {
        return None;
    }
    assert_eq!(wd.chars().next_back(), Some('/'));
    path_apply_cdpath(dir, wd, vars)
        .into_iter()
        .find(|a_dir| wstat(a_dir).is_ok_and(|metadata| metadata.is_dir()))
}

/// Returns the given directory with all CDPATH components applied.
pub fn path_apply_cdpath(dir: &wstr, wd: &wstr, env_vars: &dyn Environment) -> Vec<WString> {
    let mut paths = vec![];
    if dir.chars().next() == Some('/') {
        // Absolute path.
        paths.push(dir.to_owned());
    } else if dir.starts_with(L!("./"))
        || dir.starts_with(L!("../"))
        || [L!("."), L!("..")].contains(&dir)
    {
        // Path is relative to the working directory.
        paths.push(path_normalise_for_cd(wd, dir));
    } else {
        // Respect CDPATH.
        let mut cdpathsv = vec![];
        if let Some(cdpaths) = env_vars.get(L!("CDPATH")) {
            cdpathsv = cdpaths.as_list().to_vec();
        }
        // Always append $PWD
        cdpathsv.push(L!(".").to_owned());
        for path in cdpathsv {
            let mut abspath = WString::new();
            // We want to return an absolute path (see fish-shell issue 6220)
            if ![Some('/'), Some('~')].contains(&path.chars().next()) {
                abspath = wd.to_owned();

                // Do not add a second slash if `wd` already ends with one
                // (typically, when it's the root directory).
                // This could result in unwanted paths (e.g. `//<path>`, which
                // on Windows, is a remote directory).
                if abspath.chars().next_back() != Some('/') {
                    abspath.push('/');
                }
            }
            abspath.push_utfstr(&path);

            expand_tilde(&mut abspath, env_vars);
            if abspath.is_empty() {
                continue;
            }
            abspath = normalise_path(&abspath, true);

            let mut whole_path = abspath;
            append_path_component(&mut whole_path, dir);
            paths.push(whole_path);
        }
    }
    paths
}

/// Returns the path resolved as an implicit cd command, or none if none. This requires it to
/// start with one of the allowed prefixes (., .., ~) and resolve to a directory.
pub fn path_as_implicit_cd(path: &wstr, wd: &wstr, vars: &dyn Environment) -> Option<WString> {
    let mut exp_path = path.to_owned();
    expand_tilde(&mut exp_path, vars);
    if exp_path.starts_with(L!("/"))
        || exp_path.starts_with(L!("./"))
        || exp_path.starts_with(L!("../"))
        || exp_path.ends_with(L!("/"))
        || exp_path == ".."
    {
        // These paths can be implicit cd, so see if you cd to the path. Note that a single period
        // cannot (that's used for sourcing files anyways).
        return path_get_cdpath(&exp_path, wd, vars);
    }
    None
}

/// Remove double slashes and trailing slashes from a path, e.g. transform foo//bar/ into foo/bar.
/// The string is modified in-place.
pub fn path_make_canonical(path: &mut WString) {
    let chars: &mut [char] = path.as_char_slice_mut();

    // Turn runs of slashes into a single slash.
    let mut written = 0;
    let mut prev_was_slash = false;
    for read in 0..chars.len() {
        let c = chars[read];
        let is_slash = c == '/';
        if prev_was_slash && is_slash {
            continue;
        }
        // This is either the first slash in a run, or not a slash at all.
        chars[written] = c;
        written += 1;
        prev_was_slash = is_slash;
    }
    if written > 1 {
        path.truncate(written - usize::from(prev_was_slash));
    }
}

/// Check if two paths are equivalent, which means to ignore runs of multiple slashes (or trailing
/// slashes).
#[must_use]
pub fn paths_are_equivalent(p1: &wstr, p2: &wstr) -> bool {
    let p1 = p1.as_char_slice();
    let p2 = p2.as_char_slice();

    if p1 == p2 {
        return true;
    }

    // Ignore trailing slashes after the first character.
    let mut len1 = p1.len();
    let mut len2 = p2.len();
    while len1 > 1 && p1[len1 - 1] == '/' {
        len1 -= 1;
    }
    while len2 > 1 && p2[len2 - 1] == '/' {
        len2 -= 1;
    }

    // Start walking
    let mut index1 = 0;
    let mut index2 = 0;
    while index1 < len1 && index2 < len2 {
        let c1 = p1[index1];
        let c2 = p2[index2];

        // If the characters are different, the strings are not equivalent.
        if c1 != c2 {
            break;
        }

        index1 += 1;
        index2 += 1;

        // If the character was a slash, walk forwards until we hit the end of the string, or a
        // non-slash. Note the first condition is invariant within the loop.
        while c1 == '/' && p1.get(index1) == Some(&'/') {
            index1 += 1;
        }
        while c2 == '/' && p2.get(index2) == Some(&'/') {
            index2 += 1;
        }
    }

    // We matched if we consumed all of the characters in both strings.
    index1 == len1 && index2 == len2
}

/// Whether `path` names something that exists, relative to `working_directory` where it is
/// relative; `.` is always valid and `..` wherever the working directory has a parent.
#[must_use]
pub fn path_is_valid(path: &wstr, working_directory: &wstr) -> bool {
    // Some special paths are always valid.
    if path.is_empty() {
        false
    } else if [L!("."), L!("./")].contains(&path) {
        true
    } else if [L!(".."), L!("../")].contains(&path) {
        !working_directory.is_empty() && working_directory != L!("/")
    } else if path.chars().next() != Some('/') {
        // Prepend the working directory. Note that we know path is not empty here.
        let mut tmp = working_directory.to_owned();
        tmp.push_utfstr(path);
        waccess(&tmp, Access::empty()).is_ok()
    } else {
        // Simple check.
        waccess(path, Access::empty()).is_ok()
    }
}

/// Returns whether the two paths refer to the same file.
#[must_use]
pub fn paths_are_same_file(path1: &wstr, path2: &wstr) -> bool {
    if paths_are_equivalent(path1, path2) {
        return true;
    }

    match (wstat(path1), wstat(path2)) {
        (Ok(s1), Ok(s2)) => s1.ino() == s2.ino() && s1.dev() == s2.dev(),
        _ => false,
    }
}

/// If the given path looks like it's relative to the working directory, then prepend that working
/// directory. This operates on unescaped paths only (so a ~ means a literal ~).
#[must_use]
pub fn path_apply_working_directory(path: &wstr, working_directory: &wstr) -> WString {
    if path.is_empty() || working_directory.is_empty() {
        return path.to_owned();
    }

    // We're going to make sure that if we want to prepend the wd, that the string has no leading
    // "/".
    let prepend_wd = path.char_at(0) != '/' && path.char_at(0) != HOME_DIRECTORY;

    if !prepend_wd {
        // No need to prepend the wd, so just return the path we were given.
        return path.to_owned();
    }

    // Remove up to one "./".
    let mut path_component = path.to_owned();
    if path_component.starts_with("./") {
        path_component.replace_range(0..2, L!(""));
    }

    // Removing leading /s.
    while path_component.starts_with("/") {
        path_component.replace_range(0..1, L!(""));
    }

    // Construct and return a new path.
    let mut new_path = working_directory.to_owned();
    append_path_component(&mut new_path, &path_component);
    new_path
}

/// The following type wraps up a user's "base" directories, corresponding (conceptually if not
/// actually) to XDG spec.
struct BaseDirectory {
    /// the path where we attempted to create the directory.
    path: WString,
    /// whether we actually created the directory if it didn't exist
    created: bool,
    /// whether the dir is remote
    remoteness: DirRemoteness,
    /// the error if creating the directory failed, or none on success.
    error: Option<io::Error>,
    /// whether an XDG variable was used in resolving the directory.
    used_xdg: bool,
}

impl BaseDirectory {
    fn validated_path(&self) -> ValidatedPath<'_> {
        ValidatedPath {
            path: &self.path,
            ok: self.error.is_none(),
        }
    }
}

/// Attempt to get a base directory, creating it if necessary. If a variable named `xdg_var` is
/// set, use that directory; otherwise use the path `non_xdg_homepath` rooted in $HOME. Return the
/// result; see the `BaseDirectory` fields.
///
/// Under `cargo test`, contain ourselves to the build directory and do not try to use the actual
/// `$HOME` or `$XDG_*_HOME` directories. This prevents the tests from failing and/or stops the tests
/// polluting the user's actual `$HOME` if a sandbox environment has not been set up.
#[cfg(test)]
fn make_base_directory(_xdg_var: &wstr, _non_xdg_homepath: &wstr) -> BaseDirectory {
    use atomos_aosh_widestring::osstr2wcstring;

    use crate::common::BUILD_DIR;

    let mut build_dir = PathBuf::from(BUILD_DIR);
    build_dir.push("fish-test-home");

    let error = std::fs::create_dir_all(&build_dir).err();

    BaseDirectory {
        path: osstr2wcstring(build_dir),
        created: false,
        remoteness: DirRemoteness::Unknown,
        used_xdg: false,
        error,
    }
}

/// How [`base_directory_made`] came to have its directory.
enum Success {
    /// The directory was there already.
    AlreadyExists,
    /// The directory was made.
    CreatedDirectory,
}

/// Attempt to get a base directory, creating it if necessary. If a variable named `xdg_var` is
/// set, use that directory; otherwise use the path `non_xdg_homepath` rooted in $HOME. Return the
/// result; see the `BaseDirectory` fields.
#[cfg(not(test))]
fn make_base_directory(xdg_var: &wstr, non_xdg_homepath: &wstr) -> BaseDirectory {
    let (path, used_xdg) = base_directory_path(xdg_var, non_xdg_homepath, EnvStack::globals());
    base_directory_made(path, used_xdg)
}

/// Where a base directory is: `aosh` in the directory the variable `xdg_var` of `vars` names,
/// else `non_xdg_homepath` in `$HOME`, else nowhere (an empty path); and whether `xdg_var` named
/// it.
fn base_directory_path(
    xdg_var: &wstr,
    non_xdg_homepath: &wstr,
    vars: &dyn Environment,
) -> (WString, bool) {
    // The vars we fetch must be exported. Allowing them to be universal doesn't make sense and
    // allowing that creates a lock inversion that deadlocks the shell since we're called before
    // uvars are available.
    let mut path = WString::new();
    let used_xdg;
    // A relative path in the XDG variable is invalid and ignored, as the XDG Base Directory
    // Specification says: it would name another directory wherever the Shell is.
    let xdg_dir = vars
        .getf_unless_empty(xdg_var, EnvMode::GLOBAL_EXPORTED)
        .map(|xdg_dir| xdg_dir.as_string())
        .filter(|xdg_dir| xdg_dir.as_char_slice().first() == Some(&'/'));
    if let Some(xdg_dir) = xdg_dir {
        path = xdg_dir + L!("/aosh");
        used_xdg = true;
    } else {
        if let Some(home) = vars.getf_unless_empty(L!("HOME"), EnvMode::GLOBAL_EXPORTED) {
            path = home.as_string() + non_xdg_homepath;
        }
        used_xdg = false;
    }
    (path, used_xdg)
}

/// The base directory at `path`, made (with its missing parents) where it is missing; see the
/// `BaseDirectory` fields.
fn base_directory_made(path: WString, used_xdg: bool) -> BaseDirectory {
    let result = {
        let path = PathBuf::from(wcs2osstring(&path));
        let mut recursive = false;
        loop {
            break match create_dir(&path, 0o700, recursive) {
                Ok(()) => Ok(Success::CreatedDirectory),
                Err(error) if error.kind() == ErrorKind::AlreadyExists && path.is_dir() => {
                    Ok(Success::AlreadyExists)
                }
                Err(error) if error.kind() == ErrorKind::NotFound => {
                    recursive = true;
                    continue;
                }
                Err(error) => Err(error),
            };
        }
    };
    let remoteness = if result.is_err() {
        DirRemoteness::Unknown
    } else {
        path_remoteness(&path)
    };

    BaseDirectory {
        path,
        created: matches!(result, Ok(Success::CreatedDirectory)),
        remoteness,
        error: result.err(),
        used_xdg,
    }
}

// Like std::fs::create_dir_all, but new directories are created using the given mode (e.g. 0o700).
fn create_dir<P: AsRef<std::path::Path>>(
    path: P,
    mode: u32,
    recursive: bool,
) -> Result<(), io::Error> {
    use std::os::unix::fs::DirBuilderExt as _;
    std::fs::DirBuilder::new()
        .recursive(recursive)
        .mode(mode)
        .create(path.as_ref())
}

/// Return whether the given path is on a remote filesystem.
#[must_use]
pub fn path_remoteness(path: &wstr) -> DirRemoteness {
    let narrow = wcs2zstring(path);
    let Ok(file_system) = atomos_syscall::fs::statfs(narrow.as_c_str()) else {
        return DirRemoteness::Unknown;
    };
    remoteness_of_file_system_type(file_system.f_type)
}

/// Whether a file system of the type `file_system_type` (`statfs`'s `f_type`) is on another
/// machine: remote where it is, unknown where it is not known to be.
fn remoteness_of_file_system_type(file_system_type: i64) -> DirRemoteness {
    // Linux has constants for these like NFS_SUPER_MAGIC, SMB_SUPER_MAGIC, CIFS_MAGIC_NUMBER but
    // these are in varying headers. Simply hard code them. The kernel's type is a 32-bit magic
    // number, which `statfs`'s word, signed and 64 bits wide on atomos's one target, holds
    // unchanged.
    // Note that we treat FUSE filesystems as remote, which means we lock less on such filesystems.
    match file_system_type {
        0x5346_414F | // AFS_SUPER_MAGIC - Andrew File System
        0x6B41_4653 | // AFS_FS_MAGIC - Kernel AFS and AuriStorFS
        0x7375_7245 | // CODA_SUPER_MAGIC - Coda File System
        0x4750_4653 | // GPFS - General Parallel File System
        0x564c |      // NCP_SUPER_MAGIC - Novell NetWare
        0x6969 |      // NFS_SUPER_MAGIC
        0x7461_636f | // OCFS2_SUPER_MAGIC - Oracle Cluster File System
        0x6163_6673 | // ACFS - Oracle ACFS. Undocumented magic number.
        0x517B |      // SMB_SUPER_MAGIC
        0xFE53_4D42 | // SMB2_MAGIC_NUMBER
        0xFF53_4D42 | // CIFS_MAGIC_NUMBER
        0x0102_1997 | // V9FS_MAGIC
        0x1983_0326 | // fhgfs / BeeGFS. Undocumented magic number.
        0x0131_11A7 | 0x0131_11A8 | // IBRIX. Undocumented.
        0x6573_5546 | // FUSE_SUPER_MAGIC
        0xA501_FCF5 // VXFS_SUPER_MAGIC
            => DirRemoteness::Remote,
        _ => {
            DirRemoteness::Unknown
        }
    }
}

static DATA_DIRECTORY: LazyLock<BaseDirectory> =
    LazyLock::new(|| make_base_directory(L!("XDG_DATA_HOME"), L!("/.local/share/aosh")));

static CACHE_DIRECTORY: LazyLock<BaseDirectory> =
    LazyLock::new(|| make_base_directory(L!("XDG_CACHE_HOME"), L!("/.cache/aosh")));

static CONFIG_DIRECTORY: LazyLock<BaseDirectory> = LazyLock::new(|| {
    let config_dir = make_base_directory(L!("XDG_CONFIG_HOME"), L!("/.config/aosh"));
    lay_out_made_config_directory(&config_dir);
    config_dir
});

/// Lays out the configuration directory `config_dir` where it was just made: its `completions`,
/// `conf.d` and `functions` directories and a `config.fish` to start from, each where it can be
/// made.
fn lay_out_made_config_directory(config_dir: &BaseDirectory) {
    if config_dir.created {
        let mut path = PathBuf::from(wcs2osstring(&config_dir.path));
        for basename in ["completions", "conf.d", "functions"] {
            path.push(basename);
            _ = create_dir(&path, 0o700, false);
            path.pop();
        }
        path.push("config.fish");
        _ = std::fs::write(
            path,
            br"
if status is-interactive
    # Commands to run in interactive sessions can go here
end
"
            .trim_ascii_start(),
        );
    }
}

/// Appends a path component, with a / if necessary.
pub fn append_path_component(path: &mut WString, component: &wstr) {
    if path.is_empty() || component.is_empty() {
        path.push_utfstr(component);
    } else {
        let path_len = path.len();
        let path_slash = path.char_at(path_len - 1) == '/';
        let comp_slash = component.as_char_slice()[0] == '/';
        if !path_slash && !comp_slash {
            // Need a slash
            path.push('/');
        } else if path_slash && comp_slash {
            // Too many slashes.
            path.pop();
        }
        path.push_utfstr(component);
    }
}

#[cfg(test)]
mod tests {
    use std::io::{self, ErrorKind};
    use std::path::Path;

    use atomos_syscall_process::Errno;

    use super::{
        BaseDirectory, DirRemoteness, append_path_component, base_directory_made,
        base_directory_path, emit_base_directory_messages, lay_out_made_config_directory,
        path_apply_cdpath, path_apply_working_directory, path_emit_config_directory_messages,
        path_get_cdpath, path_get_path_core, path_get_paths, path_is_valid, path_make_canonical,
        paths_are_equivalent, remoteness_of_file_system_type,
    };
    use crate::env::{EnvMode, EnvSetMode, EnvStack, EnvStackSetResult, Environment as _};
    use crate::prelude::*;
    use crate::tests::prelude::{TestEnvironment, serial, test_init};

    /// `path` as the Shell's wide string.
    fn wide(path: &Path) -> WString {
        WString::from(path.to_str().expect("a UTF-8 path"))
    }

    /// A base directory at `path` that could not be made, found by its XDG variable where
    /// `used_xdg` is set.
    fn unmade(path: &str, used_xdg: bool) -> BaseDirectory {
        BaseDirectory {
            path: WString::from(path),
            created: false,
            remoteness: DirRemoteness::Unknown,
            error: Some(io::Error::from(ErrorKind::PermissionDenied)),
            used_xdg,
        }
    }

    /// Verifies: REQ-SHELL-400. Technique: decision-table (a base directory without a path,
    /// one named by `$HOME`, one by its XDG variable, one warned of before, one remote and
    /// made). Oracle: fish 4.10.0's behaviour (`src/path.rs`: a directory that cannot be made
    /// is warned of once a process, marked by `_FISH_WARNED_<which>`; a remote one only
    /// logged).
    #[test]
    fn a_base_directory_that_cannot_be_made_is_warned_of_once() {
        let _serial = serial();
        test_init();
        let vars = EnvStack::new();
        let marked = |which: &wstr| L!("_FISH_WARNED_").to_owned() + which;
        let read = |which: &wstr| {
            vars.getf(&marked(which), EnvMode::GLOBAL_EXPORTED)
                .map(|variable| variable.as_string())
        };
        vars.set_one(
            &marked(L!("testwarned")),
            EnvSetMode::new(EnvMode::GLOBAL_EXPORTED, false),
            L!("before").to_owned(),
        );
        let unnamed = unmade("", false);
        let from_home = unmade("/home/person/.local/share/aosh", false);
        let from_xdg = unmade("/xdg/aosh", true);
        let warned_before = unmade("/warned/aosh", true);
        let remote = BaseDirectory {
            remoteness: DirRemoteness::Remote,
            error: None,
            ..unmade("/remote/aosh", false)
        };
        emit_base_directory_messages(
            &[
                (
                    &unnamed,
                    L!("testunnamed"),
                    L!("can not test"),
                    L!("XDG_TEST_HOME"),
                ),
                (
                    &from_home,
                    L!("testhome"),
                    L!("can not test"),
                    L!("XDG_TEST_HOME"),
                ),
                (
                    &from_xdg,
                    L!("testxdg"),
                    L!("can not test"),
                    L!("XDG_TEST_HOME"),
                ),
                (
                    &warned_before,
                    L!("testwarned"),
                    L!("can not test"),
                    L!("XDG_TEST_HOME"),
                ),
                (
                    &remote,
                    L!("testremote"),
                    L!("can not test"),
                    L!("XDG_TEST_HOME"),
                ),
            ],
            &vars,
        );
        for which in [L!("testunnamed"), L!("testhome"), L!("testxdg")] {
            assert_eq!(read(which), Some(L!("1").to_owned()));
        }
        assert_eq!(read(L!("testwarned")), Some(L!("before").to_owned()));
        assert_eq!(read(L!("testremote")), None);
        for which in [
            L!("testunnamed"),
            L!("testhome"),
            L!("testxdg"),
            L!("testwarned"),
        ] {
            assert_eq!(
                vars.remove(&marked(which), EnvSetMode::new(EnvMode::GLOBAL, false)),
                EnvStackSetResult::Ok
            );
        }
    }

    /// Verifies: REQ-SHELL-400. Technique: partition (the test build's base directories, each
    /// made in the build directory). Oracle: fish 4.10.0's behaviour (`src/path.rs`: no
    /// warning for a directory that could be made).
    #[test]
    fn base_directories_that_were_made_are_not_warned_of() {
        let _serial = serial();
        test_init();
        let vars = EnvStack::new();
        path_emit_config_directory_messages(&vars);
        for which in [L!("data"), L!("config"), L!("cache")] {
            let marked = L!("_FISH_WARNED_").to_owned() + which;
            assert!(vars.getf(&marked, EnvMode::GLOBAL_EXPORTED).is_none());
        }
    }

    /// Verifies: REQ-SHELL-294. Technique: decision-table (the XDG variable set, set empty or
    /// relative with `$HOME` set, neither set). Oracle: the XDG Base Directory Specification (a
    /// relative path is invalid and ignored) and fish 4.10.0's behaviour (`src/path.rs`: an
    /// empty variable counts as unset).
    #[test]
    fn a_base_directory_is_found_by_its_xdg_variable_else_by_home_else_nowhere() {
        let mut vars = TestEnvironment::new();
        let found = |vars: &TestEnvironment| {
            base_directory_path(L!("XDG_CONFIG_HOME"), L!("/.config/aosh"), vars)
        };
        assert_eq!(found(&vars), (WString::new(), false));
        vars.vars
            .insert(L!("HOME").to_owned(), L!("/home/person").to_owned());
        vars.vars
            .insert(L!("XDG_CONFIG_HOME").to_owned(), WString::new());
        assert_eq!(
            found(&vars),
            (L!("/home/person/.config/aosh").to_owned(), false)
        );
        for relative in [L!("xdg"), L!("./xdg"), L!("../xdg")] {
            vars.vars
                .insert(L!("XDG_CONFIG_HOME").to_owned(), relative.to_owned());
            assert_eq!(
                found(&vars),
                (L!("/home/person/.config/aosh").to_owned(), false),
                "{relative}"
            );
        }
        vars.vars
            .insert(L!("XDG_CONFIG_HOME").to_owned(), L!("/xdg").to_owned());
        assert_eq!(found(&vars), (L!("/xdg/aosh").to_owned(), true));
    }

    /// Verifies: REQ-SHELL-294. Technique: state-transition (a base directory missing, there
    /// already, missing with its parent, and a file in its place). Oracle: fish 4.10.0's
    /// behaviour (`src/path.rs`: the directory is made with its missing parents; a file in its
    /// place is an error, its remoteness unknown).
    #[test]
    fn a_base_directory_is_made_with_its_parents_and_a_file_in_its_place_is_an_error() {
        let directory = crate::tests::prelude::scratch_directory();
        let fresh = directory.path().join("fresh");
        let made = base_directory_made(wide(&fresh), true);
        assert!(made.created && made.used_xdg && made.error.is_none());
        assert!(fresh.is_dir());

        let again = base_directory_made(wide(&fresh), false);
        assert!(!again.created && !again.used_xdg && again.error.is_none());

        let nested = directory.path().join("parent").join("child");
        let made_with_parent = base_directory_made(wide(&nested), false);
        assert!(made_with_parent.created && made_with_parent.error.is_none());
        assert!(nested.is_dir());

        let file = directory.path().join("file");
        std::fs::write(&file, b"").expect("a file");
        let refused = base_directory_made(wide(&file), false);
        assert!(!refused.created);
        assert_eq!(refused.remoteness, DirRemoteness::Unknown);
        assert_eq!(
            refused.error.as_ref().map(io::Error::kind),
            Some(ErrorKind::AlreadyExists)
        );
    }

    /// Verifies: REQ-SHELL-294. Technique: partition (a configuration directory just made, and
    /// one that was there). Oracle: fish 4.10.0's behaviour (`src/path.rs`: a new configuration
    /// directory gets `completions`, `conf.d`, `functions` and a starting `config.fish`).
    #[test]
    fn a_configuration_directory_just_made_is_laid_out_and_an_old_one_left_alone() {
        let made = crate::tests::prelude::scratch_directory();
        lay_out_made_config_directory(&BaseDirectory {
            path: wide(made.path()),
            created: true,
            remoteness: DirRemoteness::Unknown,
            error: None,
            used_xdg: false,
        });
        for name in ["completions", "conf.d", "functions"] {
            assert!(made.path().join(name).is_dir(), "{name}");
        }
        assert_eq!(
            std::fs::read_to_string(made.path().join("config.fish")).expect("config.fish"),
            concat!(
                "if status is-interactive\n",
                "    # Commands to run in interactive sessions can go here\n",
                "end\n",
            )
        );

        let old = crate::tests::prelude::scratch_directory();
        lay_out_made_config_directory(&BaseDirectory {
            path: wide(old.path()),
            created: false,
            remoteness: DirRemoteness::Unknown,
            error: None,
            used_xdg: false,
        });
        assert_eq!(
            std::fs::read_dir(old.path())
                .expect("the directory is read")
                .count(),
            0
        );
    }

    /// Verifies: REQ-SHELL-304. Technique: partition (network and FUSE file systems' magic
    /// numbers, and local ones'). Oracle: fish 4.10.0's behaviour (`src/path.rs`: NFS, CIFS
    /// and FUSE count as remote) and statfs(2)'s magic numbers.
    #[test]
    fn network_and_fuse_file_systems_are_remote_and_others_unknown() {
        for remote in [0x6969, 0xFF53_4D42, 0x6573_5546] {
            assert_eq!(
                remoteness_of_file_system_type(remote),
                DirRemoteness::Remote,
                "{remote:#x}"
            );
        }
        // ext4's and tmpfs's.
        for other in [0xEF53, 0x0102_1994] {
            assert_eq!(
                remoteness_of_file_system_type(other),
                DirRemoteness::Unknown,
                "{other:#x}"
            );
        }
    }

    /// Verifies: REQ-SHELL-452. Technique: partition (a name found past an empty and a missing
    /// element of `$PATH`, a name holding NUL, a name naming a directory). Oracle: fish
    /// 4.10.0's behaviour (`src/path.rs`: ENOENT where nothing is found, EACCES with the
    /// candidate that cannot be run).
    #[test]
    fn a_command_is_found_past_empty_elements_and_a_directory_cannot_be_run() {
        let path = [
            WString::new(),
            L!("/nonexistent-aosh-test").to_owned(),
            L!("/bin").to_owned(),
        ];
        let found = path_get_path_core(L!("sh"), &path);
        assert_eq!((found.error, found.path), (None, L!("/bin/sh").to_owned()));

        let refused = path_get_path_core(L!("s\0h"), &path);
        assert_eq!(
            (refused.error, refused.path),
            (Some(Errno::NOENT), WString::new())
        );

        let directory = path_get_path_core(L!("bin"), &[L!("/usr").to_owned()]);
        assert_eq!(
            (directory.error, directory.path),
            (Some(Errno::ACCESS), L!("/usr/bin").to_owned())
        );
    }

    /// Verifies: REQ-SHELL-452. Technique: partition (no `$PATH`, a `$PATH` of one empty
    /// element, a name with a slash). Oracle: fish 4.10.0's behaviour (`src/path.rs`: a name
    /// with a slash is its own only path; an empty element names nothing).
    #[test]
    fn every_program_of_a_name_is_listed_and_a_name_with_a_slash_alone() {
        let mut vars = TestEnvironment::new();
        assert_eq!(path_get_paths(L!("sh"), &vars), Vec::<WString>::new());
        assert_eq!(
            path_get_paths(L!("/bin/sh"), &vars),
            [L!("/bin/sh").to_owned()]
        );
        vars.vars.insert(L!("PATH").to_owned(), WString::new());
        assert_eq!(path_get_paths(L!("sh"), &vars), Vec::<WString>::new());
    }

    /// Verifies: REQ-SHELL-212. Technique: boundary (an empty name, a working directory
    /// without its trailing slash, a `CDPATH` element of `~` while `$HOME` is unset). Oracle:
    /// fish 4.10.0's behaviour (`src/path.rs`: one slash between working directory and name; an
    /// element that expands to nothing is passed over).
    #[test]
    fn cdpath_candidates_join_the_working_directory_and_pass_over_an_unset_home() {
        let mut vars = TestEnvironment::new();
        assert!(path_get_cdpath(L!(""), L!("/"), &vars).is_none());
        assert_eq!(
            path_apply_cdpath(L!("self"), L!("/proc"), &vars),
            [L!("/proc/self").to_owned()]
        );
        vars.vars
            .insert(L!("CDPATH").to_owned(), L!("~").to_owned());
        assert_eq!(
            path_apply_cdpath(L!("self"), L!("/proc/"), &vars),
            [L!("/proc/self").to_owned()]
        );
    }

    /// Verifies: REQ-SHELL-54. Technique: boundary (an empty path, `.`, `./`, `..` and `../`
    /// below `/`, at `/` and without a working directory, a relative and an absolute path).
    /// Oracle: fish 4.10.0's behaviour (`src/path.rs`: `.` is always valid, `..` wherever the
    /// working directory has a parent).
    #[test]
    fn dot_is_always_a_valid_path_and_dot_dot_where_the_working_directory_has_a_parent() {
        assert!(!path_is_valid(L!(""), L!("/")));
        assert!(path_is_valid(L!("."), L!("")));
        assert!(path_is_valid(L!("./"), L!("/")));
        assert!(path_is_valid(L!(".."), L!("/proc/")));
        assert!(!path_is_valid(L!("../"), L!("/")));
        assert!(!path_is_valid(L!(".."), L!("")));
        assert!(path_is_valid(L!("proc"), L!("/")));
        assert!(!path_is_valid(L!("/nonexistent-aosh-test"), L!("/")));
    }

    /// Verifies: REQ-SHELL-212. Technique: decision-table (a path with and without a trailing
    /// slash, a component with and without a leading one, an empty path). Oracle: fish 4.10.0's
    /// behaviour (`src/path.rs`: exactly one slash between path and component).
    #[test]
    fn a_path_component_is_joined_by_exactly_one_slash() {
        for (path, component, joined) in [
            ("/usr", "bin", "/usr/bin"),
            ("/usr/", "bin", "/usr/bin"),
            ("/usr/", "/bin", "/usr/bin"),
            ("", "bin", "bin"),
        ] {
            let mut path = WString::from(path);
            append_path_component(&mut path, &WString::from(component));
            assert_eq!(path, WString::from(joined));
        }
    }

    /// Verifies: REQ-SHELL-212. Technique: partition (runs of slashes, the root, a trailing
    /// slash). Oracle: fish 4.10.0's own test, `src/path.rs` (`test_path_make_canonical`).
    #[test]
    fn a_canonical_path_keeps_no_run_of_slashes_and_no_trailing_slash() {
        let mut path = L!("//foo//////bar/").to_owned();
        path_make_canonical(&mut path);
        assert_eq!(path, "/foo/bar");

        path = L!("/").to_owned();
        path_make_canonical(&mut path);
        assert_eq!(path, "/");

        path = L!("/home/fishuser/").to_owned();
        path_make_canonical(&mut path);
        assert_eq!(&path, L!("/home/fishuser"));
    }

    /// Verifies: REQ-SHELL-212. Technique: partition (a relative and an absolute path, runs of
    /// slashes, trailing slashes, the root). Oracle: fish 4.10.0's own test, `src/path.rs`
    /// (`test_path`).
    #[test]
    fn equivalent_paths_differ_only_in_runs_of_slashes() {
        assert!(!paths_are_equivalent(L!("/foo/bar/baz"), L!("foo/bar/baz")));
        assert!(paths_are_equivalent(
            L!("///foo///bar/baz"),
            L!("/foo/bar////baz//")
        ));
        assert!(paths_are_equivalent(L!("/foo/bar/baz"), L!("/foo/bar/baz")));
        assert!(paths_are_equivalent(L!("/"), L!("/")));
    }

    /// Verifies: REQ-SHELL-212. Technique: partition (a relative path, one led by `./` and
    /// slashes, an absolute one, an empty path, an empty working directory). Oracle: fish
    /// 4.10.0's own test, `src/path.rs` (`test_path`), and its `path_apply_working_directory`
    /// (one `./` and the slashes after it dropped).
    #[test]
    fn a_relative_path_is_joined_to_the_working_directory_and_an_absolute_one_kept() {
        assert_eq!(
            path_apply_working_directory(L!("abc"), L!("/def/")),
            L!("/def/abc")
        );
        assert_eq!(
            path_apply_working_directory(L!("abc/"), L!("/def/")),
            L!("/def/abc/")
        );
        assert_eq!(
            path_apply_working_directory(L!("/abc/"), L!("/def/")),
            L!("/abc/")
        );
        assert_eq!(
            path_apply_working_directory(L!("/abc"), L!("/def/")),
            L!("/abc")
        );
        assert!(path_apply_working_directory(L!(""), L!("/def/")).is_empty());
        assert_eq!(path_apply_working_directory(L!("abc"), L!("")), L!("abc"));
        assert_eq!(
            path_apply_working_directory(L!(".//abc"), L!("/def/")),
            L!("/def/abc")
        );
    }
}
