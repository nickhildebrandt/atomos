// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/autoload.rs`; the embedding of `share/` cut and
//! the data directory's files looked up instead; its names by atomos's rules
//! and its items documented.
//!
//! Autoloading: finding the file that defines a function or a completion
//! the Shell has not seen yet, from the directories of a path variable
//! (`$fish_function_path`, `$fish_complete_path`) and then from the
//! Shell's data directory, where fish embedded its own files.
//!
//! A file of a path directory is checked again for a change after 15
//! seconds; a file of the data directory is the image's and
//! never changes under a running Shell, so it is found once and never
//! checked again, as fish's embedded files were never stale.
//!
//! Only a valid function name is looked up (`FileStem`): a name holding
//! `/` would name a file outside the directories (security review S2's
//! S2-01), where fish looked it up.

use std::collections::{HashMap, HashSet};
use std::num::NonZeroUsize;
use std::os::unix::ffi::OsStrExt as _;
use std::time::{Duration, Instant};

use atomos_aosh_common::{ScopeGuard, escape};
use atomos_aosh_widestring::{L, WString, bytes2wcstring, wstr};
use lru::LruCache;

use crate::{
    common::valid_func_name,
    env::Environment,
    flogf,
    io::IoChain,
    parser::Parser,
    wutil::{FileId, file_id_for_path},
};

/// Knows how to autoload `.fish` files from a list of directories, for
/// functions and for completions alike.
///
/// It keeps a cache of the files it looked for and a record of the files
/// it handed out to be loaded. A caller asks for a command's file and is
/// given a path to source. It holds no lock of its own: its caller locks
/// it.
#[derive(Debug, Default)]
pub struct Autoload {
    /// The variable whose list of directories is searched.
    env_var_name: &'static wstr,

    /// The file each command was autoloaded from, by command.
    autoloaded_files: HashMap<WString, FileId>,

    /// The commands whose files are being loaded right now.
    current_autoloading: HashSet<WString>,

    /// The cache of the files looked for.
    cache: AutoloadFileCache,
}

/// What [`Autoload::resolve_command`] found for a command.
#[derive(Debug)]
pub enum AutoloadResult {
    /// The file to source now; the command counts as being loaded until
    /// [`Autoload::mark_autoload_finished`] is called.
    Path(WString),
    /// The command's file was loaded before and has not changed since.
    Loaded,
    /// The command's file is being loaded right now, further up the stack.
    Pending,
    /// No file defines the command.
    None,
}

impl Autoload {
    /// Makes an autoloader that searches the directories of the list
    /// variable `env_var_name`.
    #[must_use]
    pub fn new(env_var_name: &'static wstr) -> Self {
        Self {
            env_var_name,
            ..Default::default()
        }
    }

    /// Finds the file to autoload for `cmd`.
    ///
    /// For the variable `fish_function_path` and the command `foo` it looks
    /// for `foo.fish` in each of the variable's directories, then in the
    /// data directory's `functions`. Where no file exists, or the file was
    /// loaded before and has not changed, it answers so; where a file is
    /// new or changed, it answers its path, and the command counts as being
    /// loaded until [`Self::mark_autoload_finished`] is called with it. It
    /// runs no code: the caller sources the file.
    pub fn resolve_command(&mut self, cmd: &wstr, env: &dyn Environment) -> AutoloadResult {
        let directories = env
            .get(self.env_var_name)
            .map_or_else(Vec::new, |var| var.as_list().to_vec());
        let result = self.resolve_command_impl(cmd, &directories);
        if let AutoloadResult::Path(ref path) = result {
            flogf!(
                autoload,
                "Loading %s from var %s from path %s",
                cmd,
                self.env_var_name,
                path
            );
        }
        result
    }

    /// Sources the file at `path` in `parser`, keeping the parser's last
    /// statuses as they were.
    ///
    /// It runs script code, so it is called with no lock held.
    pub fn perform_autoload(path: &wstr, parser: &mut Parser) {
        // Only what matters of a command substitution: the file is sourced,
        // with no buffer, no splitting and no read limit.
        let prev_statuses = parser.last_statuses();
        let mut parser = ScopeGuard::new(parser, |parser| parser.set_last_statuses(prev_statuses));
        let script_source = L!("source ").to_owned() + &escape(path)[..];
        parser.eval(&script_source, &IoChain::new());
    }

    /// Marks the loading of a file [`Self::resolve_command`] handed out for
    /// `cmd` as finished.
    ///
    /// # Panics
    ///
    /// Panics if `cmd` is not being loaded: a caller that finishes what it
    /// never started has lost track of its loads.
    pub fn mark_autoload_finished(&mut self, cmd: &wstr) {
        let removed = self.current_autoloading.remove(cmd);
        assert!(
            removed,
            "a command's autoload is finished only after it was handed out"
        );
    }

    /// Whether `cmd`'s file is being loaded right now.
    #[must_use]
    pub fn autoload_in_progress(&self, cmd: &wstr) -> bool {
        self.current_autoloading.contains(cmd)
    }

    /// Whether a file for `cmd` exists, a cached answer taken however old.
    /// It does not count `cmd` as being loaded.
    pub fn can_autoload(&mut self, cmd: &wstr) -> bool {
        self.cache.check(self.env_var_name, cmd, true).is_some()
    }

    /// Whether a file for `cmd` was looked for, found or not.
    #[must_use]
    pub fn has_attempted_autoload(&self, cmd: &wstr) -> bool {
        self.cache.is_cached(cmd)
    }

    /// The commands autoloaded so far, those being loaded among them,
    /// sorted.
    #[must_use]
    pub fn get_autoloaded_commands(&self) -> Vec<WString> {
        let mut result: Vec<WString> = self.autoloaded_files.keys().cloned().collect();
        result.sort();
        result
    }

    /// Forgets which files were autoloaded, so that each is handed out
    /// again. The cache of the files looked for stays.
    pub fn clear(&mut self) {
        self.autoloaded_files.clear();
    }

    /// [`Self::resolve_command`] over the directories `paths`.
    fn resolve_command_impl(&mut self, cmd: &wstr, paths: &[WString]) -> AutoloadResult {
        if self.current_autoloading.contains(cmd) {
            return AutoloadResult::Pending;
        }

        // Other directories than the cache's: a new cache. Whether a file
        // already loaded changed shows when the cache is asked.
        if paths != self.cache.dirs() {
            self.cache = AutoloadFileCache::with_dirs(paths.to_owned());
        }

        let Some(file) = self.cache.check(self.env_var_name, cmd, false) else {
            return AutoloadResult::None;
        };

        // In the crate's own tests a data-directory file is found but not
        // handed out to be loaded, as upstream loaded none of its embedded
        // files there: a function or completion loaded once stays defined
        // for the whole process, so one test's load would change what every
        // later test runs (`fg` a function, `history` its wrapper). The
        // shipped files are tested through the built program, by fish's own
        // checks.
        #[cfg(test)]
        if file.origin == Origin::Data && !crate::tests::prelude::data_directory_reached() {
            return AutoloadResult::None;
        }

        if self.autoloaded_files.get(cmd) == Some(&file.file_id) {
            return AutoloadResult::Loaded;
        }

        self.current_autoloading.insert(cmd.to_owned());
        self.autoloaded_files.insert(cmd.to_owned(), file.file_id);
        AutoloadResult::Path(file.path)
    }
}

/// How long a file of a path directory, or its absence, is taken as found
/// before it is looked for again.
const AUTOLOAD_STALENESS: Duration = Duration::from_secs(15);

/// How many commands found nowhere are remembered.
const MISSES_KEPT: NonZeroUsize = match NonZeroUsize::new(1024) {
    Some(kept) => kept,
    None => NonZeroUsize::MIN,
};

/// Where an autoloadable file was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Origin {
    /// A directory of the path variable: it may change while the Shell
    /// runs.
    Path,
    /// The Shell's data directory: the image's, unchanged while it runs.
    Data,
}

/// A file that may be autoloaded.
#[derive(Debug, Clone)]
struct AutoloadableFileInfo {
    /// The file's path.
    path: WString,
    /// The file's identity when it was found.
    file_id: FileId,
    /// Where it was found.
    origin: Origin,
}

/// A file found, and when it was looked for.
#[derive(Debug)]
struct KnownFile {
    /// The file.
    file: AutoloadableFileInfo,
    /// When it was looked for.
    last_checked: Instant,
}

/// A cache of the files that may be autoloaded from a list of directories.
#[derive(Debug)]
struct AutoloadFileCache {
    /// The directories searched, in their order.
    dirs: Vec<WString>,

    /// The commands found nowhere, by command, with when they were looked
    /// for; the least recently asked are forgotten first.
    misses_cache: LruCache<WString, Instant>,

    /// The files found, by command (not by path).
    known_files: HashMap<WString, KnownFile>,
}

impl Default for AutoloadFileCache {
    fn default() -> Self {
        Self::with_dirs(vec![])
    }
}

impl AutoloadFileCache {
    /// A cache over the directories `dirs`.
    fn with_dirs(dirs: Vec<WString>) -> Self {
        Self {
            dirs,
            misses_cache: LruCache::new(MISSES_KEPT),
            known_files: HashMap::new(),
        }
    }

    /// The directories searched.
    fn dirs(&self) -> &[WString] {
        &self.dirs
    }

    /// The file `cmd` may be loaded from, or none; an answer cached too
    /// long ago is looked for again unless `allow_stale`.
    fn check(
        &mut self,
        env_var_name: &wstr,
        cmd: &wstr,
        allow_stale: bool,
    ) -> Option<AutoloadableFileInfo> {
        self.check_at(env_var_name, cmd, allow_stale, Instant::now())
    }

    /// [`Self::check`] at the moment `now`.
    fn check_at(
        &mut self,
        env_var_name: &wstr,
        cmd: &wstr,
        allow_stale: bool,
        now: Instant,
    ) -> Option<AutoloadableFileInfo> {
        if let Some(value) = self.known_files.get(cmd) {
            if allow_stale
                || value.file.origin == Origin::Data
                || Self::is_fresh(value.last_checked, now)
            {
                return Some(value.file.clone());
            }
            self.known_files.remove(cmd);
        }

        if let Some(miss) = self.misses_cache.get(cmd) {
            if allow_stale || Self::is_fresh(*miss, now) {
                return None;
            }
            self.misses_cache.pop(cmd);
        }

        // Not answered by the cache: the path's directories first, then the
        // Shell's own files. Neither map holds `cmd` any more, so each
        // insertion below is its first.
        let file = self
            .locate_file(cmd)
            .or_else(|| Self::locate_data(cmd, data_subdirectory(env_var_name)?));
        if let Some(file) = file.as_ref() {
            self.known_files.insert(
                cmd.to_owned(),
                KnownFile {
                    file: file.clone(),
                    last_checked: now,
                },
            );
        } else {
            self.misses_cache.put(cmd.to_owned(), now);
        }
        file
    }

    /// Whether `cmd` was looked for, found or not.
    fn is_cached(&self, cmd: &wstr) -> bool {
        self.known_files.contains_key(cmd) || self.misses_cache.contains(cmd)
    }

    /// Whether an answer of the moment `then` still holds at `now`.
    fn is_fresh(then: Instant, now: Instant) -> bool {
        now.saturating_duration_since(then) < AUTOLOAD_STALENESS
    }

    /// The first `cmd.fish` of the directories, or none; none for a name
    /// that is no function's ([`FileStem`]).
    fn locate_file(&self, cmd: &wstr) -> Option<AutoloadableFileInfo> {
        let stem = FileStem::new(cmd)?;
        self.dirs.iter().find_map(|dir| {
            let path = stem.file_in(dir);
            let file_id = file_id_for_path(&path).ok()?;
            Some(AutoloadableFileInfo {
                path,
                file_id,
                origin: Origin::Path,
            })
        })
    }

    /// The Shell's own file for `cmd` in `subdirectory` of its data
    /// directory, where fish had embedded it; none for a name that is no
    /// function's ([`FileStem`]).
    fn locate_data(cmd: &wstr, subdirectory: &str) -> Option<AutoloadableFileInfo> {
        let stem = FileStem::new(cmd)?;
        let data = crate::env::config_paths::language_data()?;
        let mut directory = bytes2wcstring(data.as_os_str().as_bytes());
        directory.push('/');
        directory.push_str(subdirectory);
        let path = stem.file_in(&directory);
        let file_id = file_id_for_path(&path).ok()?;
        Some(AutoloadableFileInfo {
            path,
            file_id,
            origin: Origin::Data,
        })
    }
}

/// A name an autoloadable file may be named by: a valid function name
/// ([`valid_func_name`]: not empty, not beginning with `-`, holding no `/`
/// and no NUL), so that the file it names lies in the directory searched
/// and nowhere else (security review S2's S2-01: `../` reached a `.fish`
/// file outside every directory of the path, which a look-up by name then
/// sourced). The one way this module joins a name to a directory.
#[derive(Debug, Clone, Copy)]
struct FileStem<'name>(&'name wstr);

impl<'name> FileStem<'name> {
    /// `cmd` as a file's stem, or none where it is no function's name.
    fn new(cmd: &'name wstr) -> Option<Self> {
        valid_func_name(cmd).then_some(Self(cmd))
    }

    /// The path of the stem's `.fish` file in `directory`.
    fn file_in(self, directory: &wstr) -> WString {
        let mut path = directory.to_owned();
        path.push('/');
        path.push_utfstr(self.0);
        path.push_str(".fish");
        path
    }
}

/// The directory of the data directory a variable's autoloads fall back
/// to, as fish fell back to the files it embedded; none for any other
/// variable.
fn data_subdirectory(env_var_name: &wstr) -> Option<&'static str> {
    if env_var_name == "fish_function_path" {
        Some("functions")
    } else if env_var_name == "fish_complete_path" {
        Some("completions")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::time::{Duration, Instant};

    use atomos_aosh_widestring::{L, WString, wstr};
    use atomos_syscall_process::temporary::TemporaryDirectory;

    use super::{AUTOLOAD_STALENESS, Autoload, AutoloadFileCache, AutoloadResult, Origin};
    use crate::env::Environment as _;
    use crate::io::IoChain;
    use crate::tests::prelude::{
        DataDirectoryReached, TestEnvironment, TestParser, serial, test_init,
    };
    use crate::trace::tests::logged;

    /// The sources' `share`, the data directory of a Shell run from its
    /// build directory, as a test binary is.
    fn sources_share(subdirectory: &str, name: &str) -> WString {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("share")
            .join(subdirectory)
            .join(name);
        WString::from(path.to_str().unwrap())
    }

    /// A new directory, and its path as the Shell writes it.
    fn directory() -> (TemporaryDirectory, WString) {
        let directory = crate::tests::prelude::scratch_directory();
        let path = WString::from(directory.path().to_str().unwrap());
        (directory, path)
    }

    /// Writes the file `name` into `directory`.
    fn write(directory: &wstr, name: &str, contents: &str) {
        std::fs::write(Path::new(&directory.to_string()).join(name), contents).unwrap();
    }

    /// The path `resolve_command_impl` hands out, or what it said instead.
    fn handed_out(autoload: &mut Autoload, cmd: &wstr, paths: &[WString]) -> WString {
        match autoload.resolve_command_impl(cmd, paths) {
            AutoloadResult::Path(path) => path,
            other => panic!("expected a path for {cmd}, got {other:?}"),
        }
    }

    /// Verifies: REQ-SHELL-55. Technique: partition. Oracle: specification.
    #[test]
    fn a_function_of_a_path_directory_shadows_the_data_directory_s() {
        let (_first, first) = directory();
        let (_second, second) = directory();
        write(&second, "ls.fish", "function ls; end");
        let paths = [first.clone(), second.clone()];

        let mut autoload = Autoload::new(L!("fish_function_path"));
        assert_eq!(
            handed_out(&mut autoload, L!("ls"), &paths),
            second.clone() + L!("/ls.fish")
        );

        write(&first, "ls.fish", "function ls; end");
        let mut autoload = Autoload::new(L!("fish_function_path"));
        assert_eq!(
            handed_out(&mut autoload, L!("ls"), &paths),
            first + L!("/ls.fish")
        );
    }

    /// Verifies: REQ-SHELL-55. Technique: partition. Oracle: specification.
    #[test]
    fn the_data_directory_answers_where_no_path_directory_has_the_file() {
        let _reached = DataDirectoryReached::new();
        let (_empty, empty) = directory();
        let mut functions = Autoload::new(L!("fish_function_path"));
        assert_eq!(
            handed_out(&mut functions, L!("ls"), std::slice::from_ref(&empty)),
            sources_share("functions", "ls.fish")
        );
        let mut completions = Autoload::new(L!("fish_complete_path"));
        assert_eq!(
            handed_out(&mut completions, L!("ls"), &[]),
            sources_share("completions", "ls.fish")
        );
        let mut neither = Autoload::new(L!("some_other_path"));
        assert!(matches!(
            neither.resolve_command_impl(L!("ls"), &[]),
            AutoloadResult::None
        ));
    }

    /// Verifies: REQ-SHELL-55. Technique: partition. Oracle: specification.
    #[test]
    fn an_empty_name_or_one_with_a_nul_loads_nothing() {
        let (_directory, directory) = directory();
        // The files the names would reach were NUL the end of a name.
        write(&directory, ".fish", "");
        write(&directory, "ls.fish", "");
        let mut autoload = Autoload::new(L!("fish_function_path"));
        for name in [L!(""), L!("\0ls"), L!("ls\0")] {
            assert!(
                matches!(
                    autoload.resolve_command_impl(name, std::slice::from_ref(&directory)),
                    AutoloadResult::None
                ),
                "{name:?} loaded a file"
            );
        }
    }

    /// Verifies: REQ-SHELL-499 (S2-01). Technique: partition (a name with
    /// `/` below, beside and above the directory; one beginning with `-`;
    /// a valid name as the control). Oracle: specification (a function's
    /// file is named by the function, `doc_src/language.rst`, Autoloading
    /// functions), each file the name would reach made to exist first.
    #[test]
    fn a_name_that_is_no_function_s_loads_no_file_from_either_directory() {
        let _reached = DataDirectoryReached::new();
        let (_outer, outer) = directory();
        let path_directory = WString::from(format!("{outer}/functions"));
        std::fs::create_dir(path_directory.to_string()).unwrap();
        std::fs::create_dir(format!("{outer}/elsewhere")).unwrap();
        std::fs::create_dir(format!("{path_directory}/sub")).unwrap();
        write(&outer, "elsewhere/payload.fish", "");
        write(&path_directory, "sub/x.fish", "");
        write(&path_directory, "-x.fish", "");
        write(&path_directory, "valid.fish", "");
        let paths = std::slice::from_ref(&path_directory);
        let names = [
            L!("../elsewhere/payload"),
            L!("sub/x"),
            L!("./valid"),
            L!("-x"),
            // The data directory's own ls.fish, named from its functions
            // directory; the path's directory has none.
            L!("../functions/ls"),
        ];
        for name in names {
            let reached = Path::new(&path_directory.to_string()).join(format!("{name}.fish"));
            let data = sources_share("functions", &format!("{name}.fish"));
            assert!(
                reached.is_file() || Path::new(&data.to_string()).is_file(),
                "{name}: the file the name reaches exists"
            );
            for variable in [L!("fish_function_path"), L!("fish_complete_path")] {
                let mut autoload = Autoload::new(variable);
                assert!(
                    matches!(
                        autoload.resolve_command_impl(name, paths),
                        AutoloadResult::None
                    ),
                    "{variable} handed out a file for {name}"
                );
                assert!(autoload.has_attempted_autoload(name));
                assert!(!autoload.can_autoload(name));
            }
        }
        let mut autoload = Autoload::new(L!("fish_function_path"));
        assert_eq!(
            handed_out(&mut autoload, L!("valid"), paths),
            path_directory.clone() + L!("/valid.fish")
        );
    }

    /// `$fish_function_path`'s elements, or none where it is unset.
    fn function_path(parser: &TestParser) -> Option<Vec<WString>> {
        parser
            .vars()
            .get(L!("fish_function_path"))
            .map(|path| path.as_list().to_vec())
    }

    /// Verifies: REQ-SHELL-499 (S2-01, its reproduction: probe 5, R1).
    /// Technique: scenario, one per caller S2 names (`type`, `type -q`,
    /// `functions`, `functions --details`, `functions -q`, a call by name).
    /// Oracle: specification (the file sourced is one of the path's
    /// directories); the planted file's marker variable stays unset.
    #[test]
    fn no_look_up_by_name_sources_a_file_outside_the_function_path() {
        let _serial = serial();
        test_init();
        let parser = &mut TestParser::new().suppressing_stderr();
        let (_outer, outer) = directory();
        std::fs::create_dir(format!("{outer}/functions")).unwrap();
        std::fs::create_dir(format!("{outer}/elsewhere")).unwrap();
        write(
            &outer,
            "elsewhere/payload.fish",
            "set -g secfix_payload_sourced yes\nfunction payload; end\n",
        );
        // The path as it stood is set back after: other tests share it.
        let path_before = function_path(parser);
        run(
            parser,
            "set -q fish_function_path\n\
             and set -g secfix_saved_path $fish_function_path\n\
             and set -g secfix_had_path",
        );
        run(
            parser,
            &format!("set -g fish_function_path {outer}/functions"),
        );
        // As S2 wrote it: surplus `..` stop at `/`, so the depth need not
        // be known.
        let deep = format!("{}{outer}/elsewhere/payload", "../".repeat(40));
        let mut sourced = Vec::new();
        for name in ["../elsewhere/payload", deep.as_str()] {
            for look_up in [
                format!("type -q {name}"),
                format!("type {name} 2>/dev/null"),
                format!("functions {name} 2>/dev/null"),
                format!("functions --details {name}"),
                format!("functions -q {name}"),
                format!("{name} 2>/dev/null"),
            ] {
                // Each look-up on its own: nothing it might have loaded
                // is taken as loaded already.
                crate::function::invalidate_path();
                run(parser, &look_up);
                if parser.vars().get(L!("secfix_payload_sourced")).is_some() {
                    sourced.push(look_up);
                    run(parser, "set -e secfix_payload_sourced");
                }
            }
        }
        run(
            parser,
            "if set -q secfix_had_path\n\
             set -g fish_function_path $secfix_saved_path\n\
             else\n\
             set -e fish_function_path\n\
             end\n\
             set -e secfix_saved_path secfix_had_path",
        );
        assert_eq!(function_path(parser), path_before);
        assert_eq!(
            sourced,
            Vec::<String>::new(),
            "these sourced the file outside the path"
        );
    }

    /// Runs `script` in `parser`.
    fn run(parser: &mut TestParser, script: &str) {
        parser.eval(&WString::from_str(script), &IoChain::new());
    }

    /// Verifies: REQ-SHELL-56. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_data_directory_file_is_never_looked_for_again() {
        let mut cache = AutoloadFileCache::default();
        let start = Instant::now();
        let found = cache.check_at(L!("fish_function_path"), L!("ls"), false, start);
        assert_eq!(found.map(|file| file.origin), Some(Origin::Data));
        // Long after any staleness, the entry is the one found first: the
        // file is not looked for (a moment it could not be checked at,
        // since the cache's entry would be replaced).
        let much_later = start + AUTOLOAD_STALENESS * 1000;
        let again = cache.check_at(L!("fish_function_path"), L!("ls"), false, much_later);
        assert_eq!(cache.known_files[L!("ls")].last_checked, start);
        assert_eq!(again.map(|file| file.origin), Some(Origin::Data));
    }

    /// Verifies: REQ-SHELL-56. Technique: boundary, state-transition. Oracle: specification.
    #[test]
    fn a_path_directory_file_is_looked_for_again_after_fifteen_seconds() {
        let (_directory, directory) = directory();
        write(&directory, "gone.fish", "");
        let mut cache = AutoloadFileCache::with_dirs(vec![directory.clone()]);
        let start = Instant::now();
        let found = cache.check_at(L!("fish_function_path"), L!("gone"), false, start);
        assert_eq!(found.map(|file| file.origin), Some(Origin::Path));
        std::fs::remove_file(format!("{directory}/gone.fish")).unwrap();

        let before = start + Duration::from_millis(14_999);
        let cached = cache.check_at(L!("fish_function_path"), L!("gone"), false, before);
        assert!(cached.is_some(), "an answer younger than 15 s is kept");
        let stale = cache.check_at(
            L!("fish_function_path"),
            L!("gone"),
            true,
            start + Duration::from_secs(15),
        );
        assert!(
            stale.is_some(),
            "a stale answer is kept where one is allowed"
        );
        let at = start + Duration::from_secs(15);
        let checked = cache.check_at(L!("fish_function_path"), L!("gone"), false, at);
        assert!(checked.is_none(), "an answer 15 s old is looked for again");

        // The miss is kept as long, then looked for again.
        write(&directory, "gone.fish", "");
        let missed = cache.check_at(
            L!("fish_function_path"),
            L!("gone"),
            false,
            at + Duration::from_millis(14_999),
        );
        assert!(missed.is_none(), "a miss younger than 15 s is kept");
        let refound = cache.check_at(
            L!("fish_function_path"),
            L!("gone"),
            false,
            at + Duration::from_secs(15),
        );
        assert!(refound.is_some(), "a miss 15 s old is looked for again");
    }

    /// Verifies: REQ-SHELL-55. Technique: state-transition. Oracle: specification.
    #[test]
    fn an_autoload_moves_from_pending_to_loaded_and_back_on_a_change() {
        let (_first, first) = directory();
        let (_second, second) = directory();
        let paths = [first.clone(), second.clone()];
        let mut autoload = Autoload::new(L!("test_var"));
        assert!(matches!(
            autoload.resolve_command_impl(L!("file1"), &paths),
            AutoloadResult::None
        ));
        assert!(autoload.has_attempted_autoload(L!("file1")));
        assert!(!autoload.has_attempted_autoload(L!("file2")));
        assert_eq!(autoload.get_autoloaded_commands(), Vec::<WString>::new());

        write(&first, "file1.fish", "");
        write(&second, "file2.fish", "");
        // A new list of directories is a new cache: the misses are gone.
        let paths = [second.clone(), first.clone()];

        assert!(!autoload.autoload_in_progress(L!("file1")));
        handed_out(&mut autoload, L!("file1"), &paths);
        assert!(matches!(
            autoload.resolve_command_impl(L!("file1"), &paths),
            AutoloadResult::Pending
        ));
        assert!(autoload.autoload_in_progress(L!("file1")));
        assert_eq!(autoload.get_autoloaded_commands(), vec![L!("file1")]);
        autoload.mark_autoload_finished(L!("file1"));
        assert!(!autoload.autoload_in_progress(L!("file1")));
        assert!(matches!(
            autoload.resolve_command_impl(L!("file1"), &paths),
            AutoloadResult::Loaded
        ));

        handed_out(&mut autoload, L!("file2"), &paths);
        autoload.mark_autoload_finished(L!("file2"));
        assert_eq!(
            autoload.get_autoloaded_commands(),
            vec![L!("file1"), L!("file2")]
        );
        assert!(autoload.can_autoload(L!("file2")));
        assert!(!autoload.can_autoload(L!("nothing")));

        // Forgotten loads are handed out again.
        autoload.clear();
        handed_out(&mut autoload, L!("file1"), &paths);
        autoload.mark_autoload_finished(L!("file1"));
        assert!(matches!(
            autoload.resolve_command_impl(L!("file1"), &paths),
            AutoloadResult::Loaded
        ));

        // A changed file is handed out again once the cache looks anew.
        write(&first, "file1.fish", "changed");
        let paths = [first, second];
        handed_out(&mut autoload, L!("file1"), &paths);
        autoload.mark_autoload_finished(L!("file1"));
    }

    /// Verifies: REQ-SHELL-55. Technique: partition. Oracle: specification.
    #[test]
    fn a_file_handed_out_is_logged_with_its_variable_and_path() {
        let _serial = serial();
        let (_directory, directory) = directory();
        write(&directory, "m5_logged.fish", "");
        let mut vars = TestEnvironment::default();
        vars.vars
            .insert(L!("fish_function_path").to_owned(), directory.clone());
        let mut autoload = Autoload::new(L!("fish_function_path"));
        let log = logged("autoload", || {
            assert!(matches!(
                autoload.resolve_command(L!("m5_logged"), &vars),
                AutoloadResult::Path(_)
            ));
            assert!(matches!(
                autoload.resolve_command(L!("m5_logged"), &vars),
                AutoloadResult::Pending
            ));
        });
        let expected = format!(
            "autoload: Loading m5_logged from var fish_function_path from path {directory}/m5_logged.fish\n"
        );
        assert_eq!(log.matches(&expected).count(), 1, "{log}");
    }

    /// Verifies: REQ-SHELL-55. Technique: state-transition. Oracle: specification.
    #[test]
    #[should_panic(expected = "only after it was handed out")]
    fn finishing_an_autoload_never_started_is_refused() {
        Autoload::new(L!("test_var")).mark_autoload_finished(L!("never"));
    }
}
