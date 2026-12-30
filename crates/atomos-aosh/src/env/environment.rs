// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/env/environment.rs`; the start split into
//! functions it tests, the message catalogue's look-up cut and its names by
//! atomos's rules.
//!
//! The parser's variables as the rest of the Shell sees them: an
//! [`EnvStack`] to read, set, erase, push and pop scopes, a snapshot of one
//! for a thread, and the start, which imports the inherited environment
//! and sets the variables the Shell states itself (fish 4.10.0's manual, the language page,
//! "Shell variables" and "Special variables").

use std::collections::HashMap;
use std::ffi::OsString;
use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, LazyLock, OnceLock};

use atomos_aosh_common::{UnescapeStringStyle, assert_send, unescape_string};
use atomos_aosh_wcstringutil::join_strings;
use atomos_aosh_widestring::{osstr2wcstring, str2wcstring};
use libc::c_int;
use nix::unistd::{Uid, User, gethostname, getpid};

#[cfg(test)]
use super::r#impl::environment::EnvLockGuard;
use super::r#impl::environment::{
    EnvMutex, EnvScopedImpl, EnvStackImpl, ModResult, UVAR_SCOPE_IS_GLOBAL, colon_split, uvars,
};
use crate::{
    abbrs::{Abbreviation, Position, abbrs_get_set},
    builtins::{BuiltinResult, SUCCESS},
    env::{
        EnvMode, EnvSetMode, EnvVar, Statuses, config_paths::ConfigPaths, r#impl::is_electric_var,
    },
    env_dispatch::{VarChangeMilieu, env_dispatch_init, env_dispatch_var_change},
    error_format,
    event::Event,
    flog::flog,
    global_safety::RelaxedAtomicBool,
    input::{FISH_BIND_MODE_VAR, init_input},
    io::IoStreams,
    null_terminated_array::OwningNullTerminatedArray,
    path::{
        path_emit_config_directory_messages, path_get_cache, path_get_config, path_get_data,
        path_make_canonical, paths_are_same_file,
    },
    prelude::*,
    proc::is_interactive_session,
    termsize,
    universal_notifier::default_notifier,
    wutil::{fish_wcstol, wgetcwd},
};

/// Set when a universal variable has been modified but not yet been written to disk via `sync()`.
static UVARS_LOCALLY_MODIFIED: RelaxedAtomicBool = RelaxedAtomicBool::new(false);

/// Return values for `EnvStack::set()`.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub enum EnvStackSetResult {
    /// The variable was set successfully.
    #[default]
    Ok,
    /// The variable is read-only.
    Perm,
    /// Variable cannot be set in the given scope.
    Scope,
    /// The variable's value is invalid (e.g. umask).
    Invalid,
    /// The variable was not found (only possible when removing a variable).
    NotFound,
}

impl From<EnvStackSetResult> for BuiltinResult {
    /// `set`'s exit status for the result: 0 set, 1 read-only, 2 scope, 3
    /// invalid, 4 not found (fish 4.10.0's `set`; its checks in
    /// `tests/checks/set.fish` show 1 and 4, and `doc_src/cmds/set.rst`
    /// says erasing ends non-zero for a missing or read-only variable).
    fn from(result: EnvStackSetResult) -> Self {
        match result {
            EnvStackSetResult::Ok => Ok(SUCCESS),
            EnvStackSetResult::Perm => Err(1),
            EnvStackSetResult::Scope => Err(2),
            EnvStackSetResult::Invalid => Err(3),
            EnvStackSetResult::NotFound => Err(4),
        }
    }
}

/// Reports a refused change of `key` on `streams` as `cmd`'s error, as
/// `set` and `read` say it; a success or a variable not found says nothing.
pub(crate) fn handle_env_return(
    retval: EnvStackSetResult,
    cmd: &wstr,
    key: &wstr,
    streams: &mut IoStreams,
) {
    match retval {
        EnvStackSetResult::Ok | EnvStackSetResult::NotFound => {
            // Only erasing a variable can find none, and its callers say
            // nothing then (`set -e` of a missing variable is silent).
        }
        EnvStackSetResult::Perm => {
            error_format!("Tried to change the read-only variable '%s'", key)
                .cmd(cmd)
                .finish(streams);
        }
        EnvStackSetResult::Scope => {
            error_format!(
                "Tried to modify the special variable '%s' with the wrong scope",
                key
            )
            .cmd(cmd)
            .finish(streams);
        }
        EnvStackSetResult::Invalid => {
            error_format!(
                "Tried to modify the special variable '%s' to an invalid value",
                key
            )
            .cmd(cmd)
            .finish(streams);
        }
    }
}

/// An environment is read-only access to variable values.
pub trait Environment {
    /// Get a variable by name using default flags.
    fn get(&self, name: &wstr) -> Option<EnvVar> {
        self.getf(name, EnvMode::default())
    }

    /// Get a variable by name using the specified flags.
    fn getf(&self, name: &wstr, mode: EnvMode) -> Option<EnvVar>;

    /// Return the list of variable names.
    fn get_names(&self, flags: EnvMode) -> Vec<WString>;

    /// Returns PWD with a terminating slash.
    fn get_pwd_slash(&self) -> WString {
        // Return "/" if PWD is missing.
        // See fish-shell issue 5080.
        let Some(var) = self.get_unless_empty(L!("PWD")) else {
            return WString::from("/");
        };
        let mut pwd = var.as_string();
        if !pwd.ends_with('/') {
            pwd.push('/');
        }
        pwd
    }

    /// Get a variable by name using default flags, unless it is empty.
    fn get_unless_empty(&self, name: &wstr) -> Option<EnvVar> {
        self.getf_unless_empty(name, EnvMode::default())
    }

    /// Get a variable by name using the given flags, unless it is empty.
    fn getf_unless_empty(&self, name: &wstr, mode: EnvMode) -> Option<EnvVar> {
        let var = self.getf(name, mode)?;
        if !var.is_empty() {
            return Some(var);
        }
        None
    }
}

/// The null environment contains nothing.
#[derive(Debug, Default)]
pub struct EnvNull;

impl EnvNull {
    /// The environment of no variables.
    #[must_use]
    pub fn new() -> EnvNull {
        EnvNull
    }
}

impl Environment for EnvNull {
    fn getf(&self, _name: &wstr, _mode: EnvMode) -> Option<EnvVar> {
        None
    }

    fn get_names(&self, _flags: EnvMode) -> Vec<WString> {
        Vec::new()
    }
}

/// A helper type for wrapping a type-erased Environment.
pub struct EnvDyn {
    inner: Box<dyn Environment + Send + Sync>,
}

impl fmt::Debug for EnvDyn {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("EnvDyn").finish_non_exhaustive()
    }
}

impl EnvDyn {
    /// Wraps `inner`.
    fn new(inner: Box<dyn Environment + Send + Sync>) -> Self {
        Self { inner }
    }
}

impl Environment for EnvDyn {
    fn getf(&self, key: &wstr, mode: EnvMode) -> Option<EnvVar> {
        self.inner.getf(key, mode)
    }

    fn get_names(&self, flags: EnvMode) -> Vec<WString> {
        self.inner.get_names(flags)
    }

    fn get_pwd_slash(&self) -> WString {
        self.inner.get_pwd_slash()
    }
}

/// An immutable environment, used in snapshots.
pub struct EnvScoped {
    inner: EnvMutex<EnvScopedImpl>,
}

impl fmt::Debug for EnvScoped {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("EnvScoped").finish_non_exhaustive()
    }
}

impl EnvScoped {
    /// A snapshot of a stack's scopes.
    fn from_impl(inner: EnvMutex<EnvScopedImpl>) -> EnvScoped {
        EnvScoped { inner }
    }
}

/// A mutable environment which allows scopes to be pushed and popped.
/// This backs the parser's "vars".
pub struct EnvStack {
    /// The stack's scopes.
    inner: EnvMutex<EnvStackImpl>,
    /// If false, panic on push/pop. Used for the global stack.
    can_push_pop: bool,
    /// Controls whether we react to non-global variable changes, like to TZ.
    dispatches_var_changes: bool,
}

impl fmt::Debug for EnvStack {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EnvStack")
            .field("can_push_pop", &self.can_push_pop)
            .field("dispatches_var_changes", &self.dispatches_var_changes)
            .finish_non_exhaustive()
    }
}

impl Default for EnvStack {
    fn default() -> Self {
        Self::new()
    }
}

impl EnvStack {
    /// Creates a new `EnvStack` which does not dispatch variable changes.
    #[must_use]
    pub fn new() -> EnvStack {
        EnvStack {
            inner: EnvStackImpl::new(),
            can_push_pop: true,
            dispatches_var_changes: false,
        }
    }

    /// Create a "sub-stack" of the given stack.
    /// This shares all nodes (variable scopes) with the parent stack.
    /// `can_push_pop` is always set.
    #[must_use]
    pub fn create_child(&self, dispatches_var_changes: bool) -> EnvStack {
        let inner = EnvMutex::new(self.inner.with_lock(|imp, _| imp.clone()));
        EnvStack {
            inner,
            can_push_pop: true,
            dispatches_var_changes,
        }
    }

    /// Helpers to get and set the proc statuses.
    /// These correspond to $status and $pipestatus.
    #[must_use]
    pub fn last_statuses(&self) -> Statuses {
        self.inner
            .with_lock(|imp, _| imp.base.last_statuses().clone())
    }

    /// The last job's status, `$status`.
    #[must_use]
    pub fn last_status(&self) -> c_int {
        self.inner
            .with_lock(|imp, _| imp.base.last_statuses().status)
    }

    /// Records the last job's statuses.
    pub fn set_last_statuses(&self, statuses: Statuses) {
        self.inner
            .with_lock(|imp, _| imp.base.set_last_statuses(statuses));
    }

    /// Sets the variable with the specified name to the given values.
    pub fn set(&self, key: &wstr, mode: EnvSetMode, mut values: Vec<WString>) -> EnvStackSetResult {
        // Historical behavior.
        if (key == "PWD" || key == "HOME")
            && let [value] = values.as_mut_slice()
        {
            path_make_canonical(value);
        }

        // Hacky stuff around PATH and CDPATH: fish-shell issue 3914.
        // Not MANPATH; see fish-shell issue 4158.
        // Replace empties with dot. Note we ignore pathvar here.
        if key == "PATH" || key == "CDPATH" {
            // Split on colons.
            values = colon_split(&values);
            // Replace empties with dots.
            for value in &mut values {
                if value.is_empty() {
                    value.push('.');
                }
            }
        }

        let ret: ModResult = self
            .inner
            .with_lock(|imp, lock| imp.set(lock, key, mode, values));
        // Dispatch changes if we modified the global state or have 'dispatches_var_changes' set.
        if ret.status == EnvStackSetResult::Ok
            && (ret.global_modified || self.dispatches_var_changes)
        {
            // Important to not hold the lock here.
            env_dispatch_var_change(
                VarChangeMilieu {
                    is_repainting: mode.is_repainting,
                    global_or_universal: ret.global_modified || ret.uvar_modified,
                },
                key,
                self,
            );
        }
        // Mark if we modified a uvar.
        if ret.uvar_modified {
            UVARS_LOCALLY_MODIFIED.store(true);
        }
        ret.status
    }

    /// Sets the variable with the specified name to a single value.
    pub fn set_one(&self, key: &wstr, mode: EnvSetMode, value: WString) -> EnvStackSetResult {
        self.set(key, mode, vec![value])
    }

    /// Sets the variable with the specified name to no values.
    pub fn set_empty(&self, key: &wstr, mode: EnvSetMode) -> EnvStackSetResult {
        self.set(key, mode, Vec::new())
    }

    /// Update the PWD variable based on the result of getcwd.
    pub fn set_pwd_from_getcwd(&self) {
        let cwd = wgetcwd();
        if cwd.is_empty() {
            flog!(
                error,
                L!("Could not determine current working directory. Is your locale set correctly?")
            );
        }
        let global_exported_mode = EnvSetMode::new_at_early_startup(EnvMode::GLOBAL_EXPORTED);
        self.set_one(L!("PWD"), global_exported_mode, cwd);
    }

    /// Remove environment variable `key`. If `mode` is a user request,
    /// read-only variables can not be removed; it may also specify the
    /// scope of the variable that should be erased. Return the set result.
    pub fn remove(&self, key: &wstr, mode: EnvSetMode) -> EnvStackSetResult {
        let ret = self
            .inner
            .with_lock(|imp, lock| imp.remove(lock, key, mode));
        if ret.status == EnvStackSetResult::Ok
            && (ret.global_modified || self.dispatches_var_changes)
        {
            // Important to not hold the lock here.
            env_dispatch_var_change(
                VarChangeMilieu {
                    is_repainting: mode.is_repainting,
                    global_or_universal: ret.global_modified || ret.uvar_modified,
                },
                key,
                self,
            );
        }
        if ret.uvar_modified {
            UVARS_LOCALLY_MODIFIED.store(true);
        }
        ret.status
    }

    /// Push the variable stack. Used for implementing local variables for functions and for-loops.
    ///
    /// # Panics
    ///
    /// On the global stack, which has no local scopes.
    pub fn push(&self, new_scope: bool) {
        assert!(self.can_push_pop, "push/pop not allowed on global stack");
        self.inner.with_lock(|imp, lock| {
            if new_scope {
                imp.push_shadowing(lock);
            } else {
                imp.push_nonshadowing();
            }
        });
    }

    /// Pop the variable stack. Used for implementing local variables for functions and for-loops.
    ///
    /// # Panics
    ///
    /// On the global stack, and where no scope was pushed.
    pub fn pop(&self, is_repainting: bool) {
        assert!(self.can_push_pop, "push/pop not allowed on global stack");
        let popped = self.inner.with_lock(EnvStackImpl::pop);
        if self.dispatches_var_changes {
            // TODO: we would like to coalesce locale changes, so that we only re-initialize
            // once.
            for key in popped {
                env_dispatch_var_change(
                    VarChangeMilieu {
                        is_repainting,
                        global_or_universal: false,
                    },
                    &key,
                    self,
                );
            }
        }
    }

    /// Returns an array containing all exported variables in a format suitable for execv.
    #[must_use]
    pub fn export_array(&self) -> Arc<OwningNullTerminatedArray> {
        self.inner
            .with_lock(|imp, lock| imp.base.export_array(lock))
    }

    /// Snapshot this environment. This means returning a read-only copy. Local variables are copied
    /// but globals are shared (i.e. changes to global will be visible to this snapshot).
    #[must_use]
    pub fn snapshot(&self) -> EnvDyn {
        let scoped =
            EnvScoped::from_impl(self.inner.with_lock(|imp, lock| imp.base.snapshot(lock)));
        EnvDyn::new(Box::new(scoped) as Box<dyn Environment + Send + Sync>)
    }

    /// Synchronizes universal variable changes.
    /// If `always` is set, perform synchronization even if there's no pending changes from this
    /// instance (that is, look for changes from other fish instances).
    /// Return a list of events for changed variables.
    pub fn universal_sync(&self, always: bool, is_repainting: bool) -> Vec<Event> {
        if UVAR_SCOPE_IS_GLOBAL.load() {
            return Vec::new();
        }
        if !always && !UVARS_LOCALLY_MODIFIED.load() {
            return Vec::new();
        }
        UVARS_LOCALLY_MODIFIED.store(false);

        let (changed, callbacks) = uvars().sync();
        if changed {
            default_notifier().post_notification();
        }
        // React internally to changes to special variables like LANG, and populate on-variable events.
        let mut result = Vec::new();
        if let Some(callbacks) = callbacks {
            for callback in callbacks {
                let name = callback.key;
                env_dispatch_var_change(
                    VarChangeMilieu {
                        is_repainting,
                        global_or_universal: true,
                    },
                    &name,
                    self,
                );
                let event = if callback.value.is_none() {
                    Event::variable_erase(name)
                } else {
                    Event::variable_set(name)
                };
                result.push(event);
            }
        }
        result
    }

    /// A variable stack that only represents globals.
    /// Do not push or pop from this.
    #[must_use]
    pub fn globals() -> &'static EnvStack {
        /// The one global stack.
        static GLOBALS: LazyLock<EnvStack> = LazyLock::new(|| EnvStack {
            inner: EnvStackImpl::new(),
            can_push_pop: false,
            // Do not dispatch variable changes - this is used at startup when we are importing env vars.
            dispatches_var_changes: false,
        });
        &GLOBALS
    }

    /// Sets `$argv`, a function's or a script's arguments, in the
    /// innermost local scope.
    pub fn set_argv(&self, argv: Vec<WString>, is_repainting: bool) {
        self.set(
            L!("argv"),
            EnvSetMode::new(EnvMode::LOCAL, is_repainting),
            argv,
        );
    }

    /// Runs `body` with the stack's scopes under the environment's lock (a
    /// test reads a computed variable's getter so).
    #[cfg(test)]
    pub(in crate::env) fn with_scoped_impl<R>(
        &self,
        body: impl FnOnce(&EnvScopedImpl, &EnvLockGuard) -> R,
    ) -> R {
        self.inner.with_lock(|imp, lock| body(&imp.base, lock))
    }
}

impl Environment for EnvScoped {
    fn getf(&self, key: &wstr, mode: EnvMode) -> Option<EnvVar> {
        self.inner.with_lock(|imp, lock| imp.getf(lock, key, mode))
    }

    fn get_names(&self, flags: EnvMode) -> Vec<WString> {
        self.inner.with_lock(|imp, lock| imp.get_names(lock, flags))
    }

    fn get_pwd_slash(&self) -> WString {
        self.inner.with_lock(|imp, _| imp.get_pwd_slash())
    }
}

/// Necessary for [`Arc<EnvStack>`] to be sync.
const _: () = assert_send::<EnvStack>();

impl Environment for EnvStack {
    fn getf(&self, key: &wstr, mode: EnvMode) -> Option<EnvVar> {
        self.inner.with_lock(|imp, lock| imp.getf(lock, key, mode))
    }

    fn get_names(&self, flags: EnvMode) -> Vec<WString> {
        self.inner.with_lock(|imp, lock| imp.get_names(lock, flags))
    }

    fn get_pwd_slash(&self) -> WString {
        self.inner.with_lock(|imp, _| imp.get_pwd_slash())
    }
}

/// `$__fish_data_dir`: the language's data directory (`/usr/share/aosh`).
pub(super) const FISH_DATADIR_VAR: &wstr = L!("__fish_data_dir");
/// `$__fish_sysconf_dir`: the system's configuration directory (`/etc/aosh`).
pub(super) const FISH_SYSCONFDIR_VAR: &wstr = L!("__fish_sysconf_dir");
/// `$__fish_help_dir`: the directory of the documentation, where there is one.
pub(super) const FISH_HELPDIR_VAR: &wstr = L!("__fish_help_dir");
/// `$__fish_man_dir`: the directory of the manual pages, where there is one.
pub(super) const FISH_MANDIR_VAR: &wstr = L!("__fish_man_dir");
/// `$__fish_bin_dir`: the directory of the Shell's program.
pub(super) const FISH_BIN_DIR: &wstr = L!("__fish_bin_dir");
/// `$__fish_config_dir`: the person's configuration directory (`~/.config/aosh`).
pub(super) const FISH_CONFIG_DIR: &wstr = L!("__fish_config_dir");
/// `$__fish_user_data_dir`: the person's data directory (`~/.local/share/aosh`).
pub(super) const FISH_USER_DATA_DIR: &wstr = L!("__fish_user_data_dir");
/// `$__fish_cache_dir`: the person's cache directory (`~/.cache/aosh`).
pub(super) const FISH_CACHE_DIR: &wstr = L!("__fish_cache_dir");

/// Sets `$HOME` to the passwd entry's home directory where it is empty or
/// unset, and to nothing where the entry names none.
fn set_home_from(entry: &User, global_exported_mode: EnvSetMode, vars: &EnvStack) {
    if vars.get_unless_empty(L!("HOME")).is_some() {
        return;
    }
    if entry.dir.as_os_str().is_empty() {
        // We cannot get $HOME. This triggers warnings for history and config.fish already,
        // so it isn't necessary to warn here as well.
        vars.set_empty(L!("HOME"), global_exported_mode);
    } else {
        vars.set_one(L!("HOME"), global_exported_mode, osstr2wcstring(&entry.dir));
    }
}

/// Set up the USER and HOME variable.
fn setup_user(global_exported_mode: EnvSetMode, vars: &EnvStack) {
    setup_user_from(
        global_exported_mode,
        vars,
        |name| User::from_name(name).ok().flatten(),
        |uid| User::from_uid(uid).ok().flatten(),
    );
}

/// [`setup_user`] with the passwd entries `by_name` and `by_uid` give.
fn setup_user_from(
    global_exported_mode: EnvSetMode,
    vars: &EnvStack,
    by_name: impl FnOnce(&str) -> Option<User>,
    by_uid: impl FnOnce(Uid) -> Option<User>,
) {
    let uid = Uid::effective();

    // If we have a $USER, we try to get the passwd entry for the name.
    // If that has the same UID that we use, we assume the data is correct.
    // POSIX.1-2017 requires that user names are a subset of ASCII, so converting to String here
    // is ok.
    // https://pubs.opengroup.org/onlinepubs/9699919799/basedefs/V1_chap03.html#tag_03_437
    // https://pubs.opengroup.org/onlinepubs/9699919799/basedefs/V1_chap03.html#tag_03_282
    let named = vars
        .get_unless_empty(L!("USER"))
        .and_then(|user| by_name(&user.as_string().to_string()))
        .filter(|entry| entry.uid == uid);
    if let Some(entry) = named {
        // The uid matches but we still might need to set $HOME.
        set_home_from(&entry, global_exported_mode, vars);
        return;
    }

    if let Some(entry) = by_uid(uid) {
        vars.set_one(L!("USER"), global_exported_mode, str2wcstring(&entry.name));
        // Only change $HOME if it's empty, so we allow e.g. `HOME=(mktemp -d)`.
        // This is okay with common `su` and `sudo` because they set $HOME.
        set_home_from(&entry, global_exported_mode, vars);
    } else if vars.get_unless_empty(L!("HOME")).is_none() {
        // If $USER is empty as well (which we tried to set above), we can't get $HOME.
        vars.set_empty(L!("HOME"), global_exported_mode);
    }
}

/// The directories POSIX utilities are found in, `confstr(_CS_PATH)`: the
/// GNU C library's answer, `/bin:/usr/bin` (measured with `getconf PATH`
/// on the build machines' GNU C library 2.41, 2026-12-29), which is the
/// one library the Shell is built for, so asked of it no more.
const UTILITIES_PATH: &str = "/bin:/usr/bin";

/// The `PATH` the Shell sets where it inherits none: the directories of
/// the POSIX utilities (POSIX `confstr`, `_CS_PATH`).
pub(crate) static FALLBACK_PATH: LazyLock<&[WString]> = LazyLock::new(|| {
    let paths = colon_split(&[str2wcstring(UTILITIES_PATH)]);
    Box::leak(paths.into_boxed_slice())
});

/// Make sure the PATH variable contains something.
fn setup_path(global_exported_mode: EnvSetMode) {
    let vars = EnvStack::globals();
    let path = vars.get_unless_empty(L!("PATH"));
    if path.is_none() {
        vars.set(L!("PATH"), global_exported_mode, FALLBACK_PATH.to_vec());
    }
}

/// The originally inherited variables and their values.
/// This is a simple key->value map and not e.g. cut into paths.
pub static INHERITED_VARS: OnceLock<HashMap<WString, WString>> = OnceLock::new();

/// Imports the inherited environment `inherited` into `vars` as global
/// exported variables, but the electric ones and `fish_user_paths`; the
/// first entry of a name wins (fish-shell issue 2784). Returns every entry,
/// by name, as it was inherited.
fn import_environment(
    vars: &EnvStack,
    inherited: Vec<(OsString, OsString)>,
    global_exported_mode: EnvSetMode,
) -> HashMap<WString, WString> {
    let mut inherited_vars = HashMap::new();
    // Walk backwards so that the first one out of any duplicates wins.
    for (key, value) in inherited.into_iter().rev() {
        let key = osstr2wcstring(key);
        let value = osstr2wcstring(value);
        // fish_user_paths should not be exported; attempting to re-import it from
        // a value we previously (due to user error) exported will cause impossibly
        // difficult to debug PATH problems.
        if !is_electric_var(&key) && key != "fish_user_paths" {
            vars.set(&key, global_exported_mode, vec![value.clone()]);
        }
        inherited_vars.insert(key, value);
    }
    inherited_vars
}

/// `$hostname`: the system's host name as `gethostname` answers, or the
/// program's own name where it answers none (ruling 7: the program names
/// itself `aosh`; fish said `fish`).
fn hostname_of(answer: Result<OsString, nix::errno::Errno>) -> WString {
    answer.map_or_else(|_| L!("aosh").to_owned(), osstr2wcstring)
}

/// States the places the start found as the `__fish_*_dir` variables
/// (fish 4.10.0's manual, the language page, "Special variables").
fn set_config_paths(vars: &EnvStack, paths: &ConfigPaths, global_mode: EnvSetMode) {
    let set_path = |key: &wstr, path: Option<&PathBuf>| {
        let values = path.map_or_else(Vec::new, |path| vec![osstr2wcstring(path)]);
        vars.set(key, global_mode, values);
    };
    set_path(FISH_SYSCONFDIR_VAR, Some(&paths.sysconf));
    set_path(FISH_BIN_DIR, paths.bin.as_ref());
    set_path(FISH_DATADIR_VAR, paths.data.as_ref());
    set_path(FISH_MANDIR_VAR, paths.man.as_ref());
    set_path(FISH_HELPDIR_VAR, paths.doc.as_ref());
}

/// `$SHLVL`'s value: an interactive Shell counts one more than the
/// inherited (1 where there is none, or no number of 0 or more), any other
/// passes the inherited along.
fn shell_level(interactive: bool, inherited: Option<&wstr>) -> Option<WString> {
    if !interactive {
        return inherited.map(ToOwned::to_owned);
    }
    let level = inherited
        .and_then(|inherited| fish_wcstol(inherited).ok())
        .filter(|level| *level >= 0)
        .map_or(1, |level| level + 1);
    Some(level.to_wstring())
}

/// Sets `$PWD`: the inherited one where it is absolute and names the
/// working directory (fish-shell issue 5647 and fish-shell issue 7636),
/// else the working directory as `getcwd` says it.
fn set_pwd(vars: &EnvStack, inherited: &wstr, global_exported_mode: EnvSetMode) {
    if inherited.as_char_slice().first() == Some(&'/') && paths_are_same_file(inherited, L!(".")) {
        vars.set_one(L!("PWD"), global_exported_mode, inherited.to_owned());
    } else {
        vars.set_pwd_from_getcwd();
    }
}

/// Imports what the universal variables hold that the start reads: an
/// inherited global no longer shadows an exported universal variable of
/// the same value (fish-shell issue 5258 and fish-shell issue 5348), and
/// every `_fish_abbr_*` universal variable becomes an abbreviation.
fn import_universal(vars: &EnvStack, global_exported_mode: EnvSetMode) {
    // Do not import variables that have the same name and value as an exported
    // universal variable. See fish-shell issue 5258 and fish-shell issue 5348.
    let globals_to_skip: Vec<WString> = uvars()
        .get_table()
        .iter()
        .filter(|(name, uvar)| {
            uvar.exports()
                && vars
                    .getf(name, EnvMode::GLOBAL_EXPORTED)
                    .is_some_and(|global| global.as_string() == uvar.as_string())
        })
        .map(|(name, _)| name.clone())
        .collect();
    for name in &globals_to_skip {
        vars.remove(name, global_exported_mode);
    }

    // Import any abbreviations from uvars.
    // Note we do not dynamically react to changes.
    let prefix = L!("_fish_abbr_");
    let from_universal = true;
    let mut abbrs = abbrs_get_set();
    for (name, uvar) in uvars().get_table() {
        let Some(escaped_name) = name.strip_prefix(prefix) else {
            continue;
        };
        if let Some(name) = unescape_string(escaped_name, UnescapeStringStyle::Var) {
            let key = name.clone();
            let replacement: WString = join_strings(uvar.as_list(), ' ');
            abbrs.add(Abbreviation::new(
                name,
                key,
                replacement,
                Position::Command,
                from_universal,
            ));
        }
    }
}

/// The start of the variables: imports the inherited environment, sets the
/// variables the Shell states (`USER`, `HOME`, `EUID`, the places, `PATH`,
/// `IFS`, the version, `fish_pid`, `hostname`, `SHLVL`, `PWD`, the terminal's
/// size, the bind mode), and, unless `no_config`, reads the universal
/// variables; with `no_config` a universal variable is set as a global one.
///
/// # Panics
///
/// Where it is called a second time: the inherited environment is read once.
pub fn env_init(paths: &ConfigPaths, no_config: bool) {
    let vars = EnvStack::globals();

    let global_mode = EnvSetMode::new_at_early_startup(EnvMode::GLOBAL);
    let global_exported_mode = EnvSetMode::new_at_early_startup(EnvMode::GLOBAL_EXPORTED);

    let inherited = import_environment(vars, std::env::vars_os().collect(), global_exported_mode);
    assert!(
        INHERITED_VARS.set(inherited).is_ok(),
        "env_init is being called multiple times"
    );

    // Set $USER, $HOME and $EUID
    // This involves going to passwd and stuff.
    vars.set_one(
        L!("EUID"),
        global_mode,
        Uid::effective().as_raw().to_wstring(),
    );
    setup_user(global_exported_mode, vars);

    set_config_paths(vars, paths, global_mode);

    for (name, validated_path) in [
        (FISH_CACHE_DIR, path_get_cache()),
        (FISH_CONFIG_DIR, path_get_config()),
        (FISH_USER_DATA_DIR, path_get_data()),
    ] {
        vars.set_one(name, global_mode, validated_path.path.to_owned());
    }

    // Set up a default PATH
    setup_path(global_exported_mode);

    // Set up $IFS - this used to be in share/config.fish, but really breaks if it isn't done.
    vars.set_one(L!("IFS"), global_mode, "\n \t".into());

    // Ensure this var is present even before an interactive command is run so that if it is used
    // in a function like `fish_prompt` or `fish_right_prompt` it is defined at the time the first
    // prompt is written.
    vars.set_one(
        L!("CMD_DURATION"),
        EnvSetMode::new_at_early_startup(EnvMode::UNEXPORT),
        "0".into(),
    );

    // Set up the version variable.
    let version = str2wcstring(crate::BUILD_VERSION);
    vars.set_one(L!("version"), global_mode, version.clone());
    vars.set_one(L!("FISH_VERSION"), global_mode, version);

    // Set the $fish_pid variable.
    vars.set_one(L!("fish_pid"), global_mode, getpid().as_raw().to_wstring());

    // Set the $hostname variable
    let hostname = hostname_of(gethostname());
    vars.set_one(L!("hostname"), global_mode, hostname);

    // Set up SHLVL variable. Not we can't use vars.get() because SHLVL is read-only, and therefore
    // was not inherited from the environment.
    let inherited_level = std::env::var_os("SHLVL").map(osstr2wcstring);
    if let Some(level) = shell_level(is_interactive_session(), inherited_level.as_deref()) {
        vars.set_one(L!("SHLVL"), global_exported_mode, level);
    }

    // initialize the PWD variable if necessary
    // Note we may inherit a virtual PWD that doesn't match what getcwd would return; respect that
    // if and only if it matches getcwd (fish-shell issue 5647). Note we treat PWD as read-only so
    // it was not set in vars.
    let inherited_pwd = std::env::var_os("PWD").map(osstr2wcstring);
    set_pwd(
        vars,
        inherited_pwd.as_deref().unwrap_or(L!("")),
        global_exported_mode,
    );

    // Initialize termsize variables.
    let termsize = termsize::SHARED_CONTAINER.initialize(vars as &dyn Environment);
    if vars.get_unless_empty(L!("COLUMNS")).is_none() {
        vars.set_one(L!("COLUMNS"), global_mode, termsize.width().to_wstring());
    }
    if vars.get_unless_empty(L!("LINES")).is_none() {
        vars.set_one(L!("LINES"), global_mode, termsize.height().to_wstring());
    }

    // Set fish_bind_mode to "default".
    vars.set_one(FISH_BIND_MODE_VAR, global_mode, "default".into());

    // Allow changes to variables to produce events.
    env_dispatch_init(vars);

    init_input();

    if no_config {
        UVAR_SCOPE_IS_GLOBAL.store(true);
        return;
    }

    // Complain about invalid config paths.
    // HACK: Assume the defaults are correct.
    path_emit_config_directory_messages(vars);

    // Set up universal variables using the default path.
    let callbacks = uvars().initialise().unwrap_or_default();
    for callback in callbacks {
        env_dispatch_var_change(
            VarChangeMilieu {
                is_repainting: false,
                global_or_universal: true,
            },
            &callback.key,
            vars,
        );
    }

    import_universal(vars, global_exported_mode);
}

#[cfg(test)]
mod tests {
    mod results {
        use crate::builtins::SUCCESS;
        use crate::env::{EnvStackSetResult, handle_env_return};
        use crate::io::{IoChain, IoStreams, OutputStream, StringOutputStream};
        use crate::prelude::*;

        /// Verifies: REQ-SHELL-315. Technique: decision-table. Oracle:
        /// fish's own checks, `tests/checks/set.fish` (1 for a read-only
        /// variable, 4 for one not there), and fish 4.10.0's `set` builtin,
        /// the upstream the Shell keeps, for 2 (scope) and 3 (invalid).
        #[test]
        fn each_result_is_set_s_documented_exit_status() {
            let status = |result| crate::builtins::BuiltinResult::from(result);
            assert_eq!(status(EnvStackSetResult::Ok), Ok(SUCCESS));
            assert_eq!(status(EnvStackSetResult::Perm), Err(1));
            assert_eq!(status(EnvStackSetResult::Scope), Err(2));
            assert_eq!(status(EnvStackSetResult::Invalid), Err(3));
            assert_eq!(status(EnvStackSetResult::NotFound), Err(4));
        }

        /// The error `handle_env_return` writes for `result` of setting `x`.
        fn reported(result: EnvStackSetResult) -> WString {
            let mut out = OutputStream::String(StringOutputStream::new());
            let mut error = OutputStream::String(StringOutputStream::new());
            let chain = IoChain::new();
            let mut streams = IoStreams::new(&mut out, &mut error, &chain);
            handle_env_return(result, L!("set"), L!("x"), &mut streams);
            assert!(out.contents().is_empty());
            error.contents().to_owned()
        }

        /// Verifies: REQ-SHELL-315. Technique: decision-table. Oracle:
        /// `doc_src/cmds/set.rst` (a refused change is reported; erasing a
        /// missing variable is silent).
        #[test]
        fn a_refused_change_is_reported_by_its_reason_and_a_success_silently() {
            assert!(reported(EnvStackSetResult::Ok).is_empty());
            assert!(reported(EnvStackSetResult::NotFound).is_empty());
            for (result, reason) in [
                (
                    EnvStackSetResult::Perm,
                    "Tried to change the read-only variable 'x'",
                ),
                (EnvStackSetResult::Scope, "with the wrong scope"),
                (EnvStackSetResult::Invalid, "to an invalid value"),
            ] {
                let said = reported(result).to_string();
                assert!(said.contains(reason), "{said}");
                assert!(said.contains("set"), "{said}");
            }
        }
    }

    mod environments {
        use crate::env::{EnvMode, EnvNull, EnvStack, EnvVar, EnvVarFlags, Environment};
        use crate::prelude::*;
        use crate::tests::prelude::TestEnvironment;

        /// Verifies: REQ-SHELL-314. Technique: partition. Oracle:
        /// fish 4.10.0's manual, the language page (an unset variable has no value; `$PWD`
        /// names the working directory).
        #[test]
        fn the_null_environment_has_no_variable_and_pwd_slash_is_the_root() {
            let null = EnvNull::new();
            assert!(null.get(L!("PATH")).is_none());
            assert_eq!(null.get_names(EnvMode::default()), Vec::<WString>::new());
            assert_eq!(null.get_pwd_slash(), L!("/"));
            assert_eq!(format!("{EnvNull:?}"), "EnvNull");
        }

        /// Verifies: REQ-SHELL-314. Technique: boundary. Oracle:
        /// `doc_src/cmds/set.rst` (a variable of one empty element is empty).
        #[test]
        fn an_empty_variable_is_read_unless_empty_as_none() {
            let mut environment = TestEnvironment::new();
            environment
                .vars
                .insert(L!("EMPTY").to_owned(), WString::new());
            environment
                .vars
                .insert(L!("PWD").to_owned(), L!("/home").to_owned());
            assert!(environment.get(L!("EMPTY")).is_some());
            assert!(environment.get_unless_empty(L!("EMPTY")).is_none());
            assert_eq!(environment.get_pwd_slash(), L!("/home/"));
            environment
                .vars
                .insert(L!("PWD").to_owned(), L!("/").to_owned());
            assert_eq!(environment.get_pwd_slash(), L!("/"));
            let flags = EnvVarFlags::default();
            assert_eq!(
                environment.getf_unless_empty(L!("PWD"), EnvMode::default()),
                Some(EnvVar::new(L!("/").to_owned(), flags))
            );
        }

        /// Verifies: REQ-SHELL-314. Technique: partition. Oracle: invariant:
        /// a stack's debug form names what it is.
        #[test]
        fn a_stack_and_its_snapshot_say_what_they_are_in_debug_form() {
            let stack = EnvStack::new();
            assert!(format!("{stack:?}").starts_with("EnvStack"));
            assert!(format!("{:?}", EnvStack::default()).contains("can_push_pop: true"));
            assert!(format!("{:?}", stack.snapshot()).starts_with("EnvDyn"));
        }
    }

    mod stacks {
        use std::path::PathBuf;

        use atomos_aosh_widestring::wcs2osstring;

        use crate::env::environment::{EnvScoped, UVAR_SCOPE_IS_GLOBAL, uvars};
        use crate::env::{
            EnvMode, EnvSetMode, EnvStack, EnvStackSetResult, Environment as _, Statuses,
        };
        use crate::env_universal_common::default_vars_path;
        use crate::event::Event;
        use crate::prelude::*;
        use crate::tests::prelude::*;

        /// Verifies: REQ-SHELL-321. Technique: state-transition. Oracle:
        /// fish's own `test_env_snapshot`: a snapshot keeps the locals and
        /// `$PWD` it was taken with and sees later global changes.
        #[test]
        fn a_snapshot_keeps_its_locals_and_sees_later_globals() {
            let _serial = serial();
            test_init();
            std::fs::create_dir_all("test/fish_env_snapshot_test/").unwrap();
            let TestParser {
                ref mut parser,
                ref mut pushed_dirs,
            } = TestParser::new();
            parser.pushd(pushed_dirs, "test/fish_env_snapshot_test/");
            let vars = parser.vars();
            vars.push(true);
            let before_pwd = vars.get(L!("PWD")).unwrap().as_string();
            vars.set_one(
                L!("test_env_snapshot_var"),
                EnvSetMode::default(),
                L!("before").to_owned(),
            );
            let snapshot = vars.snapshot();
            vars.set_one(L!("PWD"), EnvSetMode::default(), L!("/newdir").to_owned());
            vars.set_one(
                L!("test_env_snapshot_var"),
                EnvSetMode::default(),
                L!("after").to_owned(),
            );
            vars.set_one(
                L!("test_env_snapshot_var_2"),
                EnvSetMode::default(),
                L!("after").to_owned(),
            );

            // vars should be unaffected by the snapshot
            assert_eq!(vars.get(L!("PWD")).unwrap().as_string(), L!("/newdir"));
            assert_eq!(
                vars.get(L!("test_env_snapshot_var")).unwrap().as_string(),
                L!("after")
            );
            assert_eq!(
                vars.get(L!("test_env_snapshot_var_2")).unwrap().as_string(),
                L!("after")
            );

            // snapshot should have old values of vars
            assert_eq!(snapshot.get(L!("PWD")).unwrap().as_string(), before_pwd);
            assert_eq!(
                snapshot
                    .get(L!("test_env_snapshot_var"))
                    .unwrap()
                    .as_string(),
                L!("before")
            );
            assert_eq!(snapshot.get(L!("test_env_snapshot_var_2")), None);
            assert!(
                snapshot
                    .get_names(EnvMode::LOCAL)
                    .contains(&L!("test_env_snapshot_var").to_owned())
            );
            assert!(snapshot.get_pwd_slash().ends_with('/'));

            // snapshots see global var changes except for perproc like PWD
            vars.set_one(
                L!("test_env_snapshot_var_3"),
                EnvSetMode::new(EnvMode::GLOBAL, false),
                L!("reallyglobal").to_owned(),
            );
            assert_eq!(
                vars.get(L!("test_env_snapshot_var_3")).unwrap().as_string(),
                L!("reallyglobal")
            );
            assert_eq!(
                snapshot
                    .get(L!("test_env_snapshot_var_3"))
                    .unwrap()
                    .as_string(),
                L!("reallyglobal")
            );
            vars.remove(
                L!("test_env_snapshot_var_3"),
                EnvSetMode::new(EnvMode::GLOBAL, false),
            );

            vars.pop(false);
            parser.popd(pushed_dirs);
        }

        /// Verifies: REQ-SHELL-314. Technique: partition. Oracle:
        /// fish 4.10.0's manual, the language page ("Variable scope": the global scope cannot
        /// be pushed or popped).
        #[test]
        #[should_panic(expected = "push/pop not allowed on global stack")]
        fn the_global_stack_refuses_a_push() {
            EnvStack::globals().push(true);
        }

        /// Verifies: REQ-SHELL-314. Technique: partition. Oracle:
        /// fish 4.10.0's manual, the language page ("Variable scope").
        #[test]
        #[should_panic(expected = "push/pop not allowed on global stack")]
        fn the_global_stack_refuses_a_pop() {
            EnvStack::globals().pop(false);
        }

        /// Verifies: REQ-SHELL-314. Technique: boundary. Oracle: invariant:
        /// a stack's outermost local scope stays.
        #[test]
        #[should_panic(expected = "Attempt to pop last local scope")]
        fn popping_the_last_local_scope_is_refused() {
            EnvStack::new().pop(false);
        }

        /// Verifies: REQ-SHELL-316. Technique: partition. Oracle:
        /// fish 4.10.0's manual, the language page ("PATH variables": an empty element of
        /// `PATH` or `CDPATH` is the current directory, `.`; `$PWD` and
        /// `$HOME` are canonical).
        #[test]
        fn path_s_empty_elements_read_as_dot_and_home_is_canonical() {
            let _serial = serial();
            test_init();
            let vars = EnvStack::new();
            let local = EnvSetMode::new(EnvMode::LOCAL, false);
            vars.set_one(L!("CDPATH"), local, L!("/a::/b:").to_owned());
            assert_eq!(
                vars.get(L!("CDPATH")).unwrap().as_list(),
                [L!("/a"), L!("."), L!("/b"), L!(".")]
            );
            vars.set_one(L!("HOME"), local, L!("//home//person/").to_owned());
            assert_eq!(
                vars.get(L!("HOME")).unwrap().as_string(),
                L!("/home/person")
            );
            vars.set(
                L!("HOME"),
                local,
                vec![L!("//a").to_owned(), L!("//b").to_owned()],
            );
            assert_eq!(
                vars.get(L!("HOME")).unwrap().as_list(),
                [L!("//a"), L!("//b")]
            );
        }

        /// Verifies: REQ-SHELL-318. Technique: state-transition. Oracle:
        /// fish 4.10.0's manual, the language page (`$status` and `$pipestatus` of the last
        /// job; a child stack starts with its parent's).
        #[test]
        fn statuses_set_are_read_back_and_a_child_starts_with_them() {
            let vars = EnvStack::new();
            vars.set_last_statuses(Statuses {
                status: 5,
                kill_signal: None,
                pipestatus: vec![4, 5],
            });
            assert_eq!(vars.last_status(), 5);
            assert_eq!(vars.last_statuses().pipestatus, vec![4, 5]);
            let child = vars.create_child(false);
            assert_eq!(child.last_status(), 5);
        }

        /// Verifies: REQ-SHELL-315. Technique: state-transition. Oracle:
        /// fish's own checks, `tests/checks/set.fish` (`set -e`: 4 where
        /// the variable is not there, 1 where it is read-only and kept).
        #[test]
        fn erasing_reports_a_missing_or_read_only_variable() {
            let _serial = serial();
            test_init();
            let vars = EnvStack::new();
            let local = EnvSetMode::new(EnvMode::LOCAL, false);
            let person = EnvSetMode::new_with(EnvMode::default(), true, false);
            vars.set_one(L!("aosh_test_erase"), local, L!("1").to_owned());
            assert_eq!(
                vars.remove(L!("aosh_test_erase"), local),
                EnvStackSetResult::Ok
            );
            assert_eq!(
                vars.remove(L!("aosh_test_erase"), local),
                EnvStackSetResult::NotFound
            );
            assert_eq!(vars.remove(L!("status"), person), EnvStackSetResult::Perm);
        }

        /// Verifies: REQ-SHELL-314. Technique: partition. Oracle:
        /// fish 4.10.0's manual, the language page (`$argv`: the arguments, local).
        #[test]
        fn argv_is_set_in_the_innermost_local_scope() {
            let vars = EnvStack::new();
            vars.set_argv(vec![L!("a").to_owned(), L!("b").to_owned()], false);
            assert_eq!(
                vars.getf(L!("argv"), EnvMode::LOCAL).unwrap().as_list(),
                [L!("a"), L!("b")]
            );
            assert!(vars.getf(L!("argv"), EnvMode::GLOBAL).is_none());
        }

        /// Verifies: REQ-SHELL-317. Technique: state-transition. Oracle:
        /// fish 4.10.0's manual, the language page ("Exporting variables": a child is
        /// started with the exported variables, as `name=value`).
        #[test]
        fn a_stack_exports_its_exported_variables_to_a_child() {
            let _serial = serial();
            test_init();
            let vars = EnvStack::new();
            let exported = EnvSetMode::new(EnvMode::LOCAL_EXPORTED, false);
            vars.set_one(L!("AOSH_TEST_EXPORT"), exported, L!("one").to_owned());
            let first = vars.export_array();
            let entries = |array: &crate::null_terminated_array::OwningNullTerminatedArray| {
                array
                    .iter()
                    .map(|entry| entry.to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
            };
            assert!(entries(&first).contains(&"AOSH_TEST_EXPORT=one".to_owned()));
            assert!(std::sync::Arc::ptr_eq(&first, &vars.export_array()));
        }

        /// Verifies: REQ-SHELL-314. Technique: state-transition. Oracle:
        /// fish 4.10.0's manual, the language page ("Universal variables": a universal
        /// variable is shared with every Shell of the person through its
        /// file; another Shell's change, and its erasure, arrive as
        /// variable events) and `doc_src/cmds/set.rst` (`set -U`, `set -eU`).
        #[test]
        fn universal_changes_are_synchronised_through_their_file() {
            /// The global universal variables are bound to their file once.
            static BOUND: std::sync::Once = std::sync::Once::new();
            let _serial = serial();
            test_init();
            let vars = EnvStack::new();
            let universal = EnvSetMode::new(EnvMode::UNIVERSAL, false);

            // A Shell started with no configuration keeps no universal
            // variables, and synchronises nothing.
            UVAR_SCOPE_IS_GLOBAL.store(true);
            assert_eq!(vars.universal_sync(true, false), Vec::<Event>::new());
            UVAR_SCOPE_IS_GLOBAL.store(false);

            BOUND.call_once(|| {
                let _found = uvars().initialise();
            });
            let path = PathBuf::from(wcs2osstring(&default_vars_path()));
            assert_eq!(vars.universal_sync(false, false), Vec::<Event>::new());

            vars.set_one(L!("aosh_test_own"), universal, L!("mine").to_owned());
            std::fs::write(
                &path,
                "# VERSION: 3.0\nSETUVAR aosh_test_external:outside\n",
            )
            .unwrap();
            let events = vars.universal_sync(false, false);
            assert!(
                events.contains(&Event::variable_set(L!("aosh_test_external").to_owned())),
                "{events:?}"
            );
            assert_eq!(
                vars.getf(L!("aosh_test_external"), EnvMode::UNIVERSAL)
                    .map(|var| var.as_string()),
                Some(L!("outside").to_owned())
            );
            let written = std::fs::read_to_string(&path).unwrap();
            assert!(written.contains("aosh_test_own:mine"), "{written}");

            std::fs::write(&path, "# VERSION: 3.0\nSETUVAR aosh_test_own:mine\n").unwrap();
            let events = vars.universal_sync(true, false);
            assert!(
                events.contains(&Event::variable_erase(L!("aosh_test_external").to_owned())),
                "{events:?}"
            );
            assert_eq!(
                vars.remove(L!("aosh_test_own"), universal),
                EnvStackSetResult::Ok
            );
            let _events = vars.universal_sync(false, false);
            assert!(vars.getf(L!("aosh_test_own"), EnvMode::UNIVERSAL).is_none());
        }

        /// Verifies: REQ-SHELL-314. Technique: state-transition. Oracle:
        /// fish 4.10.0's manual, the language page ("Variable scope": an inner block's
        /// scope sees its outer block's locals; a variable set in a scope
        /// ends with it).
        #[test]
        fn an_inner_scope_sees_outer_locals_and_its_own_end_with_it() {
            let _serial = serial();
            test_init();
            let vars = EnvStack::globals().create_child(true);
            let local = EnvSetMode::new(EnvMode::LOCAL, false);
            vars.set_one(L!("aosh_test_outer"), local, L!("o").to_owned());
            vars.push(false);
            vars.set_one(L!("aosh_test_inner"), local, L!("i").to_owned());
            assert!(vars.get(L!("aosh_test_outer")).is_some());
            assert!(
                vars.get_names(EnvMode::LOCAL)
                    .contains(&L!("aosh_test_inner").to_owned())
            );
            vars.pop(false);
            assert!(vars.get(L!("aosh_test_inner")).is_none());
            assert!(vars.get(L!("aosh_test_outer")).is_some());
        }

        /// Verifies: REQ-SHELL-401. Technique: boundary. Oracle:
        /// fish 4.10.0's manual, the language page (`$PWD` names the working directory;
        /// where none can be read it is empty, with an error logged).
        #[test]
        fn pwd_is_empty_where_the_working_directory_cannot_be_read() {
            let _serial = serial();
            test_init();
            let vars = EnvStack::new();
            let back = std::env::current_dir().unwrap();
            let gone = back.join("aosh_test_gone");
            std::fs::create_dir_all(&gone).unwrap();
            std::env::set_current_dir(&gone).unwrap();
            std::fs::remove_dir(&gone).unwrap();
            vars.set_pwd_from_getcwd();
            std::env::set_current_dir(&back).unwrap();
            assert!(vars.get(L!("PWD")).is_some_and(|var| var.is_empty()));
            assert_eq!(vars.get_pwd_slash(), L!("/"));
            vars.set_pwd_from_getcwd();
            assert!(vars.get_pwd_slash().ends_with('/'));
        }

        /// Verifies: REQ-SHELL-321. Technique: partition. Oracle: invariant:
        /// a snapshot's debug form names what it is.
        #[test]
        fn a_scoped_snapshot_says_what_it_is_in_debug_form() {
            let vars = EnvStack::new();
            let scoped =
                EnvScoped::from_impl(vars.inner.with_lock(|imp, lock| imp.base.snapshot(lock)));
            assert!(format!("{scoped:?}").starts_with("EnvScoped"));
        }
    }

    mod start {
        use std::ffi::OsString;

        use atomos_aosh_widestring::str2wcstring;
        use nix::unistd::{Gid, Uid, User};

        use crate::env::config_paths::ConfigPaths;
        use crate::env::environment::{
            FALLBACK_PATH, hostname_of, import_environment, import_universal, set_config_paths,
            set_home_from, set_pwd, setup_path, setup_user, setup_user_from, shell_level,
        };
        use crate::env::r#impl::environment::uvars;
        use crate::env::{EnvMode, EnvSetMode, EnvStack, EnvVar, EnvVarFlags, Environment as _};
        use crate::prelude::*;
        use crate::tests::prelude::*;
        use crate::wutil::wgetcwd;

        /// The global exported mode of the start.
        fn exported() -> EnvSetMode {
            EnvSetMode::new_at_early_startup(EnvMode::GLOBAL_EXPORTED)
        }

        /// Verifies: REQ-SHELL-319. Technique: partition. Oracle:
        /// fish 4.10.0's manual, the language page ("Exporting variables": the inherited
        /// environment is imported as global exported variables; the first
        /// entry of a name wins, fish-shell issue 2784; electric variables and
        /// `fish_user_paths` are not imported).
        #[test]
        fn the_inherited_environment_is_imported_but_electric_names() {
            let _serial = serial();
            test_init();
            let vars = EnvStack::globals();
            let entries = [
                ("AOSH_TEST_IMPORT", "first"),
                ("AOSH_TEST_IMPORT", "second"),
                ("status", "9"),
                ("fish_user_paths", "/x"),
            ]
            .map(|(name, value)| (OsString::from(name), OsString::from(value)));
            let inherited = import_environment(vars, entries.into(), exported());
            let imported = vars.getf(L!("AOSH_TEST_IMPORT"), EnvMode::GLOBAL_EXPORTED);
            assert_eq!(
                imported.map(|var| var.as_string()),
                Some(L!("first").to_owned())
            );
            assert!(vars.getf(L!("fish_user_paths"), EnvMode::GLOBAL).is_none());
            assert_eq!(inherited.get(L!("status")), Some(&L!("9").to_owned()));
            assert_eq!(inherited.len(), 3);
            vars.remove(L!("AOSH_TEST_IMPORT"), exported());
        }

        /// Verifies: REQ-SHELL-399. Technique: decision-table. Oracle:
        /// fish 4.10.0's manual, the language page (`SHLVL`: an interactive Shell counts one
        /// more than it inherited).
        #[test]
        fn an_interactive_shell_counts_one_level_more() {
            let level = |interactive, inherited: Option<&str>| {
                shell_level(interactive, inherited.map(str2wcstring).as_deref())
                    .map(|level| level.to_string())
            };
            assert_eq!(level(true, None).as_deref(), Some("1"));
            assert_eq!(level(true, Some("2")).as_deref(), Some("3"));
            assert_eq!(level(true, Some("-1")).as_deref(), Some("1"));
            assert_eq!(level(true, Some("x")).as_deref(), Some("1"));
            assert_eq!(level(false, Some("x")).as_deref(), Some("x"));
            assert_eq!(level(false, None), None);
        }

        /// Verifies: REQ-SHELL-398. Technique: decision-table. Oracle:
        /// invariant: an inherited `PATH` is kept and none is replaced by the
        /// fallback (whose value the program test of the Shell's harness crate,
        /// the plan's D1, holds to `getconf PATH`).
        #[test]
        fn without_an_inherited_path_the_utilities_path_is_set() {
            let _serial = serial();
            test_init();
            let vars = EnvStack::globals();
            let kept = vars.getf(L!("PATH"), EnvMode::GLOBAL);
            vars.remove(L!("PATH"), exported());
            setup_path(exported());
            let path = vars.getf(L!("PATH"), EnvMode::GLOBAL_EXPORTED);
            assert_eq!(
                path.map(|var| var.as_list().to_vec()),
                Some(FALLBACK_PATH.to_vec())
            );
            vars.set_one(L!("PATH"), exported(), L!("/inherited").to_owned());
            setup_path(exported());
            assert_eq!(
                vars.get(L!("PATH")).map(|var| var.as_string()),
                Some(L!("/inherited").to_owned())
            );
            restore(vars, L!("PATH"), kept);
        }

        /// Verifies: REQ-SHELL-401. Technique: decision-table. Oracle:
        /// fish 4.10.0's manual, the language page (`$PWD`: an inherited `PWD` is kept only
        /// where it is absolute and names the working directory).
        #[test]
        fn an_inherited_pwd_is_kept_only_where_it_names_the_working_directory() {
            let _serial = serial();
            test_init();
            let vars = EnvStack::new();
            let cwd = wgetcwd();
            for inherited in [L!(""), L!("relative"), L!("/nonexistent/aosh")] {
                set_pwd(&vars, inherited, exported());
                assert_eq!(
                    vars.get(L!("PWD")).map(|var| var.as_string()),
                    Some(cwd.clone())
                );
            }
            let mut slashed = cwd.clone();
            slashed.push_str("/.");
            set_pwd(&vars, &slashed, exported());
            assert_eq!(
                vars.get(L!("PWD")).map(|var| var.as_string()),
                Some(slashed)
            );
        }

        /// A passwd entry of the running user named `name` with the home
        /// directory `dir`.
        fn entry(name: &str, dir: &str) -> User {
            User {
                name: name.to_owned(),
                passwd: c"x".to_owned(),
                uid: Uid::effective(),
                gid: Gid::effective(),
                gecos: c"".to_owned(),
                dir: dir.into(),
                shell: "/bin/sh".into(),
            }
        }

        /// Sets the global `name` back to `kept`, or removes it where there
        /// was none: an empty `PATH` left behind would find no command for
        /// every later test of the process.
        fn restore(vars: &EnvStack, name: &wstr, kept: Option<EnvVar>) {
            match kept {
                Some(var) => {
                    vars.set(name, exported(), var.as_list().to_vec());
                }
                None => {
                    vars.remove(name, exported());
                }
            }
        }

        /// Verifies: REQ-SHELL-397. Technique: decision-table. Oracle:
        /// fish 4.10.0's manual, the language page (`HOME`: kept where set, else the passwd
        /// entry's home directory, empty where it names none).
        #[test]
        fn home_comes_from_the_passwd_entry_only_where_it_is_unset() {
            let vars = EnvStack::new();
            let local = EnvSetMode::new(EnvMode::LOCAL_EXPORTED, false);
            let home = |vars: &EnvStack| vars.get(L!("HOME")).map(|var| var.as_string());
            vars.set_one(L!("HOME"), local, L!("/kept").to_owned());
            set_home_from(&entry("a", "/passwd"), local, &vars);
            assert_eq!(home(&vars), Some(L!("/kept").to_owned()));
            vars.set_empty(L!("HOME"), local);
            set_home_from(&entry("a", "/passwd"), local, &vars);
            assert_eq!(home(&vars), Some(L!("/passwd").to_owned()));
            vars.set_empty(L!("HOME"), local);
            set_home_from(&entry("a", ""), local, &vars);
            assert!(vars.get(L!("HOME")).is_some_and(|var| var.is_empty()));
        }

        /// Verifies: REQ-SHELL-397. Technique: decision-table. Oracle:
        /// fish 4.10.0's manual, the language page (`USER` and `HOME` from the passwd entry
        /// of the effective user; a `USER` naming another user's entry is
        /// replaced; with no entry `HOME` is empty).
        #[test]
        fn user_and_home_are_the_effective_user_s() {
            let _serial = serial();
            test_init();
            let vars = EnvStack::globals();
            let kept = [L!("USER"), L!("HOME")].map(|name| vars.getf(name, EnvMode::GLOBAL));
            let read = |name| vars.get(name).map(|var| var.as_string());
            let other = |_: &str| {
                let mut entry = entry("other", "/other");
                entry.uid = Uid::from_raw(Uid::effective().as_raw().wrapping_add(1));
                Some(entry)
            };
            for (user, by_name) in [(None, None), (Some("other"), other(""))] {
                match user {
                    Some(user) => vars.set_one(L!("USER"), exported(), str2wcstring(user)),
                    None => vars.remove(L!("USER"), exported()),
                };
                vars.remove(L!("HOME"), exported());
                setup_user_from(
                    exported(),
                    vars,
                    |_| by_name,
                    |_| Some(entry("own", "/own")),
                );
                assert_eq!(read(L!("USER")), Some(L!("own").to_owned()));
                assert_eq!(read(L!("HOME")), Some(L!("/own").to_owned()));
            }
            vars.set_one(L!("USER"), exported(), L!("named").to_owned());
            vars.remove(L!("HOME"), exported());
            setup_user_from(
                exported(),
                vars,
                |name| Some(entry(name, "/named")),
                |_| None,
            );
            assert_eq!(read(L!("HOME")), Some(L!("/named").to_owned()));
            vars.remove(L!("USER"), exported());
            vars.remove(L!("HOME"), exported());
            setup_user_from(exported(), vars, |_| None, |_| None);
            assert!(vars.get(L!("HOME")).is_some_and(|var| var.is_empty()));
            vars.set_one(L!("HOME"), exported(), L!("/set").to_owned());
            setup_user_from(exported(), vars, |_| None, |_| None);
            assert_eq!(read(L!("HOME")), Some(L!("/set").to_owned()));
            vars.set_one(L!("USER"), exported(), L!("aosh-no-such-user").to_owned());
            setup_user(exported(), vars);
            assert!(read(L!("USER")).is_some());
            let [user, home] = kept;
            restore(vars, L!("USER"), user);
            restore(vars, L!("HOME"), home);
        }

        /// Verifies: REQ-SHELL-403. Technique: partition. Oracle:
        /// fish 4.10.0's manual, the language page ("Special variables": the `__fish_*_dir`
        /// variables name the places the Shell found; one it found none of
        /// is empty).
        #[test]
        fn the_places_found_are_stated_as_the_fish_dir_variables() {
            let _serial = serial();
            test_init();
            let vars = EnvStack::globals();
            let names = [
                L!("__fish_sysconf_dir"),
                L!("__fish_bin_dir"),
                L!("__fish_data_dir"),
                L!("__fish_man_dir"),
                L!("__fish_help_dir"),
            ];
            let kept = names.map(|name| vars.getf(name, EnvMode::GLOBAL));
            let paths = ConfigPaths {
                sysconf: "/etc/aosh".into(),
                bin: Some("/usr/bin".into()),
                data: Some("/usr/share/aosh".into()),
                man: None,
                doc: None,
            };
            let global = EnvSetMode::new_at_early_startup(EnvMode::GLOBAL);
            set_config_paths(vars, &paths, global);
            let read = names.map(|name| vars.get(name).map(|var| var.as_string()));
            assert_eq!(
                read,
                [
                    Some(L!("/etc/aosh").to_owned()),
                    Some(L!("/usr/bin").to_owned()),
                    Some(L!("/usr/share/aosh").to_owned()),
                    Some(WString::new()),
                    Some(WString::new()),
                ]
            );
            for (name, value) in names.into_iter().zip(kept) {
                vars.set(
                    name,
                    global,
                    value.map_or_else(Vec::new, |var| var.as_list().to_vec()),
                );
            }
        }

        /// Verifies: REQ-SHELL-407. Technique: partition. Oracle:
        /// `doc_src/cmds/abbr.rst` (an abbreviation kept in a universal
        /// `_fish_abbr_` variable is read at the start; fish's own
        /// variable-name escaping, under which a lone `_` at the end
        /// unescapes to nothing).
        #[test]
        fn universal_abbreviations_are_imported() {
            let _serial = serial();
            test_init();
            let plain = EnvVarFlags::default();
            uvars().set(
                L!("_fish_abbr_aoshtestabbr"),
                EnvVar::new(L!("echo abbreviated").to_owned(), plain),
            );
            uvars().set(
                L!("_fish_abbr_aosh_"),
                EnvVar::new(L!("never").to_owned(), plain),
            );
            import_universal(EnvStack::globals(), exported());
            let mut abbreviations = crate::abbrs::abbrs_get_set();
            let found: Vec<_> = abbreviations
                .list()
                .iter()
                .map(|abbreviation| {
                    (
                        abbreviation.name.clone(),
                        abbreviation.replacement.clone(),
                        abbreviation.from_universal,
                    )
                })
                .collect();
            assert!(found.contains(&(
                L!("aoshtestabbr").to_owned(),
                L!("echo abbreviated").to_owned(),
                true
            )));
            assert!(
                !found
                    .iter()
                    .any(|(_, replacement, _)| replacement == L!("never"))
            );
            assert!(abbreviations.erase(L!("aoshtestabbr"), &[]));
            drop(abbreviations);
            for name in [L!("_fish_abbr_aosh_"), L!("_fish_abbr_aoshtestabbr")] {
                assert!(uvars().remove(name));
            }
        }

        /// Verifies: REQ-SHELL-409. Technique: decision-table. Oracle:
        /// fish-shell issue 5258 and fish-shell issue 5348 (an inherited
        /// global equal in value to an exported universal variable of its
        /// name is not kept; one of another value is).
        #[test]
        fn an_inherited_global_equal_to_an_exported_universal_one_is_dropped() {
            let _serial = serial();
            test_init();
            let vars = EnvStack::globals();
            let exported_flags = EnvVarFlags {
                exported: true,
                ..EnvVarFlags::default()
            };
            uvars().set(
                L!("AOSH_TEST_SHADOWED"),
                EnvVar::new(L!("same").to_owned(), exported_flags),
            );
            uvars().set(
                L!("AOSH_TEST_DIFFERENT"),
                EnvVar::new(L!("universal").to_owned(), exported_flags),
            );
            uvars().set(
                L!("aosh_test_unexported"),
                EnvVar::new(L!("x").to_owned(), EnvVarFlags::default()),
            );
            vars.set_one(L!("AOSH_TEST_SHADOWED"), exported(), L!("same").to_owned());
            vars.set_one(
                L!("AOSH_TEST_DIFFERENT"),
                exported(),
                L!("global").to_owned(),
            );
            vars.set_one(L!("aosh_test_unexported"), exported(), L!("x").to_owned());
            import_universal(vars, exported());
            assert!(
                vars.getf(L!("AOSH_TEST_SHADOWED"), EnvMode::GLOBAL)
                    .is_none()
            );
            assert!(
                vars.getf(L!("AOSH_TEST_DIFFERENT"), EnvMode::GLOBAL)
                    .is_some()
            );
            assert!(
                vars.getf(L!("aosh_test_unexported"), EnvMode::GLOBAL)
                    .is_some()
            );
            for name in [
                L!("AOSH_TEST_SHADOWED"),
                L!("AOSH_TEST_DIFFERENT"),
                L!("aosh_test_unexported"),
            ] {
                assert!(uvars().remove(name));
            }
            for name in [L!("AOSH_TEST_DIFFERENT"), L!("aosh_test_unexported")] {
                vars.remove(name, exported());
            }
        }

        /// Verifies: REQ-SHELL-405. Technique: partition. Oracle: POSIX
        /// `gethostname` and the coordinator's ruling 7 (the program names
        /// itself `aosh` where the system names no host).
        #[test]
        fn hostname_is_the_system_s_or_aosh_where_it_names_none() {
            assert_eq!(hostname_of(Ok(OsString::from("box"))), L!("box"));
            assert_eq!(hostname_of(Err(nix::errno::Errno::EFAULT)), L!("aosh"));
        }
    }
}
