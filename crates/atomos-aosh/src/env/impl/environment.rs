// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/env/impl/environment.rs`; its nodes' contents
//! behind mutexes instead of unsafe cells, its names by atomos's rules and its
//! items documented.
//!
//! The stack of variable scopes behind the parser's variables: the local
//! scopes of blocks and functions, the global scope shared by every stack,
//! the universal variables, and the array of exported variables a child
//! process is started with (fish 4.10.0's manual, the language page, "Variable scope").
//!
//! Every scope is a node that stacks may share, so one lock, `ENV_LOCK`,
//! is held around every operation on any of them; an [`EnvLockGuard`]
//! proves it is held. A node's contents sit behind a mutex of their own,
//! taken only while the guard is held (so never contended): that makes the
//! sharing safe Rust where fish asserted it (`unsafe impl Sync`), at the
//! cost of one uncontended lock and release per node visited.

use std::cell::Cell;
use std::collections::HashSet;
use std::ffi::CString;
use std::marker::PhantomData;
use std::mem;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};

use atomos_aosh_widestring::wcs2zstring;
use nix::sys::stat::{Mode, umask};

use super::var::{ELECTRIC_VARIABLES, ElectricVar, is_read_only};
use crate::env::{
    EnvMode, EnvSetMode, EnvStackSetResult, EnvVar, EnvVarFlags, PATH_ARRAY_SEP, Statuses, VarTable,
};
use crate::env_universal_common::EnvUniversal;
use crate::flog::flog;
use crate::global_safety::RelaxedAtomicBool;
use crate::null_terminated_array::OwningNullTerminatedArray;
use crate::prelude::*;
use crate::threads::is_forked_child;
use crate::wutil::fish_wcstol_radix;

/// Takes `mutex`, also where a thread panicked while it held it: what a
/// panicking holder left is what fish's unlocked cells kept, and no lock
/// here guards an invariant a panic could break halfway.
fn lock_whole<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Getter for universal variables.
/// This is typically initialized in `env_init()`, and is considered empty before then.
pub(in crate::env) fn uvars() -> MutexGuard<'static, EnvUniversal> {
    /// Universal variables instance.
    static UVARS: LazyLock<Mutex<EnvUniversal>> = LazyLock::new(|| Mutex::new(EnvUniversal::new()));
    lock_whole(&UVARS)
}

/// Whether we were launched with `no_config`; in this case setting a uvar instead sets a global.
pub(in crate::env) static UVAR_SCOPE_IS_GLOBAL: RelaxedAtomicBool = RelaxedAtomicBool::new(false);

/// Apply the pathvar behavior, splitting about colons.
pub(in crate::env) fn colon_split<T: AsRef<wstr>>(values: &[T]) -> Vec<WString> {
    values
        .iter()
        .flat_map(|value| value.as_ref().split(PATH_ARRAY_SEP).map(ToOwned::to_owned))
        .collect()
}

/// Return true if a variable should become a path variable by default. See fish-shell issue 436.
fn variable_should_auto_pathvar(name: &wstr) -> bool {
    name.ends_with("PATH") || name.ends_with("_DIRS") || name == "LANGUAGE"
}

/// We cache our null-terminated export list. However an exported variable may change for lots of
/// reasons: popping a scope, a modified universal variable, etc. We thus have a monotone counter.
/// Every time an exported variable changes in a node, it acquires the next generation. 0 is a
/// sentinel that indicates that the node contains no exported variables.
type ExportGeneration = u64;

/// The next export generation, after every one handed out before.
fn next_export_generation() -> ExportGeneration {
    static GENERATION: AtomicU64 = AtomicU64::new(0);
    1 + GENERATION.fetch_add(1, Ordering::Relaxed)
}

/// Sets the process's file mode creation mask from `$umask`'s one value,
/// an octal number from 0 to 777 (`doc_src/cmds/umask.rst`).
fn set_umask(values: &[WString]) -> EnvStackSetResult {
    let [value] = values else {
        return EnvStackSetResult::Invalid;
    };
    if value.is_empty() {
        return EnvStackSetResult::Invalid;
    }
    let Ok(mask) = fish_wcstol_radix(value, 8) else {
        return EnvStackSetResult::Invalid;
    };
    let Some(mask) = libc::mode_t::try_from(mask)
        .ok()
        .filter(|mask| *mask <= 0o777)
    else {
        return EnvStackSetResult::Invalid;
    };
    // Do not actually create a umask variable. On env_stack_t::get() it will be calculated.
    umask(Mode::from_bits_truncate(mask));
    EnvStackSetResult::Ok
}

/// A query for environment variables.
#[expect(
    clippy::struct_excessive_bools,
    reason = "one flag per scope `set` may name, any combination of which a query may ask"
)]
struct Query {
    /// Whether any scopes were specified.
    has_scope: bool,

    /// Whether to search the local scopes.
    local: bool,
    /// Whether to search the function's outermost scope.
    function: bool,
    /// Whether to search the global scope.
    global: bool,
    /// Whether to search the universal variables.
    universal: bool,

    /// Whether to restrict the search to exported or unexported variables.
    export: Option<bool>,

    /// Whether pathvar or unpathvar was set.
    pathvar: Option<bool>,

    /// Whether this is a "user" set.
    user: bool,
}

impl From<EnvMode> for Query {
    fn from(mode: EnvMode) -> Self {
        Self::new(mode, false)
    }
}

impl From<EnvSetMode> for Query {
    fn from(mode: EnvSetMode) -> Self {
        Self::new(mode.mode, mode.user)
    }
}

impl Query {
    /// Creates a `Query` from env mode flags.
    fn new(mode: EnvMode, user: bool) -> Self {
        let has_scope = mode.local || mode.function || mode.global || mode.universal;
        Query {
            has_scope,
            local: !has_scope || mode.local,
            function: !has_scope || mode.function,
            global: !has_scope || mode.global,
            universal: !has_scope || mode.universal,

            export: mode.export,
            pathvar: mode.pathvar,

            user,
        }
    }

    /// Returns whether an environment variable matches the query's export criteria.
    fn export_matches(&self, var: &EnvVar) -> bool {
        self.export.is_none_or(|export| var.exports() == export)
    }

    /// Returns whether an environment variable matches the query's path variable criteria.
    fn pathvar_matches(&self, var: &EnvVar) -> bool {
        self.pathvar
            .is_none_or(|pathvar| pathvar == var.is_pathvar())
    }
}

/// One level in the function variable stack.
struct EnvNode {
    /// Variable table.
    env: VarTable,

    /// Does this node imply a new variable scope? If yes, all non-global variables below this one
    /// in the stack are invisible. If `new_scope` is set for the global variable node, the universe
    /// will explode.
    new_scope: bool,

    /// The export generation. If this is nonzero, then we contain a variable that is exported to
    /// subshells, or redefines a variable to not be exported.
    export_generation: ExportGeneration,

    /// Next scope to search. This is None if this node establishes a new scope.
    next: Option<EnvNodeRef>,
}

impl EnvNode {
    /// The variable `key` of this scope.
    fn find_entry(&self, key: &wstr) -> Option<EnvVar> {
        self.env.get(key).cloned()
    }

    /// Return whether this node has ever exported or unexported a variable.
    fn exports(&self) -> bool {
        self.export_generation > 0
    }

    /// Marks that an exported variable of this node changed.
    fn changed_exported(&mut self) {
        self.export_generation = next_export_generation();
    }
}

/// A reference to an [`EnvNode`], which different stacks may share. Its
/// contents are borrowed only with an [`EnvLockGuard`] at hand, so that
/// the node's own mutex is never contended.
#[derive(Clone)]
struct EnvNodeRef(Arc<Mutex<EnvNode>>);

impl EnvNodeRef {
    /// A node of no variables, a new scope where `is_new_scope` is set,
    /// with `next` the scope searched after it.
    fn new(is_new_scope: bool, next: Option<EnvNodeRef>) -> EnvNodeRef {
        EnvNodeRef(Arc::new(Mutex::new(EnvNode {
            env: VarTable::new(),
            new_scope: is_new_scope,
            export_generation: 0,
            next,
        })))
    }

    /// The node's contents, borrowed under `ENV_LOCK`. A caller holds no
    /// other borrow of the same node meanwhile (the mutex is not
    /// re-entrant).
    fn borrow<'a>(&'a self, _lock: &'a EnvLockGuard) -> MutexGuard<'a, EnvNode> {
        lock_whole(&self.0)
    }

    /// Return whether this points at the same value as another node.
    fn ptr_eq(&self, other: &EnvNodeRef) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    /// The variable `key` of this scope.
    fn find_entry(&self, lock: &EnvLockGuard, key: &wstr) -> Option<EnvVar> {
        self.borrow(lock).find_entry(key)
    }

    /// The scope searched after this one.
    fn next(&self, lock: &EnvLockGuard) -> Option<EnvNodeRef> {
        self.borrow(lock).next.clone()
    }

    /// This node and the ones searched after it, in order.
    fn iter(&self, lock: &EnvLockGuard) -> impl Iterator<Item = EnvNodeRef> {
        std::iter::successors(Some(self.clone()), move |node| node.next(lock))
    }

    /// The outermost scope of the function whose innermost scope this is:
    /// the first new scope after this node, or the last node of the chain.
    fn function_scope(&self, lock: &EnvLockGuard) -> EnvNodeRef {
        let mut node = self.clone();
        while let Some(next_node) = node.next(lock) {
            node = next_node;
            if node.borrow(lock).new_scope {
                break;
            }
        }
        node
    }
}

/// The global scope, which every stack shares.
static GLOBAL_NODE: LazyLock<EnvNodeRef> = LazyLock::new(|| EnvNodeRef::new(false, None));

/// Recursive helper to snapshot a series of nodes.
fn copy_node_chain(node: &EnvNodeRef, lock: &EnvLockGuard) -> EnvNodeRef {
    let next = node
        .next(lock)
        .as_ref()
        .map(|node| copy_node_chain(node, lock));
    let node = node.borrow(lock);
    let new_node = EnvNode {
        env: node.env.clone(),
        export_generation: node.export_generation,
        new_scope: node.new_scope,
        next,
    };
    EnvNodeRef(Arc::new(Mutex::new(new_node)))
}

/// A struct wrapping up parser-local variables. These are conceptually variables that differ in
/// different fish internal processes.
#[derive(Clone, Default)]
pub(super) struct PerprocData {
    /// The working directory, `$PWD`.
    pub(super) pwd: WString,
    /// The last job's statuses, `$status` and `$pipestatus`.
    pub(super) statuses: Statuses,
}

/// A view of the scopes: the local ones, the global one, and what differs
/// per parser (the working directory and the last statuses).
#[derive(Clone)]
pub(in crate::env) struct EnvScopedImpl {
    /// A linked list of scopes.
    locals: EnvNodeRef,

    /// Global scopes. There is no parent here.
    globals: EnvNodeRef,

    /// Per process data.
    pub(super) perproc_data: PerprocData,

    /// Exported variable array used by execv.
    export_array: Option<Arc<OwningNullTerminatedArray>>,

    /// Cached list of export generations corresponding to the above `export_array`.
    /// If this differs from the current export generations then we need to regenerate the array.
    export_array_generations: Vec<ExportGeneration>,
}

impl EnvScopedImpl {
    /// Creates a new `EnvScopedImpl` with the specified local and global scopes.
    fn new(locals: EnvNodeRef, globals: EnvNodeRef) -> Self {
        EnvScopedImpl {
            locals,
            globals,
            perproc_data: PerprocData::default(),
            export_array: None,
            export_array_generations: Vec::new(),
        }
    }

    /// The last job's statuses.
    pub(in crate::env) fn last_statuses(&self) -> &Statuses {
        &self.perproc_data.statuses
    }

    /// Records the last job's statuses.
    pub(in crate::env) fn set_last_statuses(&mut self, statuses: Statuses) {
        self.perproc_data.statuses = statuses;
    }

    /// The variable `key`, where the Shell computes it.
    fn try_get_computed(&self, lock: &EnvLockGuard, key: &wstr) -> Option<EnvVar> {
        ElectricVar::for_name(key).and_then(|electric| electric.compute(self, lock))
    }

    /// The variable `key` of the innermost local scope that has it.
    fn try_get_local(&self, lock: &EnvLockGuard, key: &wstr) -> Option<EnvVar> {
        self.locals
            .iter(lock)
            .find_map(|node| node.find_entry(lock, key))
    }

    /// The variable `key` of the function's outermost scope, or of a scope
    /// after it.
    fn try_get_function(&self, lock: &EnvLockGuard, key: &wstr) -> Option<EnvVar> {
        self.locals
            .function_scope(lock)
            .iter(lock)
            .find_map(|node| node.find_entry(lock, key))
    }

    /// The global variable `key`.
    fn try_get_global(&self, lock: &EnvLockGuard, key: &wstr) -> Option<EnvVar> {
        self.globals.find_entry(lock, key)
    }

    /// The universal variable `key`.
    fn try_get_universal(key: &wstr) -> Option<EnvVar> {
        uvars().get(key)
    }

    /// The variable `key` as `mode` asks: computed, local, the function's,
    /// global, then universal, the first of the scopes it names that has
    /// it, kept only where its export and path flags are the ones asked.
    pub(in crate::env) fn getf(
        &self,
        lock: &EnvLockGuard,
        key: &wstr,
        mode: EnvMode,
    ) -> Option<EnvVar> {
        let query = Query::from(mode);
        // Computed variables are effectively global and can't be shadowed.
        let mut result = None;
        if query.global {
            result = self.try_get_computed(lock, key);
        }
        if result.is_none() && query.local {
            result = self.try_get_local(lock, key);
        }
        if result.is_none() && query.function {
            result = self.try_get_function(lock, key);
        }
        if result.is_none() && query.global {
            result = self.try_get_global(lock, key);
        }
        if result.is_none() && query.universal {
            result = Self::try_get_universal(key);
        }
        // If the user requested only exported or unexported variables, or
        // path variables or not, enforce that here.
        result.filter(|var| query.export_matches(var) && query.pathvar_matches(var))
    }

    /// The names of the variables of the scopes `flags` names, exported or
    /// not as it asks.
    pub(in crate::env) fn get_names(&self, lock: &EnvLockGuard, flags: EnvMode) -> Vec<WString> {
        let query = Query::from(flags);
        let mut names: HashSet<WString> = HashSet::new();

        // Helper to add the names of variables from `envs` to names, respecting show_exported and
        // show_unexported.
        let add_keys = |envs: &VarTable, names: &mut HashSet<WString>| {
            for (key, value) in envs {
                if query.export_matches(value) {
                    names.insert(key.clone());
                }
            }
        };

        if query.local {
            for node in self.locals.iter(lock) {
                add_keys(&node.borrow(lock).env, &mut names);
            }
        }

        if query.global {
            add_keys(&self.globals.borrow(lock).env, &mut names);
            // Add electrics.
            for electric in ELECTRIC_VARIABLES {
                if electric.exports() == query.export.unwrap_or_default() {
                    names.insert(WString::from(electric.name));
                }
            }
        }

        if query.universal {
            let show_exported = matches!(query.export, None | Some(true));
            let show_unexported = matches!(query.export, None | Some(false));
            names.extend(uvars().get_names(show_exported, show_unexported));
        }
        names.into_iter().collect()
    }

    /// `$PWD` with a slash at its end.
    pub(in crate::env) fn get_pwd_slash(&self) -> WString {
        let mut pwd = self.perproc_data.pwd.clone();
        if !pwd.ends_with('/') {
            pwd.push('/');
        }
        pwd
    }

    /// Return a copy of self, with copied locals but shared globals.
    pub(in crate::env) fn snapshot(&self, lock: &EnvLockGuard) -> EnvMutex<Self> {
        EnvMutex::new(EnvScopedImpl {
            locals: copy_node_chain(&self.locals, lock),
            globals: self.globals.clone(),
            perproc_data: self.perproc_data.clone(),
            export_array: None,
            export_array_generations: Vec::new(),
        })
    }
}

/// Export array implementations.
impl EnvScopedImpl {
    /// Return the export generations, in order.
    /// Nodes which do not export are skipped.
    fn iter_generations(&self, lock: &EnvLockGuard) -> impl Iterator<Item = u64> {
        // Our uvars generation count doesn't come from next_export_generation(), so always supply
        // it even if 0.
        let uvar_generation = std::iter::once(uvars().get_export_generation());

        // Next the nodes.
        let nodes = std::iter::once(self.globals.clone()).chain(self.locals.iter(lock));
        let node_generations = nodes.filter_map(move |node| {
            let node = node.borrow(lock);
            node.exports().then_some(node.export_generation)
        });

        uvar_generation.chain(node_generations)
    }

    /// Return whether the current export array is empty or out-of-date.
    fn export_array_needs_regeneration(&self, lock: &EnvLockGuard) -> bool {
        // Every node in the stack contributes: the array is stale where any
        // generation differs from the ones it was made at.
        self.export_array.is_none()
            || !self
                .export_array_generations
                .iter()
                .copied()
                .eq(self.iter_generations(lock))
    }

    /// Get the exported variables into a variable table.
    fn get_exported(lock: &EnvLockGuard, node: &EnvNodeRef, table: &mut VarTable) {
        let node = node.borrow(lock);

        // Allow parent scopes to populate first, since we may want to overwrite those results.
        if let Some(next) = node.next.as_ref() {
            Self::get_exported(lock, next, table);
        }

        for (key, var) in &node.env {
            if var.exports() {
                // Export the variable. Note this overwrites existing values from previous scopes.
                table.insert(key.clone(), var.clone());
            } else {
                // We need to erase from the map if we are not exporting, since a lower scope may have
                // exported. See fish-shell issue 2132.
                table.remove(key);
            }
        }
    }

    /// Return a newly allocated export array.
    fn create_export_array(&self, lock: &EnvLockGuard) -> Arc<OwningNullTerminatedArray> {
        flog!(env_export, "create_export_array() recalc");
        let mut exported = VarTable::new();
        Self::get_exported(lock, &self.globals, &mut exported);
        Self::get_exported(lock, &self.locals, &mut exported);

        for (key, var) in uvars().get_table() {
            if var.exports() {
                // Only insert if not already present, as uvars have lowest precedence.
                // TODO: a longstanding bug is that an unexported local variable will not mask an exported uvar.
                exported.entry(key.clone()).or_insert(var.clone());
            }
        }

        // Dorky way to add our single exported computed variable.
        exported.insert(
            L!("PWD").to_owned(),
            EnvVar::new_from_name(L!("PWD"), self.perproc_data.pwd.clone()),
        );

        // Construct the export list: a list of strings of the form key=value.
        let export_list: Vec<CString> = exported
            .into_iter()
            .map(|(mut entry, var)| {
                entry.push('=');
                entry.push_utfstr(&var.as_string());
                wcs2zstring(&entry)
            })
            .collect();
        Arc::new(OwningNullTerminatedArray::new(export_list))
    }

    /// The exported variables as `name=value` entries, the environment a
    /// child process is started with; made again only where an exported
    /// variable changed since.
    pub(in crate::env) fn export_array(
        &mut self,
        lock: &EnvLockGuard,
    ) -> Arc<OwningNullTerminatedArray> {
        assert!(!is_forked_child());
        if let Some(array) = &self.export_array
            && !self.export_array_needs_regeneration(lock)
        {
            return Arc::clone(array);
        }
        let array = self.create_export_array(lock);
        self.export_array = Some(Arc::clone(&array));
        self.export_array_generations = self.iter_generations(lock).collect();
        array
    }
}

/// A restricted set of variable flags.
#[derive(Clone, Copy, Default)]
struct VarFlags {
    /// If set, whether the variable should be a path variable; otherwise guess based on the name.
    pathvar: Option<bool>,

    /// If set, the new export value; otherwise inherit any existing export value.
    exports: Option<bool>,

    /// Whether the variable is exported by some parent.
    parent_exports: bool,
}

/// What a change of a variable did.
#[derive(Clone, Copy, Default)]
pub(in crate::env) struct ModResult {
    /// The publicly visible status of the set call.
    pub(in crate::env) status: EnvStackSetResult,

    /// Whether the global scope was modified.
    pub(in crate::env) global_modified: bool,

    /// Whether universal variables were modified.
    pub(in crate::env) uvar_modified: bool,
}

impl ModResult {
    /// Creates a `ModResult` with a given status.
    fn new(status: EnvStackSetResult) -> Self {
        ModResult {
            status,
            ..Default::default()
        }
    }
}

/// A mutable "subclass" of `EnvScopedImpl`.
#[derive(Clone)]
pub(in crate::env) struct EnvStackImpl {
    /// The scopes this stack reads and writes.
    pub(in crate::env) base: EnvScopedImpl,

    /// The scopes of caller functions, which are currently shadowed.
    shadowed_locals: Vec<EnvNodeRef>,
}

impl EnvStackImpl {
    /// Return a new impl representing global variables, with a single local scope.
    pub(in crate::env) fn new() -> EnvMutex<EnvStackImpl> {
        let globals = GLOBAL_NODE.clone();
        let locals = EnvNodeRef::new(false, None);
        let base = EnvScopedImpl::new(locals, globals);
        EnvMutex::new(EnvStackImpl {
            base,
            shadowed_locals: Vec::new(),
        })
    }

    /// Set a variable under the name `key`, using the given `mode`, setting its value to `values`.
    pub(in crate::env) fn set(
        &mut self,
        lock: &EnvLockGuard,
        key: &wstr,
        mode: EnvSetMode,
        mut values: Vec<WString>,
    ) -> ModResult {
        let query = Query::from(mode);
        // Handle electric and read-only variables.
        if let Some(status) = self.try_set_electric(lock, key, &query, &mut values) {
            return ModResult::new(status);
        }

        // Resolve as much of our flags as we can. Note these contain maybes, and we may defer the final
        // decision until the set_in_node call. Also note that we only inherit pathvar, not export. For
        // example, if you have a global exported variable, a local variable with the same name will not
        // automatically be exported. But if you have a global pathvar, a local variable with the same
        // name will be a pathvar. This is historical.
        let mut flags = VarFlags::default();
        if let Some(existing) = self.find_variable(lock, key) {
            flags.pathvar = Some(existing.is_pathvar());
            flags.parent_exports = existing.exports();
        }
        if let Some(export) = query.export {
            flags.exports = Some(export);
        }
        if let Some(pathvar) = query.pathvar {
            flags.pathvar = Some(pathvar);
        }

        let mut result = ModResult::new(EnvStackSetResult::Ok);
        if query.has_scope {
            // The user requested a particular scope.
            // If we don't have uvars, fall back to using globals.
            if query.universal && !UVAR_SCOPE_IS_GLOBAL.load() {
                Self::set_universal(key, values, &query);
                result.uvar_modified = true;
            } else if query.global || query.universal {
                Self::set_in_node(lock, &self.base.globals, key, values, flags);
                result.global_modified = true;
            } else if query.local {
                assert!(
                    !self.base.locals.ptr_eq(&self.base.globals),
                    "Locals should not be globals"
                );
                Self::set_in_node(lock, &self.base.locals, key, values, flags);
            } else {
                // The one scope left that a query with a scope names: the
                // function's -- either the topmost local scope of the
                // nearest function, or the top-level local scope if no
                // function exists. This is distinct from the unspecified
                // scope, which is the global scope if no function exists.
                let node = self.base.locals.function_scope(lock);
                Self::set_in_node(lock, &node, key, values, flags);
            }
        } else if let Some(node) = Self::find_in_chain(lock, &self.base.locals, key) {
            // Existing local variable.
            Self::set_in_node(lock, &node, key, values, flags);
        } else if let Some(node) = Self::find_in_chain(lock, &self.base.globals, key) {
            // Existing global variable.
            Self::set_in_node(lock, &node, key, values, flags);
            result.global_modified = true;
        } else if !UVAR_SCOPE_IS_GLOBAL.load() && uvars().get(key).is_some() {
            // Existing universal variable.
            Self::set_universal(key, values, &query);
            result.uvar_modified = true;
        } else {
            // Unspecified scope with no existing variables.
            let node = self.resolve_unspecified_scope(lock);
            Self::set_in_node(lock, &node, key, values, flags);
            result.global_modified = node.ptr_eq(&self.base.globals);
        }
        result
    }

    /// Remove a variable under the name `key`.
    pub(in crate::env) fn remove(
        &mut self,
        lock: &EnvLockGuard,
        key: &wstr,
        mode: EnvSetMode,
    ) -> ModResult {
        /// [`EnvStackImpl::remove_from_chain`]'s answer as a status.
        fn removed(found: bool) -> EnvStackSetResult {
            if found {
                EnvStackSetResult::Ok
            } else {
                EnvStackSetResult::NotFound
            }
        }

        let query = Query::from(mode);
        // Users can't remove read-only keys.
        if query.user && is_read_only(key) {
            return ModResult::new(EnvStackSetResult::Perm);
        }

        let mut result = ModResult::new(EnvStackSetResult::Ok);
        if query.has_scope {
            // The user requested erasing from a particular scope.
            if query.universal {
                result.status = removed(uvars().remove(key));
                // Note we have historically set this even if the uvar is not found.
                result.uvar_modified = true;
            } else if query.global {
                result.status = removed(Self::remove_from_chain(lock, &self.base.globals, key));
                result.global_modified = true;
            } else if query.local {
                result.status = removed(Self::remove_from_chain(lock, &self.base.locals, key));
            } else {
                // The function's scope, the one left (as in `set`).
                let node = self.base.locals.function_scope(lock);
                result.status = removed(Self::remove_from_chain(lock, &node, key));
            }
        } else if Self::remove_from_chain(lock, &self.base.locals, key) {
            // Removed from a local scope.
        } else if Self::remove_from_chain(lock, &self.base.globals, key) {
            result.global_modified = true;
        } else if uvars().remove(key) {
            result.uvar_modified = true;
        } else {
            result.status = EnvStackSetResult::NotFound;
        }
        result
    }

    /// Push a new shadowing local scope.
    pub(in crate::env) fn push_shadowing(&mut self, lock: &EnvLockGuard) {
        // Propagate local exported variables.
        let node = EnvNodeRef::new(true, None);
        for cursor in self.base.locals.iter(lock) {
            for (key, value) in &cursor.borrow(lock).env {
                if value.exports() {
                    let mut new_node = node.borrow(lock);
                    // Do NOT overwrite existing values, since we go from inner scopes outwards.
                    new_node
                        .env
                        .entry(key.clone())
                        .or_insert_with(|| value.clone());
                    new_node.changed_exported();
                }
            }
        }
        let old_locals = mem::replace(&mut self.base.locals, node);
        self.shadowed_locals.push(old_locals);
    }

    /// Push a new non-shadowing (inner) local scope.
    pub(in crate::env) fn push_nonshadowing(&mut self) {
        self.base.locals = EnvNodeRef::new(false, Some(self.base.locals.clone()));
    }

    /// Pop the variable stack.
    /// Return a list of the names of variables which were modified.
    /// TODO: We return the variable names because we may need to dispatch changes,
    /// for example if there is a local change to `LC_ALL`; but that is rare. How can
    /// we avoid these copies in the common case?
    ///
    /// # Panics
    ///
    /// Where no scope was pushed: the stack's outermost local scope stays.
    pub(in crate::env) fn pop(&mut self, lock: &EnvLockGuard) -> Vec<WString> {
        let below = match self.base.locals.next(lock) {
            Some(next) => next,
            // Exhausted the inner scopes, put back a shadowing scope.
            None => self
                .shadowed_locals
                .pop()
                .unwrap_or_else(|| panic!("Attempt to pop last local scope")),
        };
        let popped = mem::replace(&mut self.base.locals, below);
        popped.borrow(lock).env.keys().cloned().collect()
    }

    /// Find the first node in the chain starting at `node` which contains the given key `key`.
    fn find_in_chain(lock: &EnvLockGuard, node: &EnvNodeRef, key: &wstr) -> Option<EnvNodeRef> {
        node.iter(lock)
            .find(|node| node.borrow(lock).env.contains_key(key))
    }

    /// Remove a variable from the chain `node`.
    /// Return true if the variable was found and removed.
    fn remove_from_chain(lock: &EnvLockGuard, node: &EnvNodeRef, key: &wstr) -> bool {
        node.iter(lock).any(|node| {
            let mut contents = node.borrow(lock);
            let removed = contents.env.remove(key);
            if removed.as_ref().is_some_and(EnvVar::exports) {
                contents.changed_exported();
            }
            removed.is_some()
        })
    }

    /// Try setting `key` as an electric or readonly variable, whose value is provided by reference in `values`.
    /// Return an error code, or None if not an electric or readonly variable.
    /// `values` will not be modified upon a None return.
    fn try_set_electric(
        &mut self,
        lock: &EnvLockGuard,
        key: &wstr,
        query: &Query,
        values: &mut Vec<WString>,
    ) -> Option<EnvStackSetResult> {
        // Do nothing if not electric.
        let electric = ElectricVar::for_name(key)?;

        // If a variable is electric, it may only be set in the global scope.
        if query.has_scope && !query.global {
            return Some(EnvStackSetResult::Scope);
        }

        // If the variable is read-only, the user may not set it.
        if query.user && electric.readonly() {
            return Some(EnvStackSetResult::Perm);
        }

        // Be picky about exporting.
        if query
            .export
            .is_some_and(|export| export != electric.exports())
        {
            return Some(EnvStackSetResult::Scope);
        }

        // Handle computed mutable electric variables.
        if key == "umask" {
            return Some(set_umask(values));
        }
        // Claim the value.
        let values = std::mem::take(values);
        if key == "PWD" {
            // `$PWD` names one directory: any other value is refused.
            let Ok([pwd]) = <[WString; 1]>::try_from(values) else {
                return Some(EnvStackSetResult::Invalid);
            };
            if pwd != self.base.perproc_data.pwd {
                self.base.perproc_data.pwd = pwd;
                self.base.globals.borrow(lock).changed_exported();
            }
            return Some(EnvStackSetResult::Ok);
        }

        // Decide on the mode and set it in the global scope.
        let flags = VarFlags {
            exports: Some(electric.exports()),
            parent_exports: electric.exports(),
            pathvar: Some(false),
        };
        Self::set_in_node(lock, &self.base.globals, key, values, flags);
        Some(EnvStackSetResult::Ok)
    }

    /// Set a universal variable, inheriting as applicable from the given old variable.
    fn set_universal(key: &wstr, mut values: Vec<WString>, query: &Query) {
        let mut locked_uvars = uvars();
        let old = locked_uvars.get(key);

        // Resolve whether or not to export.
        let exports = query
            .export
            .or_else(|| old.as_ref().map(EnvVar::exports))
            .unwrap_or_default();

        // Resolve whether to be a path variable.
        // Here we fall back to the auto-pathvar behavior.
        let pathvar = query
            .pathvar
            .or_else(|| old.as_ref().map(EnvVar::is_pathvar))
            .unwrap_or_else(|| variable_should_auto_pathvar(key));

        // Split about ':' if it's a path variable.
        if pathvar {
            values = colon_split(&values);
        }

        // Construct and set the new variable.
        let flags = EnvVarFlags {
            exported: exports,
            pathvar,
            ..Default::default()
        };
        locked_uvars.set(key, EnvVar::new_vec(values, flags));
    }

    /// Set a variable in a given node `node`.
    fn set_in_node(
        lock: &EnvLockGuard,
        node: &EnvNodeRef,
        key: &wstr,
        mut values: Vec<WString>,
        flags: VarFlags,
    ) {
        // Read the var from the node. In C++ this was node->env[key] which establishes a default.
        let mut contents = node.borrow(lock);
        let var = contents.env.entry(key.to_owned()).or_default();

        // Use an explicit exports, or inherit from the existing variable.
        let exports = flags.exports.unwrap_or_else(|| var.exports());

        // Pathvar is inferred from the name. If set, split our entry about colons.
        let pathvar = flags
            .pathvar
            .unwrap_or_else(|| variable_should_auto_pathvar(key));
        if pathvar {
            values = colon_split(&values);
        }

        *var = var
            .setting_vals(values)
            .setting_exports(exports)
            .setting_pathvar(pathvar);

        // Perhaps mark that this node contains an exported variable, or shadows an exported variable.
        // If so regenerate the export list.
        if exports || flags.parent_exports {
            contents.changed_exported();
        }
    }

    /// Implement the default behavior of 'set' by finding the node for an unspecified scope.
    fn resolve_unspecified_scope(&self, lock: &EnvLockGuard) -> EnvNodeRef {
        self.base
            .locals
            .iter(lock)
            .find(|node| node.borrow(lock).new_scope)
            .unwrap_or_else(|| self.base.globals.clone())
    }

    /// Get an existing variable, or None.
    /// This is used for inheriting pathvar and export status.
    fn find_variable(&self, lock: &EnvLockGuard, key: &wstr) -> Option<EnvVar> {
        self.base
            .locals
            .iter(lock)
            .chain(self.base.globals.iter(lock))
            .find_map(|node| node.find_entry(lock, key))
    }

    /// The variable `key` as `mode` asks ([`EnvScopedImpl::getf`]).
    pub(in crate::env) fn getf(
        &self,
        lock: &EnvLockGuard,
        key: &wstr,
        mode: EnvMode,
    ) -> Option<EnvVar> {
        self.base.getf(lock, key, mode)
    }

    /// The names of the variables `flags` asks ([`EnvScopedImpl::get_names`]).
    pub(in crate::env) fn get_names(&self, lock: &EnvLockGuard, flags: EnvMode) -> Vec<WString> {
        self.base.get_names(lock, flags)
    }

    /// `$PWD` with a slash at its end.
    pub(in crate::env) fn get_pwd_slash(&self) -> WString {
        self.base.get_pwd_slash()
    }
}

/// This is a big dorky lock we take around everything. Environment operations
/// run inside `EnvMutex::with_lock` using this lock.
/// Fine grained locking is annoying here because nodes may be shared between
/// stacks, so each node would need its own lock, and each stack would need to
/// take all the locks before any operation.
static ENV_LOCK: Mutex<()> = Mutex::new(());

/// Proof that the current thread holds `ENV_LOCK`.
pub(in crate::env) struct EnvLockGuard {
    /// The held lock.
    _guard: MutexGuard<'static, ()>,
    /// `MutexGuard` is `!Send`, but shared references must also stay on this thread.
    _not_sync: PhantomData<Cell<()>>,
}

impl EnvLockGuard {
    /// Takes `ENV_LOCK`.
    fn lock() -> Self {
        Self {
            _guard: lock_whole(&ENV_LOCK),
            _not_sync: PhantomData,
        }
    }
}

/// A value of the environment, reached only while `ENV_LOCK` is held:
/// `ENV_LOCK` is always taken first and the value's own mutex after it, so
/// the two are taken in one order and the second is never contended.
pub(in crate::env) struct EnvMutex<T> {
    /// The value.
    inner: Mutex<T>,
}

impl<T> EnvMutex<T> {
    /// Holds `inner` behind the global lock.
    pub(in crate::env) fn new(inner: T) -> Self {
        Self {
            inner: Mutex::new(inner),
        }
    }

    /// Run `f` with the value and proof that `ENV_LOCK` is held.
    pub(in crate::env) fn with_lock<R>(&self, f: impl FnOnce(&mut T, &EnvLockGuard) -> R) -> R {
        let lock = EnvLockGuard::lock();
        let mut value = lock_whole(&self.inner);
        f(&mut *value, &lock)
    }
}

#[cfg(test)]
pub(in crate::env) mod tests {
    use nix::sys::stat::{Mode, umask};

    /// The process's file mode creation mask as a test found it, set back
    /// when the test ends, failed or not, so that a test that sets `umask`
    /// leaves the process's mask as it was.
    pub(in crate::env) struct KeptUmask(Mode);

    impl KeptUmask {
        /// The mask as it is now.
        pub(in crate::env) fn now() -> Self {
            let mask = umask(Mode::empty());
            umask(mask);
            KeptUmask(mask)
        }
    }

    impl Drop for KeptUmask {
        fn drop(&mut self) {
            umask(self.0);
        }
    }

    mod nodes {
        use std::thread;

        use crate::env::r#impl::environment::{EnvLockGuard, EnvNodeRef, colon_split};
        use crate::prelude::*;

        /// Verifies: REQ-SHELL-314. Technique: scenario. Oracle: invariant:
        /// two threads changing one shared scope under the environment's
        /// lock lose no change (fish's own `test_data_race_env_node_sync_cell`).
        #[test]
        fn two_threads_changing_one_shared_scope_lose_no_change() {
            let node = EnvNodeRef::new(false, None);
            let workers: Vec<_> = (0..2)
                .map(|_| {
                    let node = node.clone();
                    thread::spawn(move || {
                        for _ in 0..10_000 {
                            let lock = EnvLockGuard::lock();
                            let mut contents = node.borrow(&lock);
                            contents.export_generation = contents.export_generation.wrapping_add(1);
                        }
                    })
                })
                .collect();
            for worker in workers {
                assert!(worker.join().is_ok());
            }
            let lock = EnvLockGuard::lock();
            assert_eq!(node.borrow(&lock).export_generation, 20_000);
        }

        /// Verifies: REQ-SHELL-316. Technique: partition. Oracle:
        /// fish 4.10.0's manual, the language page ("PATH variables": a path variable's
        /// value is split at its colons, an empty element kept); fish's own
        /// `test_colon_split`.
        #[test]
        fn a_path_value_splits_at_each_colon_keeping_empty_elements() {
            assert_eq!(colon_split(&[L!("foo")]), &[L!("foo")]);
            assert_eq!(
                colon_split(&[L!("foo:bar:baz")]),
                &[L!("foo"), L!("bar"), L!("baz")]
            );
            assert_eq!(
                colon_split(&[L!("foo:bar"), L!("baz")]),
                &[L!("foo"), L!("bar"), L!("baz")]
            );
            assert_eq!(
                colon_split(&[L!("1:"), L!("2:"), L!(":3:")]),
                &[L!("1"), L!(""), L!("2"), L!(""), L!(""), L!("3"), L!("")]
            );
        }
    }

    mod scopes {
        use crate::env::{
            EnvMode, EnvSetMode, EnvStack, EnvStackSetResult, EnvVar, Environment as _,
        };
        use crate::prelude::*;
        use crate::tests::prelude::{serial, test_init};

        /// A mode of `set` with the scopes and flags of `mode`.
        fn set(mode: EnvMode) -> EnvSetMode {
            EnvSetMode::new(mode, false)
        }

        /// The value of `name` as `mode` reads it.
        fn read(vars: &EnvStack, name: &wstr, mode: EnvMode) -> Option<WString> {
            vars.getf(name, mode).map(|var| var.as_string())
        }

        /// A value of one element.
        fn one(value: &str) -> Vec<WString> {
            vec![WString::from(value)]
        }

        /// Verifies: REQ-SHELL-315. Technique: boundary. Oracle:
        /// `doc_src/cmds/umask.rst` (a mask is one octal number from 0 to
        /// 777) and fish's own checks, `tests/checks/set.fish` (`set:
        /// Tried to modify the special variable 'umask' to an invalid
        /// value`, the variable kept).
        #[test]
        fn umask_refuses_any_value_but_one_octal_number_up_to_777() {
            let _serial = serial();
            test_init();
            let _kept = super::KeptUmask::now();
            let vars = EnvStack::new();
            let global = set(EnvMode::GLOBAL);
            for values in [
                vec![],
                one(""),
                one("8"),
                one("1000"),
                one("-1"),
                [one("1"), one("2")].concat(),
            ] {
                assert_eq!(
                    vars.set(L!("umask"), global, values.clone()),
                    EnvStackSetResult::Invalid,
                    "{values:?}"
                );
            }
            assert_eq!(
                vars.set(L!("umask"), global, one("777")),
                EnvStackSetResult::Ok
            );
            assert_eq!(
                read(&vars, L!("umask"), EnvMode::default()),
                Some(L!("0777").to_owned())
            );
            assert_eq!(
                vars.set(L!("umask"), global, one("022")),
                EnvStackSetResult::Ok
            );
        }

        /// Verifies: REQ-SHELL-315. Technique: decision-table. Oracle:
        /// `doc_src/cmds/set.rst` (a special variable is set only globally,
        /// not by the person where read-only, and with the export flag it
        /// has; exit statuses 1 and 2).
        #[test]
        fn a_special_variable_is_set_only_globally_with_its_own_export_flag() {
            let _serial = serial();
            test_init();
            let vars = EnvStack::new();
            let person = EnvSetMode::new_with(EnvMode::default(), true, false);
            assert_eq!(
                vars.set(L!("status"), set(EnvMode::LOCAL), one("1")),
                EnvStackSetResult::Scope
            );
            assert_eq!(
                vars.set(L!("status"), person, one("1")),
                EnvStackSetResult::Perm
            );
            assert_eq!(
                vars.set(L!("PWD"), set(EnvMode::UNEXPORT), one("/")),
                EnvStackSetResult::Scope
            );
            assert_eq!(
                vars.set(L!("PWD"), set(EnvMode::default()), one("/")),
                EnvStackSetResult::Ok
            );
            assert_eq!(vars.get_pwd_slash(), L!("/"));
        }

        /// Verifies: REQ-SHELL-315. Technique: boundary. Oracle:
        /// the invariant that `$PWD` names one directory, refused as an
        /// invalid value like `umask`'s (fish's own checks,
        /// `tests/checks/set.fish`).
        #[test]
        fn pwd_of_no_or_two_elements_is_refused_and_kept() {
            let vars = EnvStack::new();
            let any = set(EnvMode::default());
            assert_eq!(
                vars.set(L!("PWD"), any, one("/kept")),
                EnvStackSetResult::Ok
            );
            for values in [vec![], [one("/a"), one("/b")].concat()] {
                assert_eq!(
                    vars.set(L!("PWD"), any, values.clone()),
                    EnvStackSetResult::Invalid,
                    "{values:?}"
                );
            }
            assert_eq!(vars.get_pwd_slash(), L!("/kept/"));
        }

        /// Verifies: REQ-SHELL-314. Technique: state-transition. Oracle:
        /// `doc_src/cmds/set.rst` (`--function`: the function's outermost
        /// scope, seen from its inner blocks and gone with the function).
        #[test]
        fn a_function_scoped_variable_lives_in_the_function_s_outermost_scope() {
            let _serial = serial();
            test_init();
            let vars = EnvStack::new();
            let function = EnvMode {
                function: true,
                ..EnvMode::default()
            };
            vars.push(true);
            vars.push(false);
            vars.push(false);
            assert_eq!(
                vars.set(L!("aosh_impl_function"), set(function), one("f")),
                EnvStackSetResult::Ok
            );
            vars.pop(false);
            assert_eq!(
                read(&vars, L!("aosh_impl_function"), function),
                Some(L!("f").to_owned())
            );
            let snapshot = vars.snapshot();
            assert_eq!(
                read(&vars, L!("aosh_impl_function"), EnvMode::LOCAL),
                Some(L!("f").to_owned())
            );
            assert!(snapshot.get(L!("aosh_impl_function")).is_some());
            assert_eq!(
                vars.remove(L!("aosh_impl_function"), set(function)),
                EnvStackSetResult::Ok
            );
            assert_eq!(
                vars.remove(L!("aosh_impl_function"), set(function)),
                EnvStackSetResult::NotFound
            );
            vars.pop(false);
            vars.pop(false);
        }

        /// Verifies: REQ-SHELL-314. Technique: decision-table. Oracle:
        /// `doc_src/cmds/set.rst` ("If no scope is given": an existing
        /// local, else global, else universal variable is changed where it
        /// is; a new one goes to the function's scope, or the global one
        /// outside a function; erasing without a scope takes the innermost).
        #[test]
        fn without_a_scope_set_and_erase_go_where_the_variable_is() {
            let _serial = serial();
            test_init();
            let vars = EnvStack::new();
            let any = set(EnvMode::default());
            assert_eq!(
                vars.set(L!("aosh_impl_global"), set(EnvMode::GLOBAL), one("g")),
                EnvStackSetResult::Ok
            );
            assert_eq!(
                vars.set(L!("aosh_impl_global"), any, one("g2")),
                EnvStackSetResult::Ok
            );
            assert_eq!(
                read(&vars, L!("aosh_impl_global"), EnvMode::GLOBAL),
                Some(L!("g2").to_owned())
            );
            assert_eq!(
                vars.set(L!("aosh_impl_universal"), set(EnvMode::UNIVERSAL), one("u")),
                EnvStackSetResult::Ok
            );
            assert_eq!(
                vars.set(L!("aosh_impl_universal"), any, one("u2")),
                EnvStackSetResult::Ok
            );
            assert_eq!(
                read(&vars, L!("aosh_impl_universal"), EnvMode::UNIVERSAL),
                Some(L!("u2").to_owned())
            );
            assert_eq!(
                vars.set(L!("aosh_impl_new"), any, one("n")),
                EnvStackSetResult::Ok
            );
            assert_eq!(
                read(&vars, L!("aosh_impl_new"), EnvMode::GLOBAL),
                Some(L!("n").to_owned())
            );
            vars.push(true);
            assert_eq!(
                vars.set(L!("aosh_impl_in_function"), any, one("l")),
                EnvStackSetResult::Ok
            );
            assert!(read(&vars, L!("aosh_impl_in_function"), EnvMode::GLOBAL).is_none());
            assert_eq!(
                vars.remove(L!("aosh_impl_in_function"), any),
                EnvStackSetResult::Ok
            );
            vars.pop(false);
            for name in [
                L!("aosh_impl_global"),
                L!("aosh_impl_universal"),
                L!("aosh_impl_new"),
            ] {
                assert_eq!(vars.remove(name, any), EnvStackSetResult::Ok, "{name}");
            }
            assert_eq!(
                vars.remove(L!("aosh_impl_new"), any),
                EnvStackSetResult::NotFound
            );
        }

        /// Verifies: REQ-SHELL-316. Technique: decision-table. Oracle:
        /// fish 4.10.0's manual, the language page ("PATH variables": a name ending in
        /// `PATH` or `_DIRS` is a path variable unless `--unpath` says
        /// otherwise; `--path` makes any one; a universal one splits too).
        #[test]
        fn a_path_variable_is_named_so_or_asked_for_and_reads_by_its_flag() {
            let _serial = serial();
            test_init();
            let vars = EnvStack::new();
            let path = EnvMode {
                pathvar: Some(true),
                ..EnvMode::LOCAL
            };
            let unpath = EnvMode {
                pathvar: Some(false),
                ..EnvMode::LOCAL
            };
            vars.set(L!("aosh_impl_list"), set(path), one("a:b"));
            assert_eq!(
                vars.get(L!("aosh_impl_list"))
                    .map(|var| var.as_list().len()),
                Some(2)
            );
            assert!(read(&vars, L!("aosh_impl_list"), path).is_some());
            assert!(read(&vars, L!("aosh_impl_list"), unpath).is_none());
            vars.set(L!("AOSH_IMPL_PATH"), set(unpath), one("a:b"));
            assert_eq!(
                vars.get(L!("AOSH_IMPL_PATH"))
                    .map(|var| var.as_list().len()),
                Some(1)
            );
            vars.set(
                L!("AOSH_IMPL_DIRS_UNIVERSAL_PATH"),
                set(EnvMode::UNIVERSAL),
                one("c:d"),
            );
            let universal = vars.getf(L!("AOSH_IMPL_DIRS_UNIVERSAL_PATH"), EnvMode::UNIVERSAL);
            assert_eq!(universal.as_ref().map(EnvVar::is_pathvar), Some(true));
            assert_eq!(universal.map(|var| var.as_list().len()), Some(2));
            vars.remove(L!("AOSH_IMPL_DIRS_UNIVERSAL_PATH"), set(EnvMode::UNIVERSAL));
        }

        /// Verifies: REQ-SHELL-314. Technique: partition. Oracle:
        /// `doc_src/cmds/set.rst` (`set --names` lists the variables of the
        /// scopes asked, exported or not as asked, the special ones among
        /// the global).
        #[test]
        fn the_names_listed_are_those_of_the_scopes_and_flags_asked() {
            let _serial = serial();
            test_init();
            let vars = EnvStack::new();
            vars.set(L!("aosh_impl_unexported"), set(EnvMode::LOCAL), one("x"));
            vars.set(
                L!("aosh_impl_universal_name"),
                set(EnvMode::UNIVERSAL),
                one("u"),
            );
            let exported_locals = vars.get_names(EnvMode::LOCAL_EXPORTED);
            assert!(!exported_locals.contains(&L!("aosh_impl_unexported").to_owned()));
            let global = vars.get_names(EnvMode::GLOBAL);
            assert!(global.contains(&L!("status").to_owned()));
            let exported_global = vars.get_names(EnvMode::GLOBAL_EXPORTED);
            assert!(exported_global.contains(&L!("PWD").to_owned()));
            assert!(!exported_global.contains(&L!("status").to_owned()));
            for mode in [EnvMode::UNIVERSAL, EnvMode::default()] {
                assert!(
                    vars.get_names(mode)
                        .contains(&L!("aosh_impl_universal_name").to_owned())
                );
            }
            vars.remove(L!("aosh_impl_universal_name"), set(EnvMode::UNIVERSAL));
        }
    }

    mod exports {
        use crate::env::{EnvMode, EnvSetMode, EnvStack, Environment as _};
        use crate::prelude::*;
        use crate::tests::prelude::{serial, test_init};

        /// The `name=value` entries a child of `vars` is started with.
        fn entries(vars: &EnvStack) -> Vec<String> {
            vars.export_array()
                .iter()
                .map(|entry| entry.to_string_lossy().into_owned())
                .collect()
        }

        /// Verifies: REQ-SHELL-317. Technique: state-transition. Oracle:
        /// fish 4.10.0's manual, the language page ("Exporting variables": a local
        /// unexported variable hides an exported one of an outer scope
        /// from children (fish-shell issue 2132); an exported universal variable is
        /// exported where no other scope has the name; a function's scope
        /// starts with the caller's exported locals).
        #[test]
        fn a_child_gets_the_innermost_exported_value_of_each_name() {
            let _serial = serial();
            test_init();
            let vars = EnvStack::new();
            let mode = |mode| EnvSetMode::new(mode, false);
            vars.set_one(
                L!("AOSH_EXPORT_HIDDEN"),
                mode(EnvMode::LOCAL_EXPORTED),
                L!("outer").to_owned(),
            );
            vars.set_one(
                L!("AOSH_EXPORT_KEPT"),
                mode(EnvMode::LOCAL_EXPORTED),
                L!("kept").to_owned(),
            );
            vars.push(false);
            let unexported_local = EnvMode {
                export: Some(false),
                ..EnvMode::LOCAL
            };
            vars.set_one(
                L!("AOSH_EXPORT_HIDDEN"),
                mode(unexported_local),
                L!("inner").to_owned(),
            );
            vars.set_one(
                L!("aosh_export_universal_unexported"),
                mode(EnvMode::UNIVERSAL),
                L!("v").to_owned(),
            );
            vars.set_one(
                L!("AOSH_EXPORT_UNIVERSAL"),
                mode(EnvMode {
                    export: Some(true),
                    ..EnvMode::UNIVERSAL
                }),
                L!("u").to_owned(),
            );
            let exported = entries(&vars);
            assert!(
                !exported
                    .iter()
                    .any(|entry| entry.starts_with("AOSH_EXPORT_HIDDEN=")),
                "{exported:?}"
            );
            assert!(
                exported.contains(&"AOSH_EXPORT_KEPT=kept".to_owned()),
                "{exported:?}"
            );
            assert!(
                !exported
                    .iter()
                    .any(|entry| entry.starts_with("aosh_export_universal_unexported=")),
                "{exported:?}"
            );
            assert!(
                exported.contains(&"AOSH_EXPORT_UNIVERSAL=u".to_owned()),
                "{exported:?}"
            );
            vars.push(true);
            assert_eq!(
                vars.getf(L!("AOSH_EXPORT_KEPT"), EnvMode::LOCAL)
                    .map(|var| var.as_string()),
                Some(L!("kept").to_owned())
            );
            vars.pop(false);
            vars.pop(false);
            vars.remove(L!("AOSH_EXPORT_UNIVERSAL"), mode(EnvMode::UNIVERSAL));
            vars.remove(
                L!("aosh_export_universal_unexported"),
                mode(EnvMode::UNIVERSAL),
            );
        }
    }
}
