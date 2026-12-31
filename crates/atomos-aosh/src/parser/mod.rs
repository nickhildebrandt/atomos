// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/parser.rs`; its names by atomos's rules, its
//! evaluation and reports of place moved out, the message catalogue's look-up
//! cut, its items documented and its tests split by concern.
//!
//! The parser: the state the Shell evaluates scripts in -- its stack of blocks, its jobs, its
//! variables, its scoped flags and its profile -- and the entry points that parse source text
//! and evaluate it. It is a module of its own because the builtins, the reader and the executor
//! all reach this one evaluation state through it, apart from the grammar (`ast`) and the walk
//! of the syntax tree (`parse_execution`).

use std::ffi::OsStr;
use std::fmt;
use std::fs::File;
use std::io::Write as _;
use std::num::NonZeroU32;
use std::ops::DerefMut;
use std::os::fd::OwnedFd;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use atomos_aosh_common::{FilenameRef, ScopedCell, ScopedRefCell};
use atomos_aosh_util::get_time;
use atomos_aosh_widestring::{WExt as _, wcs2bytes};
use libc::c_int;

use crate::{
    ast,
    common::PROFILING_ACTIVE,
    env::{
        EnvMode, EnvSetMode, EnvStack, EnvStackSetResult, Environment,
        FISH_TERMINAL_COLOUR_THEME_VAR, Statuses,
    },
    event::{self, Event},
    fds::{BEST_O_SEARCH, open_dir},
    flog, flogf, function,
    job_group::MaybeJobId,
    operation_context::{EXPANSION_LIMIT_DEFAULT, OperationContext},
    parse_constants::{FISH_MAX_EVAL_DEPTH, FISH_MAX_STACK_DEPTH},
    parse_tree::{NodeRef, SourceLineCache},
    prelude::*,
    proc::{InternalJobId, Job, Pid, ProcStatus},
    signal::signal_check_cancel,
    wait_handle::WaitHandleStore,
    wutil::perror_nix,
};

mod eval;
mod trace;

/// What the block of a function call, an event handler or a sourced file keeps beyond its
/// type, for the stack trace, `status` and the function name a builtin asks for.
#[derive(Debug)]
pub enum BlockData {
    /// A function call's block.
    Function {
        /// Name of the function
        name: WString,
        /// Arguments passed to the function
        args: Vec<WString>,
    },
    /// An event handler's block: the event that ran the handler.
    Event(Rc<Event>),
    /// A sourced file's block.
    Source {
        /// The sourced file
        file: Arc<WString>,
    },
}

/// A block of commands on the parser's stack: a loop, a conditional, a function call, a sourced
/// file, an event handler and the like.
#[derive(Default)]
#[expect(
    clippy::partial_pub_fields,
    reason = "the private fields are set by the parser alone as it pushes the block (its type, \
              its node), while builtins in other modules write the public ones; making them \
              all private changes those modules, and making them all public lets a caller \
              change a block's type under the data that goes with it"
)]
pub struct Block {
    /// Type of block.
    kind: BlockType,

    /// [`BlockType`]-specific data.
    ///
    /// None of these data fields are accessed on a regular basis (only for shell introspection), so
    /// we store them in a `Box` to reduce the size of the `Block` itself.
    pub data: Option<Box<BlockData>>,

    /// Pseudo-counter of event blocks
    pub event_blocks: bool,

    /// Name of the file that created this block
    pub src_filename: Option<Arc<WString>>,

    /// The node containing this block, for lazy line number computation.
    src_node: Option<NodeRef<ast::JobPipeline>>,
}

impl fmt::Debug for Block {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Block")
            .field("kind", &self.kind)
            .field("data", &self.data)
            .field("event_blocks", &self.event_blocks)
            .field("src_filename", &self.src_filename)
            .finish_non_exhaustive()
    }
}

impl Block {
    /// The data of the block's type, if its type keeps any.
    #[inline]
    #[must_use]
    pub fn data(&self) -> Option<&BlockData> {
        self.data.as_deref()
    }

    /// Whether popping the block pops a scope of variables too: every block but the top one
    /// pushed one.
    #[inline]
    #[must_use]
    pub fn wants_pop_env(&self) -> bool {
        self.typ() != BlockType::Top
    }

    /// Return the 1-based line number of this block, using a cache.
    pub fn src_lineno(&self, cache: &mut SourceLineCache) -> Option<NonZeroU32> {
        self.src_node.as_ref()?.lineno_with_cache(cache)
    }
}

impl Block {
    /// Construct from a block type.
    #[must_use]
    pub fn new(block_type: BlockType) -> Self {
        Self {
            kind: block_type,
            ..Default::default()
        }
    }

    /// Description of the block, for debugging.
    #[must_use]
    pub fn description(&self) -> WString {
        let mut result = match self.typ() {
            BlockType::WhileBlock => L!("while"),
            BlockType::ForBlock => L!("for"),
            BlockType::IfBlock => L!("if"),
            BlockType::FunctionCall { .. } => L!("function_call"),
            BlockType::SwitchBlock => L!("switch"),
            BlockType::Subst => L!("substitution"),
            BlockType::Top => L!("top"),
            BlockType::Begin => L!("begin"),
            BlockType::Source => L!("source"),
            BlockType::Event => L!("event"),
            BlockType::Breakpoint => L!("breakpoint"),
            BlockType::VariableAssignment => L!("variable_assignment"),
        }
        .to_owned();

        if let Some(src_lineno) = self.src_lineno(&mut SourceLineCache::default()) {
            result.push_utfstr(&sprintf!(" (line %d)", src_lineno.get()));
        }
        if let Some(src_filename) = &self.src_filename {
            result.push_utfstr(&sprintf!(" (file %s)", src_filename));
        }
        result
    }

    /// The block's type.
    #[must_use]
    pub fn typ(&self) -> BlockType {
        self.kind
    }

    /// Return if we are a function call (with or without shadowing).
    #[must_use]
    pub fn is_function_call(&self) -> bool {
        matches!(self.typ(), BlockType::FunctionCall { .. })
    }

    /// Entry points for creating blocks.
    #[must_use]
    pub fn if_block() -> Block {
        Block::new(BlockType::IfBlock)
    }

    /// The block of a handler `event` runs.
    #[must_use]
    pub fn event_block(event: Event) -> Block {
        let mut b = Block::new(BlockType::Event);
        b.data = Some(Box::new(BlockData::Event(Rc::new(event))));
        b
    }

    /// The block of a call of the function `name` with `args`, whose variables shadow the
    /// caller's if `shadows` is set.
    #[must_use]
    pub fn function_block(name: WString, args: Vec<WString>, shadows: bool) -> Block {
        let mut b = Block::new(BlockType::FunctionCall { shadows });
        b.data = Some(Box::new(BlockData::Function { name, args }));
        b
    }

    /// The block of the file `src` that `source` reads.
    #[must_use]
    pub fn source_block(src: FilenameRef) -> Block {
        let mut b = Block::new(BlockType::Source);
        b.data = Some(Box::new(BlockData::Source { file: src }));
        b
    }

    /// The block of a `for` loop.
    #[must_use]
    pub fn for_block() -> Block {
        Block::new(BlockType::ForBlock)
    }

    /// The block of a `while` loop.
    #[must_use]
    pub fn while_block() -> Block {
        Block::new(BlockType::WhileBlock)
    }

    /// The block of a `switch` statement.
    #[must_use]
    pub fn switch_block() -> Block {
        Block::new(BlockType::SwitchBlock)
    }

    /// The block of a scope of the type `typ`: a `begin` block, the top of an evaluation or a
    /// command substitution.
    ///
    /// # Panics
    ///
    /// If `typ` is none of `Begin`, `Top` and `Subst`, which is the caller's error.
    #[must_use]
    pub fn scope_block(typ: BlockType) -> Block {
        assert!(
            [BlockType::Begin, BlockType::Top, BlockType::Subst].contains(&typ),
            "Invalid scope type"
        );
        Block::new(typ)
    }

    /// The block of a `breakpoint`.
    #[must_use]
    pub fn breakpoint_block() -> Block {
        Block::new(BlockType::Breakpoint)
    }

    /// The block of the variable assignments before a command (`a=b command`).
    #[must_use]
    pub fn variable_assignment_block() -> Block {
        Block::new(BlockType::VariableAssignment)
    }
}

type Microseconds = i64;

/// One command's entry in the profile `--profile` writes: its time, its depth and its text,
/// which the executor fills in as it runs the command.
#[derive(Debug, Default)]
pub struct ProfileItem {
    /// Time spent executing the command, including nested blocks.
    pub duration: Microseconds,

    /// The block level of the specified command. Nested blocks and command substitutions both
    /// increase the block level.
    pub level: isize,

    /// If the execution of this command was skipped.
    pub skipped: bool,

    /// The command string.
    pub cmd: WString,
}

impl ProfileItem {
    /// An empty item, for the executor to fill in.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Return the current time as a microsecond timestamp since the epoch.
    #[must_use]
    pub fn now() -> Microseconds {
        get_time()
    }
}

/// Data which is managed in a scoped fashion: is generally set for the duration of a block
/// of code. Note this is stored in a Cell and so must be Copy.
#[derive(Debug, Clone, Copy)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag is a fact of its own about the evaluation -- a subshell, an event \
              handler, interactive, a read-only command line, no trace, cleaning processes -- \
              and any combination of them is a state the Shell can be in, so no enum of states \
              replaces them"
)]
pub struct ScopedData {
    /// The 'depth' of the fish call stack.
    /// -1 means nothing is executing. 0 means we are running a top-level command.
    /// Larger values indicate deeper nesting.
    pub eval_level: isize,

    /// Whether we are running a subshell command.
    pub is_subshell: bool,

    /// Whether we are running an event handler.
    pub is_event: bool,

    /// Whether we are currently interactive.
    pub is_interactive: bool,

    /// Whether the command line is closed for modification from fish script.
    pub readonly_commandline: bool,

    /// Whether to suppress `fish_trace` output. This occurs in the prompt, event handlers, and key
    /// bindings.
    pub suppress_fish_trace: bool,

    /// The read limit to apply to captured subshell output, or 0 for none.
    pub read_limit: usize,

    /// Whether we are currently cleaning processes.
    pub is_cleaning_procs: bool,

    /// The internal job ID of the job being populated, or 0 if none.
    /// This supports the '--on-job-exit caller' feature.
    pub caller_id: InternalJobId,
}

impl Default for ScopedData {
    fn default() -> Self {
        Self {
            eval_level: -1,
            is_subshell: false,
            is_event: false,
            readonly_commandline: false,
            is_interactive: false,
            suppress_fish_trace: false,
            read_limit: 0,
            is_cleaning_procs: false,
            caller_id: InternalJobId::default(),
        }
    }
}

/// Miscellaneous data.
#[derive(Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag is a fact of its own -- in startup, repainting, `complete -C` without \
              a command line, returning, exiting the script -- and any combination of them is \
              a state the Shell can be in, so no enum of states replaces them"
)]
pub struct LibraryData {
    /// A fake value to be returned by `builtin_commandline`. This is used by the completion
    /// machinery when wrapping: e.g. if `tig` wraps `git` then git completions need to see git on
    /// the command line.
    pub transient_commandline: ScopedRefCell<Option<WString>>,

    /// A file descriptor holding the current working directory.
    /// Note that the long-term design of fish will implement subshells using threads;
    /// these subshells necessarily may have distinct CWDs. The process-wide CWD is only
    /// used for transitory checks, such as surrounding `fork()`.
    /// fish code should generally NOT assume that the process-wide CWD matches this.
    /// Either resolve full paths, or use the `_at()` family of syscalls with this fd.
    /// This is never null and never invalid except in crazy error conditions
    /// (e.g. starting fish in a chmod 000 directory) which have yet to be rationalized.
    pub cwd_fd: Option<Arc<OwnedFd>>,

    /// Variables supporting the "status" builtin.
    pub status_vars: StatusVars,

    /// A counter incremented every time a command executes.
    pub exec_count: u64,

    /// A counter incremented every time a command produces a $status.
    pub status_count: u64,

    /// Last reader run count.
    pub last_exec_run_counter: u64,

    /// Number of recursive calls to the internal completion function.
    pub complete_recursion_level: u32,

    /// If set, we are currently within fish's initialization routines.
    pub within_fish_init: bool,

    /// If we're currently repainting the commandline.
    /// Useful to stop infinite loops.
    pub is_repaint: bool,

    /// Whether we called `builtin_complete` -C without parameter.
    pub builtin_complete_current_commandline: bool,

    /// Whether we should break or continue the current loop.
    /// This is set by the 'break' and 'continue' commands.
    pub loop_status: LoopStatus,

    /// Whether we should return from the current function.
    /// This is set by the 'return' command.
    pub returning: bool,

    /// Whether we should stop executing.
    /// This is set by the 'exit' command, and unset after `reader_read`.
    /// Note this only exits up to the "current script boundary." That is, a call to exit within a
    /// 'source' or 'read' command will only exit up to that command.
    pub exit_current_script: bool,
}

impl fmt::Debug for LibraryData {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LibraryData")
            .field("cwd_fd", &self.cwd_fd)
            .field("status_vars", &self.status_vars)
            .field("exec_count", &self.exec_count)
            .field("status_count", &self.status_count)
            .field("last_exec_run_counter", &self.last_exec_run_counter)
            .field("complete_recursion_level", &self.complete_recursion_level)
            .field("within_fish_init", &self.within_fish_init)
            .field("is_repaint", &self.is_repaint)
            .field(
                "builtin_complete_current_commandline",
                &self.builtin_complete_current_commandline,
            )
            .field("loop_status", &self.loop_status)
            .field("returning", &self.returning)
            .field("exit_current_script", &self.exit_current_script)
            .finish_non_exhaustive()
    }
}

impl LibraryData {
    /// The data of a new parser: no command run yet, and no reader run seen yet by `exec`'s
    /// warning about background jobs, which therefore warns the first time.
    #[must_use]
    pub fn new() -> Self {
        Self {
            last_exec_run_counter: u64::MAX,
            ..Default::default()
        }
    }
}

/// Status variables set by the main thread as jobs are parsed and read by various consumers.
#[derive(Debug, Default)]
pub struct StatusVars {
    /// Used to get the head of the current job (not the current command, at least for now)
    /// for `status current-command`.
    pub command: WString,
    /// Used to get the full text of the current job for `status current-commandline`.
    pub commandline: WString,
}

/// The result of `Parser::eval` family.
#[derive(Debug, Default)]
pub struct EvalRes {
    /// The value for $status.
    pub status: ProcStatus,

    /// If set, there was an error that should be considered a failed expansion, such as
    /// command-not-found. For example, `touch (not-a-command)` will not invoke 'touch' because
    /// command-not-found will mark `break_expand`.
    pub break_expand: bool,

    /// If set, no commands were executed and there we no errors.
    pub was_empty: bool,

    /// If set, no commands produced a $status value.
    pub no_status: bool,
}

impl EvalRes {
    /// The result of an evaluation that ended with `status`, nothing else set.
    #[must_use]
    pub fn new(status: ProcStatus) -> Self {
        Self {
            status,
            ..Default::default()
        }
    }
}

/// A newtype for the block index.
/// This is the naive position in the block list.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BlockId(usize);

/// Controls the behaviour when fish itself receives a signal and there are
/// no blocks on the stack.
/// The "outermost" parser is responsible for clearing the signal.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub enum CancelBehaviour {
    #[default]
    /// Return the signal to the caller
    Return,
    /// Clear the signal
    Clear,
}

/// The Shell's evaluation state, which every builtin and the reader are handed: the stack of
/// blocks, the jobs, the variables, the scoped flags and the library data, with the ways to
/// parse and evaluate source text within it.
#[expect(
    clippy::partial_pub_fields,
    reason = "the private fields hold the block stack's and the job list's invariants (a block \
              id is its index, popped only as the innermost), while the builtins and the reader \
              in other modules write the public ones; making them all private changes those \
              modules, and making them all public lets a caller break the invariants"
)]
pub struct Parser {
    /// Whether the reader has set up interactive input for this parser, which it does once.
    pub interactive_initialised: bool,

    /// The current filename we are evaluating, either from builtin source or on the command line.
    pub current_filename: ScopedRefCell<Option<FilenameRef>>,

    /// The currently executing Node.
    current_node: ScopedRefCell<Option<NodeRef<ast::JobPipeline>>>,

    /// The jobs associated with this parser.
    job_list: Vec<Rc<Job>>,

    /// Our store of recorded wait-handles. These are jobs that finished in the background,
    /// and have been reaped, but may still be wait'ed on.
    wait_handles: WaitHandleStore,

    /// The list of blocks.
    /// This is a stack; the topmost block is at the end. This is to avoid invalidating block
    /// indexes during recursive evaluation.
    block_list: Vec<Block>,

    /// Set of variables for the parser.
    pub variables: EnvStack,

    /// Data managed in a scoped fashion.
    scoped_data: ScopedCell<ScopedData>,

    /// Miscellaneous library data.
    pub library_data: LibraryData,

    /// If set, we synchronize universal variables after external commands,
    /// including sending on-variable change events.
    syncs_uvars: bool,

    /// The behaviour when fish itself receives a signal and there are no blocks on the stack.
    cancel_behaviour: CancelBehaviour,

    /// List of profile items.
    profile_items: Vec<ProfileItem>,

    /// Global event blocks.
    pub global_event_blocks: u64,

    /// Timeout for blocking terminal queries.
    pub blocking_query_timeout: Option<Duration>,

    /// If set, do not print certain error messages to stderr, to keep the tests clean.
    #[cfg(test)]
    pub test_only_suppress_stderr: bool,
}

impl fmt::Debug for Parser {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Parser")
            .field("interactive_initialised", &self.interactive_initialised)
            .field("block_list", &self.block_list)
            .field("scoped_data", &self.scoped_data.get())
            .field("library_data", &self.library_data)
            .field("syncs_uvars", &self.syncs_uvars)
            .field("cancel_behaviour", &self.cancel_behaviour)
            .field("profile_items", &self.profile_items)
            .field("global_event_blocks", &self.global_event_blocks)
            .field("blocking_query_timeout", &self.blocking_query_timeout)
            .finish_non_exhaustive()
    }
}

/// How the parser sets a variable: the scope and export of `EnvMode`, and whether the setting
/// is a user's direct action (`set`, `read`, an assignment), which may not touch a read-only
/// variable.
#[derive(Clone, Copy, Default)]
pub struct ParserEnvSetMode {
    /// The scope and export flags of the setting.
    pub mode: EnvMode,
    /// Whether the setting is a user's direct action, refused on a read-only variable.
    pub user: bool,
}

impl fmt::Debug for ParserEnvSetMode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ParserEnvSetMode")
            .field("user", &self.user)
            .finish_non_exhaustive()
    }
}

impl ParserEnvSetMode {
    /// A setting in `mode` by the Shell itself.
    #[must_use]
    pub fn new(mode: EnvMode) -> Self {
        Self { mode, user: false }
    }

    /// A setting in `mode` by a user's direct action.
    #[must_use]
    pub fn user(mode: EnvMode) -> Self {
        Self { mode, user: true }
    }
}

impl Parser {
    /// Create a parser.
    pub fn new(variables: EnvStack, cancel_behaviour: CancelBehaviour) -> Parser {
        let mut result = Self {
            interactive_initialised: false,
            current_node: ScopedRefCell::new(None),
            current_filename: ScopedRefCell::new(None),
            job_list: Vec::default(),
            wait_handles: WaitHandleStore::default(),
            block_list: Vec::default(),
            variables,
            scoped_data: ScopedCell::new(ScopedData::default()),
            library_data: LibraryData::new(),
            syncs_uvars: false,
            cancel_behaviour,
            profile_items: Vec::default(),
            global_event_blocks: 0,
            blocking_query_timeout: None,
            #[cfg(test)]
            test_only_suppress_stderr: false,
        };

        match open_dir(c".", BEST_O_SEARCH) {
            Ok(fd) => {
                result.libdata_mut().cwd_fd = Some(Arc::new(fd));
            }
            Err(error) => {
                perror_nix("Unable to open the current working directory", error);
            }
        }

        result
    }

    /// Adds a job to the beginning of the job list.
    ///
    /// # Panics
    ///
    /// If the job has no process, which is the caller's error.
    pub fn job_add(&mut self, job: Rc<Job>) {
        assert!(!job.processes.is_empty());
        self.jobs_mut().insert(0, job);
    }

    /// Return whether we are currently evaluating a function.
    pub fn is_function(&self) -> bool {
        self.blocks_iter_rev()
            // If a function sources a file, don't descend further.
            .take_while(|b| b.typ() != BlockType::Source)
            .any(Block::is_function_call)
    }

    /// Return whether we are currently evaluating a command substitution.
    pub fn is_command_substitution(&self) -> bool {
        self.blocks_iter_rev()
            // If a function sources a file, don't descend further.
            .take_while(|b| b.typ() != BlockType::Source)
            .any(|b| b.typ() == BlockType::Subst)
    }

    /// Returns the current line number, indexed from 1.
    pub fn lineno(&self) -> Option<NonZeroU32> {
        self.current_node
            .borrow()
            .as_ref()
            .and_then(NodeRef::lineno)
    }

    /// Returns the current line number, indexed from 1, or zero if not sourced.
    pub fn lineno_for_display(&self) -> u32 {
        self.lineno().map_or(0, NonZeroU32::get)
    }

    /// Returns a `NodeRef` to the current node being executed, if any.
    /// This can be used for lazy line number computation.
    pub fn current_node(&mut self) -> &ScopedRefCell<Option<NodeRef<ast::JobPipeline>>> {
        &self.current_node
    }

    /// Return whether we are currently evaluating a "block" such as an if statement.
    /// This supports 'status is-block'.
    pub fn is_block(&self) -> bool {
        // Note historically this has descended into 'source', unlike 'is_function'.
        self.blocks_iter_rev().any(|b| {
            ![
                BlockType::Top,
                BlockType::Subst,
                BlockType::VariableAssignment,
            ]
            .contains(&b.typ())
        })
    }

    /// Return whether we have a breakpoint block.
    pub fn is_breakpoint(&self) -> bool {
        self.blocks_iter_rev()
            .any(|b| b.typ() == BlockType::Breakpoint)
    }

    /// Return an iterator over the blocks, in reverse order.
    /// That is, the first block is the innermost block.
    pub fn blocks_iter_rev(&self) -> impl Iterator<Item = &Block> {
        self.block_list.iter().rev()
    }

    /// Return the block at a given index, where 0 is the innermost block.
    pub fn block_at_index(&self, index: usize) -> Option<&Block> {
        let block_list = &self.block_list;
        let block_count = block_list.len();
        if index >= block_count {
            None
        } else {
            Some(&block_list[block_count - 1 - index])
        }
    }

    /// Return the block at a given index, where 0 is the innermost block, mutably.
    pub fn block_at_index_mut(&mut self, index: usize) -> Option<&mut Block> {
        let block_list = &mut self.block_list;
        let block_count = block_list.len();
        if index >= block_count {
            None
        } else {
            Some(&mut block_list[block_count - 1 - index])
        }
    }

    /// Return the block with the given id, asserting it exists. Note ids are recycled.
    pub fn block_with_id(&self, id: BlockId) -> &Block {
        &self.block_list[id.0]
    }

    /// The block that encloses the block `id`, the one pushed before it, or `None` for the
    /// outermost.
    pub fn block_enclosing(&self, id: BlockId) -> Option<&Block> {
        id.0.checked_sub(1)
            .and_then(|index| self.block_list.get(index))
    }

    /// The number of blocks on the stack.
    pub fn blocks_size(&self) -> usize {
        self.block_list.len()
    }

    /// Get the list of jobs.
    pub fn jobs(&self) -> &[Rc<Job>] {
        &self.job_list
    }

    /// Get the list of jobs, mutably, the newest first.
    pub fn jobs_mut(&mut self) -> &mut Vec<Rc<Job>> {
        &mut self.job_list
    }

    /// Get the variables.
    pub fn vars(&self) -> &EnvStack {
        &self.variables
    }

    /// Get a copy of the scoped data.
    #[inline]
    pub fn scope(&self) -> ScopedData {
        self.scoped_data.get()
    }

    /// Modify the scoped values for the duration of the caller's scope (or whenever the `ParserScope` is dropped).
    /// This accepts a closure which modifies the `ScopedData`, and returns a `ParserScope` which restores the
    /// data when dropped.
    pub fn push_scope<F: FnOnce(&mut ScopedData)>(&self, modifier: F) -> impl DerefMut + use<F> {
        self.scoped_data.scoped_mod(modifier)
    }

    /// Get the library data.
    pub fn libdata(&self) -> &LibraryData {
        &self.library_data
    }

    /// Get the library data, mutably.
    pub fn libdata_mut(&mut self) -> &mut LibraryData {
        &mut self.library_data
    }

    /// Get our wait handle store.
    pub fn wait_handles(&self) -> &WaitHandleStore {
        &self.wait_handles
    }
    /// Get our wait handle store, mutably.
    pub fn mut_wait_handles(&mut self) -> &mut WaitHandleStore {
        &mut self.wait_handles
    }

    /// Get and set the last proc statuses.
    pub fn last_status(&self) -> c_int {
        self.vars().last_status()
    }

    /// The statuses of the last job: its own and its processes' (`$pipestatus`).
    pub fn last_statuses(&self) -> Statuses {
        self.vars().last_statuses()
    }

    /// Set the statuses of the last job to `s`.
    pub fn set_last_statuses(&self, s: Statuses) {
        self.vars().set_last_statuses(s);
    }

    /// Cover of `vars().set()`, which also fires any returned event handlers.
    pub fn set_var_and_fire(
        &mut self,
        key: &wstr,
        mode: ParserEnvSetMode,
        vals: Vec<WString>,
    ) -> EnvStackSetResult {
        let res = self.set_var(key, mode, vals);
        if res == EnvStackSetResult::Ok {
            event::fire(self, Event::variable_set(key.to_owned()));
        }
        res
    }

    /// Whether the reader is repainting the command line, which a variable's setting passes on
    /// to the environment (to stop loops of repaints).
    pub fn is_repainting(&self) -> bool {
        self.libdata().is_repaint
    }

    /// The environment's mode of setting for `mode`, with whether the command line is being
    /// repainted.
    pub fn convert_env_set_mode(&self, mode: ParserEnvSetMode) -> EnvSetMode {
        EnvSetMode::new_with(mode.mode, mode.user, self.is_repainting())
    }

    /// Cover of `vars().set()`, without firing events
    pub fn set_var(
        &mut self,
        key: &wstr,
        mode: ParserEnvSetMode,
        vals: Vec<WString>,
    ) -> EnvStackSetResult {
        let mode = self.convert_env_set_mode(mode);
        self.vars().set(key, mode, vals)
    }

    /// Cover of `vars().set_one()`, without firing events
    pub fn set_one(
        &mut self,
        key: &wstr,
        mode: ParserEnvSetMode,
        val: WString,
    ) -> EnvStackSetResult {
        let mode = self.convert_env_set_mode(mode);
        self.vars().set_one(key, mode, val)
    }

    /// Cover of `vars().set_empty()`, without firing events
    pub fn set_empty(&mut self, key: &wstr, mode: ParserEnvSetMode) -> EnvStackSetResult {
        let mode = self.convert_env_set_mode(mode);
        self.vars().set_empty(key, mode)
    }

    /// Cover of `vars().remove()`, without firing events
    pub fn remove_var(&mut self, key: &wstr, mode: ParserEnvSetMode) -> EnvStackSetResult {
        let mode = self.convert_env_set_mode(mode);
        self.vars().remove(key, mode)
    }

    /// Update any universal variables and send event handlers.
    /// If `always` is set, then do it even if we have no pending changes (that is, look for
    /// changes from other fish instances); otherwise only sync if this instance has changed uvars.
    pub fn sync_uvars_and_fire(&mut self, always: bool) {
        if self.syncs_uvars {
            let evts = self.vars().universal_sync(always, self.is_repainting());
            for evt in evts {
                event::fire(self, evt);
            }
        }
    }

    /// Pushes a new block. Returns an id (index) of the block, which is stored in the parser.
    pub fn push_block(&mut self, mut block: Block) -> BlockId {
        block.src_filename = self.current_filename();
        block.src_node.clone_from(&self.current_node.borrow());
        if block.typ() != BlockType::Top {
            let new_scope = block.typ() == BlockType::FunctionCall { shadows: true };
            self.vars().push(new_scope);
        }

        let block_list = &mut self.block_list;
        block_list.push(block);
        BlockId(block_list.len() - 1)
    }

    /// Remove the outermost block, asserting it's the given one.
    ///
    /// # Panics
    ///
    /// If `expected` is not the innermost block, which is the caller's error.
    pub fn pop_block(&mut self, expected: BlockId) {
        let block = {
            let block_list = &mut self.block_list;
            assert_eq!(Some(expected.0), block_list.len().checked_sub(1));
            let Some(block) = block_list.pop() else {
                unreachable!("the assertion above found a block on the stack")
            };
            block
        };
        if block.wants_pop_env() {
            self.vars().pop(self.is_repainting());
        }
    }

    /// Return the function name for the specified stack frame. Default is one (current frame).
    pub fn get_function_name(&self, level: i32) -> Option<WString> {
        if level == 0 {
            // Return the function name for the level preceding the most recent breakpoint. If there
            // isn't one return the function name for the current level.
            // Walk until we find a breakpoint, then take the next function.
            return self
                .blocks_iter_rev()
                .skip_while(|b| b.typ() != BlockType::Breakpoint)
                .find_map(|b| match b.data() {
                    Some(BlockData::Function { name, .. }) => Some(name.clone()),
                    _ => None,
                });
        }

        self.blocks_iter_rev()
            // Historical: If we want the topmost function, but we are really in a file sourced by a
            // function, don't consider ourselves to be in a function.
            .take_while(|b| !(level == 1 && b.typ() == BlockType::Source))
            .map(|b| (b, 0))
            .map(|(b, level)| {
                if b.is_function_call() {
                    (b, level + 1)
                } else {
                    (b, level)
                }
            })
            .skip_while(|(_, l)| *l != level)
            .inspect(|(b, _)| debug_assert!(b.is_function_call()))
            .map(|(b, _)| {
                let Some(BlockData::Function { name, .. }) = b.data() else {
                    unreachable!(
                        "a function call's block keeps its function's data, as \
                         Block::function_block makes it"
                    )
                };
                name.clone()
            })
            .next()
    }

    /// Promotes a job to the front of the list.
    pub fn job_promote_at(&mut self, job_pos: usize) {
        // Move the job to the beginning.
        self.jobs_mut().rotate_left(job_pos);
    }

    /// Return the job with the specified job ID. If id is 0 or less, return the last job used.
    pub fn job_with_id(&self, job_id: MaybeJobId) -> Option<Rc<Job>> {
        for job in self.jobs() {
            if job_id.is_none() || job_id == job.job_id() {
                return Some(job.clone());
            }
        }
        None
    }

    /// Returns the job with the given pid.
    pub fn job_get_from_pid(&self, pid: Pid) -> Option<Rc<Job>> {
        self.job_get_with_index_from_pid(pid).map(|t| t.1)
    }

    /// Returns the job and job index with the given pid.
    /// This assumes that all external jobs have a pid.
    pub fn job_get_with_index_from_pid(&self, pid: Pid) -> Option<(usize, Rc<Job>)> {
        for (i, job) in self.jobs().iter().enumerate() {
            for p in job.external_procs() {
                // An external process has its pid: `external_procs` yields no other.
                if p.pid() == Some(pid) {
                    return Some((i, job.clone()));
                }
            }
        }
        None
    }

    /// Returns a new profile item if profiling is active. The caller should fill it in.
    /// The Parser will deallocate it.
    /// If profiling is not active, this returns None.
    pub fn create_profile_item(&mut self) -> Option<usize> {
        if PROFILING_ACTIVE.load() {
            let profile_items = &mut self.profile_items;
            profile_items.push(ProfileItem::new());
            return Some(profile_items.len() - 1);
        }
        None
    }

    /// The profile items, mutably, for the executor to fill in the one
    /// [`Parser::create_profile_item`] made.
    pub fn profile_items_mut(&mut self) -> &mut Vec<ProfileItem> {
        &mut self.profile_items
    }

    /// Flush profiling data to the given filename.
    pub fn flush_profiling(&mut self, path: &OsStr) {
        // Save profiling information. OK to not use CLOEXEC here because this is called while fish is
        // exiting (and hence will not fork).
        let mut f = match std::fs::File::create(path) {
            Ok(f) => f,
            Err(error) => {
                flog!(
                    warning,
                    sprintf!(
                        "Could not write profiling information to file '%s': %s",
                        path.to_string_lossy(),
                        error.to_string()
                    )
                );
                return;
            }
        };
        let profile_items = &mut self.profile_items;
        print_profile(&*profile_items, &mut f);
        profile_items.clear();
    }

    /// Returns the file currently evaluated by the parser. This can be different than
    /// `reader_current_filename`, e.g. if we are evaluating a function defined in a different file
    /// than the one currently read.
    pub fn current_filename(&self) -> Option<FilenameRef> {
        self.blocks_iter_rev()
            .find_map(|b| match b.data() {
                Some(BlockData::Function { name, .. }) => {
                    function::get_props(name).and_then(|props| props.definition_file.clone())
                }
                Some(BlockData::Source { file, .. }) => Some(file.clone()),
                _ => None,
            })
            .or_else(|| self.current_filename.borrow().clone())
    }

    /// Return if we are interactive, which means we are executing a command that the user typed in
    /// (and not, say, a prompt).
    pub fn is_interactive(&self) -> bool {
        self.scope().is_interactive
    }

    /// Return whether the number of functions in the stack exceeds our stack depth limit.
    pub fn function_stack_is_overflowing(&self) -> bool {
        // We are interested in whether the count of functions on the stack exceeds
        // FISH_MAX_STACK_DEPTH. We don't separately track the number of functions, but we can have a
        // fast path through the eval_level. If the eval_level is in bounds, so must be the stack depth.
        if self.scope().eval_level <= FISH_MAX_STACK_DEPTH {
            return false;
        }
        // Count the functions.
        let depth = self
            .blocks_iter_rev()
            .filter(|b| b.is_function_call())
            .count();
        depth > (FISH_MAX_STACK_DEPTH as usize)
    }

    /// Mark whether we should sync universal variables.
    pub fn set_syncs_uvars(&mut self, flag: bool) {
        self.syncs_uvars = flag;
    }

    /// Return the operation context for this parser.
    pub fn context(&mut self) -> OperationContext<'_> {
        OperationContext::foreground(
            self,
            Box::new(|| signal_check_cancel() != 0),
            EXPANSION_LIMIT_DEFAULT,
        )
    }

    /// Checks if the max eval depth has been exceeded
    pub fn is_eval_depth_exceeded(&self) -> bool {
        self.scope().eval_level >= FISH_MAX_EVAL_DEPTH
    }

    /// Return whether we should suppress certain error printing during tests.
    #[cfg(test)]
    pub fn test_only_suppress_stderr(&self) -> bool {
        self.test_only_suppress_stderr
    }

    /// Return whether we should suppress certain error printing during tests: never, outside
    /// them.
    #[cfg(not(test))]
    pub fn test_only_suppress_stderr(&self) -> bool {
        false
    }

    /// Set the terminal's colour theme variable to `dark`, `light` or `unknown` by the
    /// perceived lightness of the terminal's background colour, if it changed, firing its
    /// event handlers.
    pub(crate) fn set_colour_theme(
        &mut self,
        background_colour: Option<&crate::input::BackgroundColour>,
    ) {
        let colour_theme = match background_colour.map(|colour| colour.perceived_lightness()) {
            Some(x) if x < 0.5 => L!("dark"),
            Some(_) => L!("light"),
            None => L!("unknown"),
        };
        if self
            .vars()
            .get(FISH_TERMINAL_COLOUR_THEME_VAR)
            .is_some_and(|var| var.as_list() == [colour_theme])
        {
            return;
        }
        flogf!(
            reader,
            "Setting %s to %s",
            FISH_TERMINAL_COLOUR_THEME_VAR,
            colour_theme
        );
        self.set_var_and_fire(
            FISH_TERMINAL_COLOUR_THEME_VAR,
            ParserEnvSetMode::new(EnvMode::GLOBAL),
            vec![colour_theme.to_owned()],
        );
    }
}

/// Print profiling information to the specified stream.
fn print_profile(items: &[ProfileItem], out: &mut File) {
    let col_width = 10;
    _ = out.write_all(
        format!(
            "{:^col_width$} {:^col_width$} Command\n",
            "Time (μs)", "Sum (μs)",
        )
        .as_bytes(),
    );
    for (index, item) in items.iter().enumerate() {
        if item.skipped || item.cmd.is_empty() {
            continue;
        }

        let total_time = item.duration;

        // Compute the self time as the total time, minus the total time consumed by subsequent
        // items exactly one eval level deeper.
        let mut self_time = item.duration;
        for nested_item in &items[index + 1..] {
            if nested_item.skipped {
                continue;
            }

            // If the eval level is not larger, then we have exhausted nested items.
            if nested_item.level <= item.level {
                break;
            }

            // If the eval level is exactly one more than our level, it is a directly nested item.
            if nested_item.level == item.level + 1 {
                self_time -= nested_item.duration;
            }
        }

        let level = item.level.unsigned_abs().saturating_add(1);
        _ = out.write_all(
            format!(
                "{:>col_width$} {:>col_width$} {:->level$} ",
                self_time, total_time, '>'
            )
            .as_bytes(),
        );
        let indentation_level = col_width + 1 + col_width + 1 + level + 1;
        let indented_cmd = item.cmd.replace(
            L!("\n"),
            &(WString::from("\n") + &wstr::repeat(L!(" "), indentation_level)[..]),
        );
        _ = out.write_all(&wcs2bytes(&indented_cmd));
        _ = out.write_all(b"\n");
    }
}

/// Types of blocks.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub enum BlockType {
    /// While loop block
    WhileBlock,
    /// For loop block
    ForBlock,
    /// If block
    IfBlock,
    /// Function invocation block
    FunctionCall {
        /// Whether the call's variables shadow the caller's in a scope of their own, as they do
        /// but for a function defined with `--no-scope-shadowing`.
        shadows: bool,
    },
    /// Switch block
    SwitchBlock,
    /// Command substitution scope
    Subst,
    /// Outermost block
    #[default]
    Top,
    /// Unconditional block
    Begin,
    /// Block created by the . (source) builtin
    Source,
    /// Block created on event notifier invocation
    Event,
    /// Breakpoint block
    Breakpoint,
    /// Variable assignment before a command
    VariableAssignment,
}

/// Possible states for a loop.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub enum LoopStatus {
    /// current loop block executed as normal
    #[default]
    Normals,
    /// current loop block should be removed
    Breaks,
    /// current loop block should be skipped
    Continues,
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;
    use std::os::fd::AsRawFd as _;

    use atomos_aosh_wcstringutil::join_strings;
    use atomos_aosh_widestring::str2wcstring;
    use libc::{SIGINT, c_int};

    use super::{CancelBehaviour, Parser};
    use crate::{
        ast::{self, Ast, JobList, Kind, Node, Traversal, is_same_node},
        builtins::{
            STATUS_CMD_ERROR, STATUS_CMD_OK, STATUS_CMD_UNKNOWN, STATUS_ILLEGAL_CMD,
            STATUS_UNMATCHED_WILDCARD,
        },
        env::EnvStack,
        expand::ExpandFlags,
        io::{IoBufferfill, IoChain},
        parse_constants::{
            ParseErrorCode, ParseIssue, ParseTokenType, ParseTreeFlags, StatementDecoration,
        },
        parse_util::{detect_errors_in_argument, detect_parse_errors},
        prelude::*,
        reader::{fake_scoped_reader, reader_reset_interrupted},
        signal::{signal_clear_cancel, signal_set_handlers},
        tests::prelude::*,
    };

    /// The errors `detect_parse_errors` finds in `src`, incomplete input accepted.
    fn detect_errors(src: &str) -> Result<(), ParseIssue> {
        detect_parse_errors(&WString::from(src), None, true /* accept incomplete */)
    }

    /// The errors `detect_errors_in_argument` finds in the first argument of `src`.
    fn detect_argument_errors(src: &str) -> Result<(), ParseIssue> {
        let src = str2wcstring(src);
        let ast = ast::parse_argument_list(&src, ParseTreeFlags::default(), None);
        if ast.errored() {
            return ParseIssue::ERROR;
        }
        let args = &ast.top().arguments;
        let first_arg = args.first().expect("Failed to parse an argument");
        let mut errors = None;
        detect_errors_in_argument(first_arg, first_arg.source(&src), &mut errors)
    }

    /// Verifies: REQ-SHELL-9. Technique: syntax. Oracle: specification.
    ///
    /// Block nesting, and `case`, `else` and `break` outside the block they belong to.
    #[test]
    fn misplaced_block_keywords_are_detected() {
        let _serial = serial();
        test_init();
        // Testing block nesting
        assert!(
            detect_errors("if; end").is_err(),
            "Incomplete if statement undetected"
        );
        assert!(
            detect_errors("if test; echo").is_err(),
            "Missing end undetected"
        );
        assert!(
            detect_errors("if test; end; end").is_err(),
            "Unbalanced end undetected"
        );

        // Testing detection of invalid use of builtin commands
        assert!(
            detect_errors("case foo").is_err(),
            "'case' command outside of block context undetected"
        );
        assert!(
            detect_errors("switch ggg; if true; case foo;end;end").is_err(),
            "'case' command outside of switch block context undetected"
        );
        assert!(
            detect_errors("else").is_err(),
            "'else' command outside of conditional block context undetected"
        );
        assert!(
            detect_errors("else if").is_err(),
            "'else if' command outside of conditional block context undetected"
        );
        assert!(
            detect_errors("if false; else if; end").is_err(),
            "'else if' missing command undetected"
        );

        assert!(
            detect_errors("break").is_err(),
            "'break' command outside of loop block context undetected"
        );

        assert!(
            detect_errors("break --help").is_ok(),
            "'break --help' incorrectly marked as error"
        );

        assert!(
            detect_errors("while false ; function foo ; break ; end ; end ").is_err(),
            "'break' command inside function allowed to break from loop outside it"
        );

        assert!(
            detect_errors("for i in foo ; switch $i ; case blah ; break; end; end ").is_ok(),
            "'break' command inside switch falsely reported as error"
        );
    }

    /// Verifies: REQ-SHELL-6, REQ-SHELL-9. Technique: syntax. Oracle: specification.
    ///
    /// `exec`, `and`, `or` and `return` where a pipeline cannot hold them, and an argument to
    /// `end`.
    #[test]
    fn misplaced_pipeline_commands_and_arguments_to_end_are_detected() {
        let _serial = serial();
        test_init();
        assert!(
            detect_errors("exec ls|less").is_err() && detect_errors("echo|return").is_err(),
            "Invalid pipe command undetected"
        );

        assert!(
            detect_errors("or cat | cat").is_ok() && detect_errors("and cat | cat").is_ok(),
            "boolean command at beginning of pipeline falsely reported as error"
        );

        assert!(
            detect_errors("cat | and cat").is_err(),
            "'and' command in pipeline not reported as error"
        );

        assert!(
            detect_errors("cat | or cat").is_err(),
            "'or' command in pipeline not reported as error"
        );

        assert!(
            detect_errors("cat | exec").is_err() && detect_errors("exec | cat").is_err(),
            "'exec' command in pipeline not reported as error"
        );

        assert!(
            detect_errors("begin ; end arg").is_err(),
            "argument to 'end' not reported as error"
        );

        assert!(
            detect_errors("switch foo ; end arg").is_err(),
            "argument to 'end' not reported as error"
        );

        assert!(
            detect_errors("if true; else if false ; end arg").is_err(),
            "argument to 'end' not reported as error"
        );

        assert!(
            detect_errors("if true; else ; end arg").is_err(),
            "argument to 'end' not reported as error"
        );

        assert!(
            detect_errors("begin ; end 2> /dev/null").is_ok(),
            "redirection after 'end' wrongly reported as error"
        );
    }

    /// Verifies: REQ-SHELL-5, REQ-SHELL-6. Technique: syntax, boundary. Oracle: specification.
    ///
    /// A pipe, a conjunction, a command substitution or a brace left open is incomplete, while
    /// a pipe with nothing before or after it and a brace never opened are errors.
    #[test]
    fn unfinished_pipes_conjunctions_and_braces_are_told_from_errors() {
        let _serial = serial();
        test_init();
        assert_eq!(
            detect_errors("true | "),
            ParseIssue::INCOMPLETE,
            "unterminated pipe not reported properly"
        );

        assert_eq!(
            detect_errors("echo (\nfoo\n  bar"),
            ParseIssue::INCOMPLETE,
            "unterminated multiline subshell not reported properly"
        );

        assert_eq!(
            detect_errors("begin ; true ; end | "),
            ParseIssue::INCOMPLETE,
            "unterminated pipe not reported properly"
        );

        assert_eq!(
            detect_errors(" | true "),
            ParseIssue::ERROR,
            "leading pipe not reported properly"
        );

        assert_eq!(
            detect_errors("true | # comment"),
            ParseIssue::INCOMPLETE,
            "comment after pipe not reported as incomplete"
        );

        assert!(
            detect_errors("true | # comment \n false ").is_ok(),
            "comment and newline after pipe wrongly reported as error"
        );

        assert_eq!(
            detect_errors("true | ; false "),
            ParseIssue::ERROR,
            "semicolon after pipe not detected as error"
        );

        assert_eq!(
            detect_errors("true && "),
            ParseIssue::INCOMPLETE,
            "unterminated conjunction not reported properly"
        );

        assert!(
            detect_errors("true && \n true").is_ok(),
            "newline after && reported as error"
        );

        assert_eq!(
            detect_errors("true || \n"),
            ParseIssue::INCOMPLETE,
            "unterminated conjunction not reported properly"
        );

        assert_eq!(
            detect_errors("begin ; echo hi; }"),
            ParseIssue::ERROR,
            "closing of unopened brace statement not reported properly"
        );

        assert_eq!(
            detect_errors("begin {"), // }
            ParseIssue::INCOMPLETE,
            "brace after begin not reported properly"
        );
        assert_eq!(
            detect_errors("a=b {"), // }
            ParseIssue::INCOMPLETE,
            "brace after variable override not reported properly"
        );
    }

    /// Verifies: REQ-SHELL-4, REQ-SHELL-6. Technique: syntax. Oracle: specification.
    ///
    /// A bad variable expansion, and a bad command substitution, inside one argument.
    #[test]
    fn bad_expansions_inside_an_argument_are_detected() {
        let _serial = serial();
        test_init();
        assert!(
            detect_argument_errors("foo").is_ok(),
            "simple argument reported as error"
        );

        assert!(
            detect_argument_errors("''").is_ok(),
            "Empty string reported as error"
        );

        assert!(
            detect_argument_errors("foo$$").unwrap_err().error,
            "Bad variable expansion not reported as error"
        );

        assert!(
            detect_argument_errors("foo$@").unwrap_err().error,
            "Bad variable expansion not reported as error"
        );

        // Within command substitutions, we should be able to detect everything that
        // detect_errors can detect.
        assert!(
            detect_argument_errors("foo(cat | or cat)")
                .unwrap_err()
                .error,
            "Bad command substitution not reported as error"
        );
    }

    /// Verifies: REQ-SHELL-9. Technique: syntax. Oracle: specification.
    ///
    /// `and` and `or` after a job sent to the background, and a backgrounded condition of
    /// `if`, `else if` and `while`; `not` there is no error.
    #[test]
    fn conjunctions_and_conditions_after_a_background_job_are_detected() {
        let _serial = serial();
        test_init();
        assert!(
            detect_errors("false & ; and cat").is_err(),
            "'and' command after background not reported as error"
        );

        assert!(
            detect_errors("true & ; or cat").is_err(),
            "'or' command after background not reported as error"
        );

        assert!(
            detect_errors("true & ; not cat").is_ok(),
            "'not' command after background falsely reported as error"
        );

        assert!(
            detect_errors("if true & ; end").is_err(),
            "backgrounded 'if' conditional not reported as error"
        );

        assert!(
            detect_errors("if false; else if true & ; end").is_err(),
            "backgrounded 'else if' conditional not reported as error"
        );

        assert!(
            detect_errors("while true & ; end").is_err(),
            "backgrounded 'while' conditional not reported as error"
        );
    }

    /// Verifies: REQ-SHELL-6, REQ-SHELL-9. Technique: syntax. Oracle: specification.
    ///
    /// `&&` and `||` with no job on one side of them.
    #[test]
    fn bogus_boolean_operators_are_detected() {
        let _serial = serial();
        test_init();
        assert!(
            detect_errors("true | || false").is_err(),
            "bogus boolean statement error not detected"
        );

        assert!(
            detect_errors("|| false").is_err(),
            "bogus boolean statement error not detected"
        );

        assert!(
            detect_errors("&& false").is_err(),
            "bogus boolean statement error not detected"
        );

        assert!(
            detect_errors("true ; && false").is_err(),
            "bogus boolean statement error not detected"
        );

        assert!(
            detect_errors("true ; || false").is_err(),
            "bogus boolean statement error not detected"
        );

        assert!(
            detect_errors("true || && false").is_err(),
            "bogus boolean statement error not detected"
        );

        assert!(
            detect_errors("true && || false").is_err(),
            "bogus boolean statement error not detected"
        );

        assert!(
            detect_errors("true && && false").is_err(),
            "bogus boolean statement error not detected"
        );
    }

    /// Asserts that `src` parses without an error exactly if `ok` is set.
    fn assert_parses(src: &str, ok: bool) {
        let ast = ast::parse(&WString::from(src), ParseTreeFlags::default(), None);
        assert_eq!(ast.errored(), !ok);
    }

    /// Verifies: REQ-SHELL-6, REQ-SHELL-9. Technique: syntax. Oracle: specification.
    #[test]
    fn ast_parse_accepts_well_formed_scripts_and_refuses_others() {
        let _serial = serial();
        test_init();
        assert_parses("; ; ; ", true);
        assert_parses("if ; end", false);
        assert_parses("if true ; end", true);
        assert_parses("if true; end ; end", false);
        assert_parses("if end; end ; end", false);
        assert_parses("if end", false);
        assert_parses("end", false);
        assert_parses("for i i", false);
        assert_parses("for i in a b c ; end", true);
        assert_parses("begin end", true);
        assert_parses("begin; end", true);
        assert_parses("begin if true; end; end;", true);
        assert_parses("begin if true ; echo hi ; end; end", true);
        assert_parses("true && false || false", true);
        assert_parses("true || false; and true", true);
        assert_parses("true || ||", false);
        assert_parses("|| true", false);
        assert_parses("true || \n\n false", true);
    }

    // Given that we have an array of 'fuzz_count' strings, we wish to enumerate all permutations of
    // 'len' values. We do this by incrementing an integer, interpreting it as "base fuzz_count".
    fn string_for_permutation(fuzzes: &[&wstr], len: usize, permutation: usize) -> Option<WString> {
        let mut remaining_permutation = permutation;
        let mut out_str = WString::new();
        for _i in 0..len {
            let index = remaining_permutation % fuzzes.len();
            remaining_permutation /= fuzzes.len();
            out_str.push_utfstr(fuzzes[index]);
            out_str.push(' ');
        }
        // Return false if we wrapped.
        (remaining_permutation == 0).then_some(out_str)
    }

    /// Verifies: REQ-SHELL-6. Technique: exhaustive. Oracle: invariant.
    ///
    /// Every sequence of up to four keywords and operators parses, as an error or not, without
    /// the parser panicking or hanging.
    #[test]
    fn ast_parse_survives_every_sequence_of_up_to_four_keywords() {
        let _serial = serial();
        test_init();
        let fuzzes = [
            L!("if"),
            L!("else"),
            L!("for"),
            L!("in"),
            L!("while"),
            L!("begin"),
            L!("function"),
            L!("switch"),
            L!("case"),
            L!("end"),
            L!("and"),
            L!("or"),
            L!("not"),
            L!("command"),
            L!("builtin"),
            L!("foo"),
            L!("|"),
            L!("^"),
            L!("&"),
            L!(";"),
        ];

        // Generate a list of strings of all keyword / token combinations.
        let mut src = WString::new();
        src.reserve(128);

        let max_len = 5;
        for len in 0..max_len {
            // We wish to look at all permutations of 4 elements of 'fuzzes' (with replacement).
            // Construct an int and keep incrementing it.
            let mut permutation = 0;
            while let Some(src) = string_for_permutation(&fuzzes, len, permutation) {
                permutation += 1;
                _ = ast::parse(&src, ParseTreeFlags::default(), None);
            }
        }
    }

    // Parse a statement, returning the command, args (joined by spaces), and the decoration. Returns
    // true if successful.
    fn parse_ll2(src: &wstr) -> Option<(WString, WString, StatementDecoration)> {
        let ast = ast::parse(src, ParseTreeFlags::default(), None);
        if ast.errored() {
            return None;
        }

        // Get the statement. Should only have one.
        let mut statement = None;
        for n in Traversal::new(ast.top()) {
            if let Kind::DecoratedStatement(tmp) = n.kind() {
                assert!(
                    statement.is_none(),
                    "More than one decorated statement found in '{src}'"
                );
                statement = Some(tmp);
            }
        }
        let statement = statement.expect("No decorated statement found");

        // Return its decoration and command.
        let out_deco = statement.decoration();
        let out_cmd = statement.command.source(src).to_owned();

        // Return arguments separated by spaces.
        let out_joined_args = join_strings(
            &statement
                .args_or_redirs
                .iter()
                .filter(|a| a.is_argument())
                .map(|a| a.source(src))
                .collect::<Vec<_>>(),
            ' ',
        );

        Some((out_cmd, out_joined_args, out_deco))
    }

    /// Asserts that `src` parses into one decorated statement of the command `command`, the
    /// arguments `arguments` joined by spaces, and the decoration `decoration`.
    fn assert_ll2(src: &str, command: &str, arguments: &str, decoration: StatementDecoration) {
        let (cmd, args, deco) = parse_ll2(&WString::from(src)).unwrap();
        assert_eq!(cmd, WString::from(command));
        assert_eq!(args, WString::from(arguments));
        assert_eq!(deco, decoration);
    }

    /// Verifies: REQ-SHELL-6. Technique: partition. Oracle: specification.
    ///
    /// Test the LL2 (two token lookahead) nature of the parser by exercising the special builtin
    /// and command handling. In particular, 'command foo' should be a decorated statement 'foo'
    /// but 'command -help' should be an undecorated statement 'command' with argument '--help',
    /// and NOT attempt to run a command called '--help'.
    #[test]
    fn decorations_are_told_from_commands_by_two_tokens_of_lookahead() {
        let _serial = serial();
        test_init();
        assert_ll2("echo hello", "echo", "hello", StatementDecoration::None);
        assert_ll2(
            "command echo hello",
            "echo",
            "hello",
            StatementDecoration::Command,
        );
        assert_ll2(
            "exec echo hello",
            "echo",
            "hello",
            StatementDecoration::Exec,
        );
        assert_ll2(
            "command command hello",
            "command",
            "hello",
            StatementDecoration::Command,
        );
        assert_ll2("command -- less", "less", "", StatementDecoration::Command);
        assert_ll2(
            "command -- less -R",
            "less",
            "-R",
            StatementDecoration::Command,
        );
        assert_ll2("builtin -- -q", "-q", "", StatementDecoration::Builtin);
        assert_ll2("exec -- -a", "-a", "", StatementDecoration::Exec);
        assert_ll2(
            "builtin command hello",
            "command",
            "hello",
            StatementDecoration::Builtin,
        );
        assert_ll2(
            "command --help",
            "command",
            "--help",
            StatementDecoration::None,
        );
        assert_ll2("command -h", "command", "-h", StatementDecoration::None);
        assert_ll2("command", "command", "", StatementDecoration::None);
        assert_ll2("command -", "command", "-", StatementDecoration::None);
        assert_ll2("command --", "command", "--", StatementDecoration::None);
        assert_ll2(
            "builtin --names",
            "builtin",
            "--names",
            StatementDecoration::None,
        );
        assert_ll2("function", "function", "", StatementDecoration::None);
        assert_ll2(
            "function --help",
            "function",
            "--help",
            StatementDecoration::None,
        );
    }

    /// Asserts that `src` parses without an error into a tree of exactly one node of which
    /// `is_kind` holds.
    fn assert_one_node_of_kind(src: &str, is_kind: impl Fn(&Kind<'_>) -> bool) {
        let ast = ast::parse(&WString::from(src), ParseTreeFlags::default(), None);
        assert!(!ast.errored());
        assert_eq!(
            Traversal::new(ast.top())
                .filter(|n| is_kind(&n.kind()))
                .count(),
            1
        );
    }

    /// Verifies: REQ-SHELL-6. Technique: partition. Oracle: specification.
    ///
    /// Verify that 'function -h' and 'function --help' are plain statements but 'function --foo'
    /// is not (fish-shell issue 1240).
    #[test]
    fn function_help_options_make_a_plain_statement() {
        let _serial = serial();
        test_init();
        assert_one_node_of_kind("function -h", |kind| {
            matches!(kind, ast::Kind::DecoratedStatement(_))
        });
        assert_one_node_of_kind("function --help", |kind| {
            matches!(kind, ast::Kind::DecoratedStatement(_))
        });
        assert_one_node_of_kind("function --foo; end", |kind| {
            matches!(kind, ast::Kind::FunctionHeader(_))
        });
        assert_one_node_of_kind("function foo; end", |kind| {
            matches!(kind, ast::Kind::FunctionHeader(_))
        });
    }

    /// Verifies: REQ-SHELL-5, REQ-SHELL-6. Technique: syntax. Oracle: specification.
    ///
    /// Very ad-hoc tests for issues encountered: `case` ending a job list, a bare assignment
    /// that does not hang, unterminated input left unterminated, and `time` before `--`.
    #[test]
    fn ad_hoc_parse_regressions_stay_fixed() {
        let _serial = serial();
        test_init();
        // Ensure that 'case' terminates a job list.
        let src = L!("switch foo ; case bar; case baz; end");
        let ast = ast::parse(src, ParseTreeFlags::default(), None);
        assert!(!ast.errored());
        // Expect two CaseItems. The bug was that we'd
        // try to run a command 'case'.
        assert_eq!(
            Traversal::new(ast.top())
                .filter(|n| matches!(n.kind(), ast::Kind::CaseItem(_)))
                .count(),
            2
        );

        // Ensure that naked variable assignments don't hang.
        // The bug was that "a=" would produce an error but not be consumed,
        // leading to an infinite loop.

        // By itself it should produce an error.
        let ast = ast::parse(L!("a="), ParseTreeFlags::default(), None);
        assert!(ast.errored());

        let flags = ParseTreeFlags {
            leave_unterminated: true,
            ..ParseTreeFlags::default()
        };

        // If we are leaving things unterminated, this should not produce an error.
        // i.e. when typing "a=" at the command line, it should be treated as valid
        // because we don't want to color it as an error.
        let ast = ast::parse(L!("a="), flags, None);
        assert!(!ast.errored());

        let mut errors = vec![];
        _ = ast::parse(L!("begin; echo ("), flags, Some(&mut errors));
        assert_eq!(errors.len(), 1);
        assert_eq!(
            errors[0].code,
            ParseErrorCode::TokenizerUnterminatedSubshell
        );

        errors.clear();
        _ = ast::parse(L!("for x in ("), flags, Some(&mut errors));
        assert_eq!(errors.len(), 1);
        assert_eq!(
            errors[0].code,
            ParseErrorCode::TokenizerUnterminatedSubshell
        );

        errors.clear();
        _ = ast::parse(L!("begin; echo '"), flags, Some(&mut errors));
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].code, ParseErrorCode::TokenizerUnterminatedQuote);

        let src = L!("time -- -q");
        let ast = ast::parse(src, ParseTreeFlags::default(), None);
        assert!(!ast.errored());
        let command = Traversal::new(ast.top())
            .find_map(|n| match n.kind() {
                ast::Kind::DecoratedStatement(ds) => Some(ds.command.source(src).to_owned()),
                _ => None,
            })
            .unwrap();
        assert_eq!(command, L!("-q"));
    }

    /// Asserts that `src` does not parse, with the one error `expected_code`.
    fn assert_parse_error(src: &str, expected_code: ParseErrorCode) {
        let mut errors = vec![];
        let ast = ast::parse(
            &WString::from(src),
            ParseTreeFlags::default(),
            Some(&mut errors),
        );
        assert!(ast.errored());
        assert_eq!(
            errors
                .into_iter()
                .map(|error| error.code)
                .collect::<Vec<_>>(),
            vec![expected_code],
        );
    }

    /// Verifies: REQ-SHELL-5, REQ-SHELL-7. Technique: partition, syntax. Oracle: specification.
    #[test]
    fn parse_errors_carry_the_code_of_their_fault() {
        let _serial = serial();
        test_init();
        assert_parse_error("echo 'abc", ParseErrorCode::TokenizerUnterminatedQuote);
        assert_parse_error("'", ParseErrorCode::TokenizerUnterminatedQuote);
        assert_parse_error("echo (abc", ParseErrorCode::TokenizerUnterminatedSubshell);

        assert_parse_error("end", ParseErrorCode::UnbalancingEnd);
        assert_parse_error("echo hi ; end", ParseErrorCode::UnbalancingEnd);

        assert_parse_error("else", ParseErrorCode::UnbalancingElse);
        assert_parse_error("if true ; end ; else", ParseErrorCode::UnbalancingElse);

        assert_parse_error("case", ParseErrorCode::UnbalancingCase);
        assert_parse_error("if true ; case ; end", ParseErrorCode::UnbalancingCase);

        assert_parse_error("begin ; }", ParseErrorCode::UnbalancingBrace);

        assert_parse_error("true | and", ParseErrorCode::AndOrInPipeline);

        assert_parse_error("a=", ParseErrorCode::BareVariableAssignment);
    }

    /// Verifies: REQ-SHELL-10, REQ-SHELL-11. Technique: scenario. Oracle: specification.
    ///
    /// Ensure that we don't crash on infinite self recursion and mutual recursion: both end
    /// with status 1, the first refused before its body runs, the second at the depth of
    /// function calls.
    #[test]
    fn infinite_recursion_is_evaluated_without_a_crash() {
        let _serial = serial();
        test_init();
        let parser = &mut TestParser::new().suppressing_stderr();
        assert_evaluated(
            parser,
            L!("function recursive ; recursive ; end ; recursive; "),
            STATUS_CMD_ERROR,
        );
        assert_evaluated(
            parser,
            L!(concat!(
                "function recursive1 ; recursive2 ; end ; ",
                "function recursive2 ; recursive1 ; end ; recursive1; ",
            )),
            STATUS_CMD_ERROR,
        );
        assert_evaluated(
            parser,
            L!("functions -e recursive recursive1 recursive2"),
            STATUS_CMD_OK,
        );
    }

    /// Evaluates `command` and asserts that its status is `expected_status`. (fish's own test
    /// compared the status with itself and ignored the expected one.)
    fn assert_evaluated(parser: &mut Parser, command: &wstr, expected_status: c_int) {
        parser.eval(command, &IoChain::new());
        assert_eq!(parser.last_status(), expected_status, "{command}");
    }

    /// Verifies: REQ-SHELL-9. Technique: partition. Oracle: specification.
    ///
    /// A command that runs ends with status 0, and one whose wildcard matches nothing with the
    /// status of an unmatched wildcard.
    #[test]
    fn unmatched_wildcards_end_a_command_with_their_status() {
        let _serial = serial();
        test_init();
        let TestParser {
            ref mut parser,
            ref mut pushed_dirs,
        } = TestParser::new().suppressing_stderr();

        // We need to be in an empty directory so that none of the wildcards match a file that might be
        // in the fish source tree. In particular we need to ensure that "?" doesn't match a file
        // named by a single character. See fish-shell issue 3852.
        parser.pushd(pushed_dirs, "test/temp");
        assert_evaluated(parser, L!("echo -n"), STATUS_CMD_OK);
        assert_evaluated(parser, L!("pwd"), STATUS_CMD_OK);
        assert_evaluated(
            parser,
            L!("UNMATCHABLE_WILDCARD*"),
            STATUS_UNMATCHED_WILDCARD,
        );
        assert_evaluated(
            parser,
            L!("UNMATCHABLE_WILDCARD**"),
            STATUS_UNMATCHED_WILDCARD,
        );
        // `?` globs no more: the feature flag qmark-noglob is on by default in fish 4.10.0 (its
        // language documentation, "Feature flags"), so these name commands that are not found.
        assert_evaluated(parser, L!("?"), STATUS_CMD_UNKNOWN);
        assert_evaluated(parser, L!("abc?def"), STATUS_CMD_UNKNOWN);
        parser.popd(pushed_dirs);
    }

    /// Verifies: REQ-SHELL-9. Technique: boundary. Oracle: specification.
    ///
    /// `function` refuses the empty name, and the empty command is then refused as a command
    /// that expands to nothing: nothing of the body runs.
    #[test]
    fn a_function_named_by_the_empty_string_is_refused() {
        let _serial = serial();
        test_init();
        let parser = &mut TestParser::new().suppressing_stderr();
        let filler = IoBufferfill::create().expect("a buffer for the output");
        let mut io = IoChain::new();
        io.push(filler.clone());
        parser.eval(
            L!("function '' ; echo fail; exit 42 ; end ; ''; echo $status"),
            &io,
        );
        let said = IoBufferfill::finish(filler).newline_serialised();
        assert_eq!(
            String::from_utf8_lossy(&said),
            format!("{STATUS_ILLEGAL_CMD}\n")
        );
        assert_eq!(parser.last_status(), STATUS_CMD_OK);
    }

    /// Verifies: REQ-SHELL-4. Technique: partition. Oracle: specification.
    #[test]
    fn argument_list_expands_into_its_words() {
        let _serial = serial();
        test_init();
        let parser = &mut TestParser::new();
        let comps: Vec<WString> = Parser::expand_argument_list(
            L!("alpha 'beta gamma' delta"),
            ExpandFlags::default(),
            &mut parser.context(),
        )
        .into_iter()
        .map(|c| c.completion)
        .collect();
        assert_eq!(comps, &[L!("alpha"), L!("beta gamma"), L!("delta"),]);
    }

    /// Evaluates `src`, which tells a second thread through a pipe, at `TELL`, that it runs --
    /// from within its loop, or just before a loop that runs nothing; that thread then sends the
    /// process SIGINT once, and the evaluation is to end by the signal having written nothing.
    /// The signal comes only once the script runs, the thread reads on until the pipe's last
    /// writer is gone so that no write of the loop blocks, and it is joined before the function
    /// returns, so no signal outlives the test.
    fn cancel_one_evaluation(parser: &mut Parser, src: &str) {
        // Close-on-exec, so that no child another test starts meanwhile holds the write end.
        let (told, telling) = nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC)
            .expect("a pipe for the evaluation's start");
        let listener = std::thread::spawn(move || {
            let mut told = std::fs::File::from(told);
            let mut chunk = [0_u8; 64];
            let mut signalled = false;
            while told.read(&mut chunk).expect("the pipe is readable") > 0 {
                if !signalled {
                    nix::sys::signal::kill(
                        nix::unistd::Pid::this(),
                        nix::sys::signal::Signal::SIGINT,
                    )
                    .expect("a process may signal itself");
                    signalled = true;
                }
            }
            signalled
        });
        let notice = format!("echo > /dev/fd/{}", telling.as_raw_fd());
        let script = WString::from(src.replace("TELL", &notice));
        let filler = IoBufferfill::create().expect("a buffer for the output");
        let mut io = IoChain::new();
        io.push(filler.clone());
        let res = parser.eval(&script, &io);
        drop(telling);
        let signalled = listener.join().expect("the signalling thread ends");
        assert!(signalled, "the loop of {src} ran and told the thread so");
        let buffer = IoBufferfill::finish(filler);
        assert_eq!(
            buffer.len(),
            0,
            "Expected 0 bytes in out_buff, but instead found {} bytes, for command {}",
            buffer.len(),
            src
        );
        assert!(res.status.signal_exited() && res.status.signal_code() == SIGINT);
    }

    /// Verifies: REQ-SHELL-12. Technique: scenario. Oracle: specification.
    ///
    /// This tests that we can correctly ctrl-C out of certain loop constructs, and that nothing
    /// gets printed if we do.
    #[test]
    fn sigint_stops_endless_loops_with_no_output() {
        let _serial = serial();
        test_init();
        let parser = &mut Parser::new(EnvStack::new(), CancelBehaviour::Clear);
        let mut reader = fake_scoped_reader(parser);
        // The script runs as a reader's would: the reader lent while it runs.
        reader.with_parser(|parser| {
            printf!("Testing Ctrl-C cancellation. If this hangs, that's a bug!\n");

            // Enable fish's signal handling here; the tests' own (non-interactive)
            // handlers come back on every way out, a failed assert too, so that a
            // test beside this one never waits on a SIGCHLD left at its default.
            signal_set_handlers(true);
            let _handlers =
                atomos_aosh_common::ScopeGuard::new((), |()| signal_set_handlers(false));

            // Here the command substitution is an infinite loop. echo never even gets its argument, so when
            // we cancel we expect no output.
            cancel_one_evaluation(parser, "echo (while true ; TELL; echo blah ; end)");

            // Nasty infinite loops that execute nothing but their condition: it tells, and succeeds.
            cancel_one_evaluation(
                parser,
                "echo (while TELL ; end) (while true ; end) (while true ; end)",
            );
            cancel_one_evaluation(parser, "while TELL ; end");
            // fish's own case: a loop that runs nothing at all, told of before it starts.
            cancel_one_evaluation(parser, "TELL; while true ; end");
            cancel_one_evaluation(parser, "while true ; TELL; echo nothing > /dev/null; end");
            cancel_one_evaluation(parser, "for i in (while TELL ; end) ; end");
            // A command substitution in the command's place that the signal ends before it wrote a
            // word: an empty command, refused while the evaluation is cancelled.
            cancel_one_evaluation(parser, "$(while TELL ; end) no");
            // A cancelled expansion of each kind -- the command, a variable assignment, a switch's
            // value -- whose substitution wrote a word before the signal: the next stage of the
            // expansion finds the cancellation, so that nothing runs, though each would write `no`.
            // A case's pattern, after which the next case is not looked at; and a job after `||`,
            // which a cancelled job does not let run.
            cancel_one_evaluation(parser, "$(echo echo; while TELL ; end) no");
            cancel_one_evaluation(parser, "a=(echo x; while TELL ; end) echo no");
            cancel_one_evaluation(
                parser,
                "switch (echo x; while TELL ; end) ; case '*' ; echo no ; end",
            );
            cancel_one_evaluation(parser, "while TELL ; end || echo no");
            cancel_one_evaluation(
                parser,
                "switch x ; case (while TELL ; end) ; echo no ; case '*' ; echo no ; end",
            );

            // Ensure that we don't think we should cancel.
            reader_reset_interrupted();
            signal_clear_cancel();
        });
    }

    // Helper for testing a simple ast traversal.
    // The ast is always for the command 'true;'.
    struct TrueSemiAstTester<'a> {
        // The AST we are testing.
        ast: &'a Ast,

        // Expected parent-child relationships, in the order we expect to encounter them.
        parent_child: Box<[(&'a dyn Node, &'a dyn Node)]>,
    }

    impl<'a> TrueSemiAstTester<'a> {
        const TRUE_SEMI: &'static wstr = L!("true;");
        fn new(ast: &'a Ast) -> Self {
            let job_list: &JobList = ast.top();
            let job_conjunction = &job_list[0];
            let job_pipeline = &job_conjunction.job;
            let variable_assignment_list = &job_pipeline.variables;
            let statement = &job_pipeline.statement;

            let decorated_statement = statement
                .as_decorated_statement()
                .expect("Expected decorated_statement");
            let command = &decorated_statement.command;
            let args_or_redirs = &decorated_statement.args_or_redirs;
            let job_continuation = &job_pipeline.continuation;
            let job_conjunction_continuation = &job_conjunction.continuations;
            let semi_nl = job_conjunction.semi_nl.as_ref().expect("Expected semi_nl");

            // Helpful parent-child map, such that the children are in the order that we expect to encounter them
            // in the AST.
            let parent_child: &[(&'a dyn Node, &'a dyn Node)] = &[
                (job_list, job_conjunction),
                (job_conjunction, job_pipeline),
                (job_pipeline, variable_assignment_list),
                (job_pipeline, statement),
                (statement, decorated_statement),
                (decorated_statement, command),
                (decorated_statement, args_or_redirs),
                (job_pipeline, job_continuation),
                (job_conjunction, job_conjunction_continuation),
                (job_conjunction, semi_nl),
            ];
            Self {
                ast,
                parent_child: Box::from(parent_child),
            }
        }

        // Expected nodes, in-order.
        fn expected_nodes(&self) -> Vec<&'a dyn Node> {
            let mut expected: Vec<&dyn Node> = vec![self.ast.top()];
            expected.extend(self.parent_child.iter().map(|&(_p, c)| c));
            expected
        }

        // Helper function to construct the parent list of a given node, such at the first entry is
        // the node itself, and the last entry is the root node.
        fn get_parents<'s>(
            &'s self,
            node: &'a dyn Node,
        ) -> impl Iterator<Item = &'a dyn Node> + 's {
            let mut next = Some(node);
            std::iter::from_fn(move || {
                let out = next?;
                next = self
                    .parent_child
                    .iter()
                    .find_map(|&(p, c)| is_same_node(c, out).then_some(p));
                Some(out)
            })
        }
    }

    /// Verifies: REQ-SHELL-6. Technique: scenario. Oracle: specification.
    ///
    /// Light testing of the AST and traversals: the walk of `true;` yields its nodes in order,
    /// each with its parents, and skips the children of a node it is told to.
    #[test]
    fn walk_yields_nodes_in_order_with_their_parents_and_skips_children() {
        let ast = ast::parse(
            TrueSemiAstTester::TRUE_SEMI,
            ParseTreeFlags::default(),
            None,
        );
        let tester = TrueSemiAstTester::new(&ast);

        // Walk the AST and collect all nodes.
        // See is_same_node comments for why we can't use assert_eq! here.
        let found = ast.walk().collect::<Vec<_>>();
        let expected = tester.expected_nodes();
        assert_eq!(found.len(), expected.len());
        for index in 0..found.len() {
            assert!(is_same_node(found[index], expected[index]));
        }

        // Walk and check parents.
        let mut traversal = ast.walk();
        while let Some(node) = traversal.next() {
            let expected_parents = tester.get_parents(node).collect::<Vec<_>>();
            let found_parents = traversal.parent_nodes().collect::<Vec<_>>();
            assert_eq!(found_parents.len(), expected_parents.len());
            for index in 0..found_parents.len() {
                assert!(is_same_node(found_parents[index], expected_parents[index]));
            }
        }

        // Find the decorated statement.
        let decorated_statement = ast
            .walk()
            .find(|n| matches!(n.kind(), ast::Kind::DecoratedStatement(_)))
            .expect("Expected decorated statement");

        // Test the skip feature. Don't descend into the decorated_statement.
        let expected_skip: Vec<&dyn Node> = expected
            .iter()
            .copied()
            .filter(|&n| {
                // Discard nodes who have the decorated_statement as a parent,
                // excepting the decorated_statement itself.
                tester
                    .get_parents(n)
                    .skip(1)
                    .all(|p| !is_same_node(p, decorated_statement))
            })
            .collect();

        let mut found = vec![];
        let mut traversal = ast.walk();
        while let Some(node) = traversal.next() {
            if is_same_node(node, decorated_statement) {
                traversal.skip_children(node);
            }
            found.push(node);
        }
        assert_eq!(found.len(), expected_skip.len());
        for index in 0..found.len() {
            assert!(is_same_node(found[index], expected_skip[index]));
        }
    }

    /// Verifies: REQ-SHELL-6. Technique: state-transition. Oracle: invariant.
    ///
    /// Test that we panic if we try to skip children of a node that is not the current node.
    #[test]
    #[should_panic(expected = "not the last visited node")]
    fn skipping_children_of_a_node_not_current_panics() {
        let ast = ast::parse(L!("true;"), ParseTreeFlags::default(), None);
        let mut traversal = ast.walk();
        while let Some(node) = traversal.next() {
            if matches!(node.kind(), ast::Kind::DecoratedStatement(_)) {
                // Should panic as we can only skip the current node.
                traversal.skip_children(ast.top());
            }
        }
    }

    /// Verifies: REQ-SHELL-6. Technique: state-transition. Oracle: invariant.
    ///
    /// Can only get the parent of nodes still on the stack.
    #[test]
    #[should_panic(expected = "popped off of the stack")]
    fn parent_of_a_node_off_the_stack_panics() {
        let ast = ast::parse(L!("true;"), ParseTreeFlags::default(), None);
        let mut traversal = ast.walk();
        let mut decorated_statement = None;
        while let Some(node) = traversal.next() {
            if let Kind::DecoratedStatement(_) = node.kind() {
                decorated_statement = Some(node);
            } else if node.as_token().map(ast::Token::token_type) == Some(ParseTokenType::End) {
                // should panic as the decorated_statement is not on the stack.
                _ = traversal.parent(decorated_statement.unwrap());
            }
        }
    }

    /// Verifies: REQ-SHELL-5. Technique: partition. Oracle: specification.
    ///
    /// An argument list, and a statement, that does not parse is refused as a whole.
    #[test]
    fn unparsable_argument_lists_and_statements_are_refused_whole() {
        let _serial = serial();
        test_init();
        assert_eq!(detect_argument_errors("'unterminated"), ParseIssue::ERROR);
        assert!(parse_ll2(L!("echo (")).is_none());
    }

    /// What `script` writes to its standard output, evaluated by `parser`.
    fn captured(parser: &mut Parser, script: &wstr) -> String {
        let filler = IoBufferfill::create().expect("a buffer for the script's output");
        let mut io = IoChain::new();
        io.push(filler.clone());
        parser.eval(script, &io);
        let output = IoBufferfill::finish(filler).newline_serialised();
        String::from_utf8(output).expect("the scripts write UTF-8")
    }

    mod blocks {
        use std::sync::Arc;

        use crate::env::EnvMode;
        use crate::event::Event;
        use crate::parse_constants::ParseTreeFlags;
        use crate::parse_tree::parse_source;
        use crate::parser::{Block, BlockType, ParserEnvSetMode};
        use crate::prelude::*;
        use crate::tests::prelude::{TestParser, serial, test_init};

        /// Verifies: REQ-SHELL-7. Technique: exhaustive. Oracle: observation.
        ///
        /// Each type of block is described by its name, and a block pushed while a node and a
        /// file are current by their line and file as well.
        #[test]
        fn blocks_are_described_by_type_line_and_file() {
            let _serial = serial();
            test_init();
            let described = [
                (Block::while_block(), "while"),
                (Block::for_block(), "for"),
                (Block::if_block(), "if"),
                (
                    Block::function_block(L!("aosh_b_f").to_owned(), vec![], true),
                    "function_call",
                ),
                (Block::switch_block(), "switch"),
                (Block::scope_block(BlockType::Subst), "substitution"),
                (Block::scope_block(BlockType::Top), "top"),
                (Block::scope_block(BlockType::Begin), "begin"),
                (
                    Block::source_block(Arc::new(L!("/aosh-b").to_owned())),
                    "source",
                ),
                (
                    Block::event_block(Event::generic(L!("aosh_b_ev").to_owned())),
                    "event",
                ),
                (Block::breakpoint_block(), "breakpoint"),
                (Block::variable_assignment_block(), "variable_assignment"),
            ];
            for (block, name) in described {
                assert_eq!(block.description(), WString::from(name));
            }

            let mut parser = TestParser::new();
            let ps = parse_source(
                WString::from("true\nfalse\n"),
                ParseTreeFlags::default(),
                None,
            )
            .expect("the source parses");
            let second = ps.top_job_list().child_ref(|list| &list[1].job);
            let node = parser.current_node.scoped_replace(Some(second));
            let file = parser
                .current_filename
                .scoped_replace(Some(Arc::new(L!("/aosh-b/blocks.fish").to_owned())));
            let id = parser.push_block(Block::if_block());
            assert_eq!(
                parser.block_with_id(id).description(),
                L!("if (line 2) (file /aosh-b/blocks.fish)")
            );
            parser.pop_block(id);
            drop((node, file));
        }

        /// Verifies: REQ-SHELL-9. Technique: state-transition. Oracle: specification.
        ///
        /// `share/functions/fish_breakpoint_prompt.fish`: at a breakpoint, `status
        /// is-breakpoint` holds and level 0 names the function the breakpoint is in.
        #[test]
        fn breakpoint_names_the_function_it_is_in() {
            let _serial = serial();
            test_init();
            let mut parser = TestParser::new();
            assert!(!parser.is_breakpoint());
            let call = parser.push_block(Block::function_block(
                L!("aosh_b_debugged").to_owned(),
                vec![],
                true,
            ));
            assert_eq!(parser.get_function_name(0), None);
            let stop = parser.push_block(Block::breakpoint_block());
            assert!(parser.is_breakpoint());
            assert_eq!(
                parser.get_function_name(0),
                Some(L!("aosh_b_debugged").to_owned())
            );
            parser.pop_block(stop);
            parser.pop_block(call);
            assert!(!parser.is_breakpoint());
        }

        /// Verifies: REQ-SHELL-9. Technique: boundary. Oracle: specification.
        ///
        /// A parser with no block has none at the innermost index.
        #[test]
        fn parser_with_no_block_has_none_to_change() {
            let _serial = serial();
            test_init();
            let mut parser = TestParser::new();
            assert_eq!(parser.blocks_size(), 0);
            assert!(parser.block_at_index_mut(0).is_none());
        }

        /// Verifies: REQ-SHELL-9. Technique: decision-table. Oracle: specification.
        ///
        /// The parser is in a command substitution while a substitution's block is on the
        /// stack, but not in a file that is sourced inside it.
        #[test]
        fn command_substitution_ends_at_a_sourced_file() {
            let _serial = serial();
            test_init();
            let mut parser = TestParser::new();
            assert!(!parser.is_command_substitution());
            let substitution = parser.push_block(Block::scope_block(BlockType::Subst));
            assert!(parser.is_command_substitution());
            let sourced = parser.push_block(Block::source_block(Arc::new(
                L!("/aosh-b/s.fish").to_owned(),
            )));
            assert!(!parser.is_command_substitution());
            parser.pop_block(sourced);
            parser.pop_block(substitution);
        }

        /// Verifies: REQ-SHELL-9. Technique: state-transition. Oracle: specification.
        ///
        /// A variable set empty exists with no value, and removing it removes it; removing
        /// it again finds nothing.
        #[test]
        fn variables_are_set_empty_and_removed() {
            let _serial = serial();
            test_init();
            let mut parser = TestParser::new();
            let mode = ParserEnvSetMode::user(EnvMode::LOCAL);
            let name = L!("aosh_b_emptied");
            assert_eq!(
                parser.set_empty(name, mode),
                crate::env::EnvStackSetResult::Ok
            );
            assert_eq!(
                crate::env::Environment::get(parser.vars(), name).map(|v| v.as_list().len()),
                Some(0)
            );
            assert_eq!(
                parser.remove_var(name, mode),
                crate::env::EnvStackSetResult::Ok
            );
            assert!(crate::env::Environment::get(parser.vars(), name).is_none());
            assert_eq!(
                parser.remove_var(name, mode),
                crate::env::EnvStackSetResult::NotFound
            );
        }

        /// Verifies: REQ-SHELL-9. Technique: state-transition. Oracle: invariant.
        ///
        /// A function call's block made with no function's data has no function name.
        #[test]
        #[should_panic(expected = "a function call's block keeps its function's data")]
        fn function_name_of_a_function_block_with_no_data_panics() {
            let _serial = serial();
            test_init();
            let mut parser = TestParser::new();
            parser.push_block(Block::new(BlockType::FunctionCall { shadows: true }));
            _ = parser.get_function_name(1);
        }
    }

    mod state {
        use std::num::NonZeroU32;
        use std::os::fd::AsRawFd as _;
        use std::rc::Rc;
        use std::sync::atomic::Ordering;

        use nix::sys::memfd::{MFdFlags, memfd_create};

        use super::captured;
        use crate::env::{EnvMode, Environment, FISH_TERMINAL_COLOUR_THEME_VAR};
        use crate::job_group::{JobGroup, JobId, MaybeJobId};
        use crate::parser::{Block, LibraryData, ParserEnvSetMode, ProfileItem};
        use crate::prelude::*;
        use crate::proc::{InternalJobId, Job, JobProperties, Pid, Process};
        use crate::tests::prelude::{TestParser, serial, test_init};
        use crate::wait_handle::WaitHandle;

        /// A job of `command` whose processes have `pids` (none for an internal one).
        fn job_of(command: &str, pids: &[Option<i32>]) -> Rc<Job> {
            let mut job = Job::new(JobProperties::default(), WString::from(command));
            job.group = Some(JobGroup::create(WString::from(command), true));
            let processes: Vec<Process> = pids
                .iter()
                .map(|pid| {
                    let process = Process::new();
                    if let Some(pid) = pid {
                        process.set_pid(Pid::new(*pid));
                    }
                    process
                })
                .collect();
            job.processes = processes.into_boxed_slice();
            Rc::new(job)
        }

        /// Verifies: REQ-SHELL-442. Technique: decision-table. Oracle: specification.
        ///
        /// Jobs are listed newest first, found by job ID (the newest for none) and by the
        /// process ID of an external process, and moved to the front.
        #[test]
        fn jobs_are_found_by_id_and_pid_and_promoted() {
            let _serial = serial();
            test_init();
            let mut parser = TestParser::new();
            let older = job_of("aosh_b_older", &[Some(700_001)]);
            let newer = job_of("aosh_b_newer", &[None, Some(700_002)]);
            parser.job_add(Rc::clone(&older));
            parser.job_add(Rc::clone(&newer));
            let is =
                |found: Option<Rc<Job>>, job: &Rc<Job>| found.is_some_and(|f| Rc::ptr_eq(&f, job));
            assert!(Rc::ptr_eq(&parser.jobs()[0], &newer));
            assert!(is(parser.job_with_id(MaybeJobId(None)), &newer));
            assert!(is(parser.job_with_id(older.job_id()), &older));
            let absent = MaybeJobId(Some(JobId::new(NonZeroU32::MAX)));
            assert!(parser.job_with_id(absent).is_none());
            let (index, found) = parser
                .job_get_with_index_from_pid(Pid::new(700_002))
                .expect("the newer job has the process");
            assert_eq!(index, 0);
            assert!(Rc::ptr_eq(&found, &newer));
            assert!(is(parser.job_get_from_pid(Pid::new(700_001)), &older));
            assert!(parser.job_get_from_pid(Pid::new(700_003)).is_none());
            parser.job_promote_at(1);
            assert!(Rc::ptr_eq(&parser.jobs()[0], &older));
            assert!(Rc::ptr_eq(&parser.jobs()[1], &newer));
            parser.jobs_mut().clear();
        }

        /// Verifies: REQ-SHELL-442. Technique: state-transition. Oracle: specification.
        ///
        /// A wait handle added is found by its process ID.
        #[test]
        fn wait_handles_are_found_by_pid() {
            let _serial = serial();
            test_init();
            let mut parser = TestParser::new();
            let pid = Pid::new(700_011);
            assert!(parser.wait_handles().get_by_pid(pid).is_none());
            let handle = WaitHandle::new(pid, InternalJobId::default(), L!("aosh_b").to_owned());
            parser.mut_wait_handles().add(Rc::clone(&handle));
            let found = parser
                .wait_handles()
                .get_by_pid(pid)
                .expect("the handle was added");
            assert!(Rc::ptr_eq(&found, &handle));
        }

        /// The profile items of `(level, duration, skipped, command)`.
        fn items(rows: &[(isize, i64, bool, &str)]) -> Vec<ProfileItem> {
            rows.iter()
                .map(|&(level, duration, skipped, cmd)| ProfileItem {
                    duration,
                    level,
                    skipped,
                    cmd: WString::from(cmd),
                })
                .collect()
        }

        /// Verifies: REQ-SHELL-443. Technique: scenario. Oracle: reference.
        ///
        /// fish's checks/invocation.fish and `doc_src/language.rst` ("Profiling fish scripts"):
        /// each command's own time, its time with what it runs, and the command indented by
        /// its depth; a skipped or empty command is not listed; a file that cannot be written
        /// keeps the profile.
        #[test]
        fn profile_lists_own_and_total_times_by_depth() {
            let _serial = serial();
            test_init();
            let mut parser = TestParser::new();
            *parser.profile_items_mut() = items(&[
                (0, 100, false, "outer"),
                (1, 30, false, "inner\nsecond line"),
                (2, 5, false, "deep"),
                (1, 1000, true, "skipped"),
                (1, 20, false, ""),
                (0, 7, false, "after"),
            ]);
            parser.flush_profiling(std::ffi::OsStr::new("/aosh-parser-b-nowhere/p.prof"));
            assert_eq!(parser.profile_items_mut().len(), 6);
            let profile = memfd_create(c"profile.prof", MFdFlags::MFD_CLOEXEC)
                .expect("a memory file for the profile");
            let path = format!("/proc/self/fd/{}", profile.as_raw_fd());
            parser.flush_profiling(std::ffi::OsStr::new(&path));
            let written = std::fs::read_to_string(&path).expect("the profile was written");
            drop(profile);
            assert_eq!(parser.profile_items_mut().len(), 0);
            assert_eq!(
                written,
                concat!(
                    "Time (μs)   Sum (μs)  Command\n",
                    "        50        100 > outer\n",
                    "        25         30 -> inner\n",
                    "                         second line\n",
                    "         5          5 --> deep\n",
                    "         7          7 > after\n",
                )
            );
        }

        /// Verifies: REQ-SHELL-444. Technique: decision-table. Oracle: specification.
        ///
        /// `doc_src/language.rst`: `fish_terminal_color_theme` is `dark` or `light` by the
        /// background, `unknown` with none reported, and its handlers run when it changes
        /// alone.
        #[test]
        fn colour_theme_follows_the_background_and_fires_on_change() {
            const THEME: &wstr = FISH_TERMINAL_COLOUR_THEME_VAR;
            let _serial = serial();
            test_init();
            let mut parser = TestParser::new().suppressing_stderr();
            let global = ParserEnvSetMode::new(EnvMode::GLOBAL);
            let saved = parser.vars().get(THEME).map(|var| var.as_list().to_vec());
            parser.remove_var(THEME, global);
            captured(
                &mut parser,
                L!(
                    "function aosh_b_theme_seen --on-variable fish_terminal_color_theme\n\
                        set -ga aosh_b_theme_events $fish_terminal_color_theme\nend\n"
                ),
            );
            let white = crate::input::BackgroundColour::new(0xffff, 0xffff, 0xffff);
            let black = crate::input::BackgroundColour::new(0, 0, 0);
            // The reader's log is on while the theme is set, so that its message is written.
            let reader_log = &crate::flog::categories::reader.enabled;
            let logged = reader_log.swap(true, Ordering::Relaxed);
            parser.set_colour_theme(None);
            parser.set_colour_theme(Some(&white));
            parser.set_colour_theme(Some(&black));
            parser.set_colour_theme(Some(&black));
            reader_log.store(logged, Ordering::Relaxed);
            let events = captured(
                &mut parser,
                L!("echo $fish_terminal_color_theme $aosh_b_theme_events\n\
                    functions -e aosh_b_theme_seen\nset -e aosh_b_theme_events\n"),
            );
            parser.remove_var(THEME, global);
            let _restored = saved.map(|values| parser.set_var(THEME, global, values));
            assert_eq!(events, "dark unknown light dark\n");
        }

        /// Verifies: REQ-SHELL-9. Technique: partition. Oracle: observation.
        ///
        /// A parser that syncs universal variables, with no store of them loaded, fires no
        /// variable's handler.
        #[test]
        fn syncing_with_no_universal_store_fires_nothing() {
            let _serial = serial();
            test_init();
            let mut parser = TestParser::new().suppressing_stderr();
            captured(
                &mut parser,
                L!(
                    "function aosh_b_uvar_seen --on-variable aosh_b_uvar_probe\n\
                        set -g aosh_b_uvar_fired 1\nend\n"
                ),
            );
            parser.set_syncs_uvars(true);
            parser.sync_uvars_and_fire(true);
            parser.set_syncs_uvars(false);
            let said = captured(
                &mut parser,
                L!("count $aosh_b_uvar_fired\nfunctions -e aosh_b_uvar_seen\n"),
            );
            assert_eq!(said, "0\n");
        }

        /// Verifies: REQ-SHELL-9. Technique: partition. Oracle: observation.
        ///
        /// The debugging forms of a block, a mode of setting, the library data and the parser
        /// name their fields, and leave out the rest.
        #[test]
        fn debug_forms_name_their_fields() {
            let _serial = serial();
            test_init();
            assert_eq!(
                format!("{:?}", Block::while_block()),
                "Block { kind: WhileBlock, data: None, event_blocks: false, \
                 src_filename: None, .. }"
            );
            assert_eq!(
                format!("{:?}", ParserEnvSetMode::user(EnvMode::GLOBAL)),
                "ParserEnvSetMode { user: true, .. }"
            );
            let library = format!("{:?}", LibraryData::new());
            assert!(
                library.starts_with("LibraryData { cwd_fd: None, status_vars: StatusVars { "),
                "{library}"
            );
            assert!(
                library.ends_with(
                    "exec_count: 0, status_count: 0, \
                     last_exec_run_counter: 18446744073709551615, complete_recursion_level: 0, \
                     within_fish_init: false, is_repaint: false, \
                     builtin_complete_current_commandline: false, loop_status: Normals, \
                     returning: false, exit_current_script: false, .. }"
                ),
                "{library}"
            );
            let parser = TestParser::new();
            let text = format!("{:?}", parser.parser);
            assert!(
                text.starts_with(
                    "Parser { interactive_initialised: false, block_list: [], \
                     scoped_data: ScopedData { eval_level: -1, "
                ),
                "{text}"
            );
            assert!(
                text.ends_with(
                    "profile_items: [], global_event_blocks: 0, \
                     blocking_query_timeout: None, .. }"
                ),
                "{text}"
            );
        }
    }
}
