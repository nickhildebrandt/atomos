// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/complete.rs`; the completer and the sources split
//! off, Cygwin's executable suffix and the message catalogue cut, no unwrap
//! outside tests.
//!
//! Completion: the candidates the Shell offers for the token under the
//! cursor (fish 4.10.0's `doc_src/completions.rst` and `doc_src/interactive.rst`,
//! "Tab Completion"). This module holds what a completion is, the rules the
//! `complete` builtin adds and removes, the wrap chain, the ranking of the
//! candidates and the autoloading of completion files; `completer` computes
//! the candidates of one command line from them, `sources` those of no
//! command's rules.

mod completer;
mod sources;

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{self, AtomicUsize};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};

use atomos_aosh_common::escape;
use atomos_aosh_util::wcsfilecmp;
use atomos_aosh_wcstringutil::StringFuzzyMatch;

use crate::autoload::{Autoload, AutoloadResult};
use crate::env::EnvStack;
use crate::function;
use crate::operation_context::OperationContext;
use crate::parse_util::get_cmdsubst_extent;
use crate::parser::Parser;
use crate::prelude::*;
use completer::Completer;

/// Whether to allow file completions.
///
/// The variants are in ascending priority order: `--force-files` beats
/// `--no-files`. Between the commands of a wrap chain, the first policy other
/// than [`FileCompletionPolicy::Inherit`] wins.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum FileCompletionPolicy {
    /// Defer to the surrounding completion logic.
    #[default]
    Inherit,
    /// No file completions: `--no-files` or `--exclusive`.
    Skip,
    /// Always complete files: `--force-files`.
    Force,
}

/// Controls the behaviour of completing an argument after a switch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ArgumentPolicy {
    /// Whether to perform file completions.
    pub files: FileCompletionPolicy,

    /// If set, require a parameter after completion.
    /// Only applies to option-arguments.
    pub requires_param: bool,
}

/// Character that separates the completion and description on programmable completions.
pub const PROG_COMPLETE_SEP: char = '\t';

/// What is inserted after a completion that wants a suffix.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SuffixType {
    /// The completion is a variable name, so a slash may be inserted
    /// instead of a space where the variable names a directory.
    pub for_variable_name: bool,
}

impl SuffixType {
    /// A completion that is no variable name: a space follows it.
    const DEFAULT: Self = Self {
        for_variable_name: false,
    };
}

/// Whether to insert a (space) suffix when this completion is selected.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum WantsSuffix {
    /// A suffix of this type follows the completion.
    Yes(SuffixType),
    /// Nothing follows the completion.
    No,
    /// This completion may or may not want a space at the end: decided by
    /// its last character when the completion is made ([`Completion::new`]).
    Auto,
}

/// How a completion that replaces its whole token is shown.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct WillReplaceToken {
    /// Whether the pager shows the prefix the completions share.
    pub show_pager_prefix: bool,
}

impl Default for WillReplaceToken {
    fn default() -> Self {
        Self {
            show_pager_prefix: true,
        }
    }
}

/// What part of the command line a completion replaces, where it is no
/// suffix of its token.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ReplacementScope {
    /// This is not the suffix of a token, but replaces it entirely.
    Token(WillReplaceToken),
    /// This completes not just a token but replaces an entire line.
    Line,
}

/// Whether a completion is escaped before it is inserted.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum WantsEscaping {
    /// The completion is escaped as a token of the language.
    Yes {
        /// Whether a `~` in it is escaped too, so that it is no home
        /// directory's expansion.
        escape_tildes: bool,
    },
    /// This completion should be inserted as-is, without escaping.
    No,
}

/// How a completion is inserted into the command line.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CompleteFlags {
    /// This is not the suffix of a token, but replaces part of the commandline.
    pub replaces: Option<ReplacementScope>,
    /// Whether to insert a (space) suffix when this completion is selected.
    pub wants_suffix: WantsSuffix,
    /// How this completion should be escaped before insertion.
    pub wants_escaping: WantsEscaping,
    /// Do not sort supplied completions.
    pub dont_sort: bool,
    /// This completion looks to have the same string as an existing argument.
    pub duplicates_argument: bool,
    /// If replacing the entire token, keep the "foo=" prefix.
    pub keep_variable_override_prefix: bool,
}

impl Default for CompleteFlags {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl CompleteFlags {
    /// A suffix of a token, escaped with its tildes, a space after it.
    const DEFAULT: Self = Self {
        replaces: None,
        wants_suffix: WantsSuffix::Yes(SuffixType::DEFAULT),
        wants_escaping: WantsEscaping::Yes {
            escape_tildes: true,
        },
        dont_sort: false,
        duplicates_argument: false,
        keep_variable_override_prefix: false,
    };

    /// The default flags without the space after the completion: an
    /// abbreviation, a user's home directory, an option that ends in `=`.
    pub(crate) const NO_SPACE: Self = Self {
        wants_suffix: WantsSuffix::No,
        ..Self::DEFAULT
    };

    /// Returns whether this replaces its token.
    pub(crate) fn replaces_token(self) -> bool {
        matches!(self.replaces, Some(ReplacementScope::Token(_)))
    }

    /// Returns whether this replaces an entire line.
    pub(crate) fn replaces_line(self) -> bool {
        self.replaces == Some(ReplacementScope::Line)
    }

    /// The suffix inserted after the completion, or `None` where nothing is.
    ///
    /// # Panics
    ///
    /// Where the suffix is still [`WantsSuffix::Auto`]: every completion's
    /// flags are resolved when it is made ([`Completion::new`]), so the
    /// flags asked here are a made completion's.
    pub(crate) fn suffix_type(self) -> Option<SuffixType> {
        match self.wants_suffix {
            WantsSuffix::Yes(suffix_type) => Some(suffix_type),
            WantsSuffix::No => None,
            WantsSuffix::Auto => {
                unreachable!("a completion's automatic suffix is resolved when it is made")
            }
        }
    }

    /// Whether the completion is escaped before it is inserted.
    pub(crate) fn wants_escaping(self) -> bool {
        matches!(self.wants_escaping, WantsEscaping::Yes { .. })
    }

    /// Escape the completion without its tildes, so that a `~` the person
    /// typed stays a home directory's expansion.
    ///
    /// # Panics
    ///
    /// Where the completion is not escaped at all: its callers ask this of
    /// escaped completions alone ([`Self::wants_escaping`]).
    pub(crate) fn dont_escape_tildes(&mut self) {
        match &mut self.wants_escaping {
            WantsEscaping::Yes { escape_tildes } => *escape_tildes = false,
            WantsEscaping::No => {
                unreachable!("only a completion that is escaped can keep its tildes unescaped")
            }
        }
    }
}

/// Function which accepts a completion string and returns its description.
pub type DescriptionFunc = Box<dyn Fn(&wstr) -> WString>;

/// Helper to return a [`DescriptionFunc`] for a constant string.
pub fn const_desc(s: &wstr) -> DescriptionFunc {
    let s = s.to_owned();
    Box::new(move |_| s.clone())
}

/// A list of completions, as expansion and completion hand them on.
pub type CompletionList = Vec<Completion>;

/// This is an individual completion entry, i.e. the result of an expansion of a completion rule.
#[derive(Debug, Clone, PartialEq)]
pub struct Completion {
    /// The completion string.
    pub completion: WString,
    /// The description for this completion.
    pub description: WString,
    /// The type of fuzzy match.
    pub r#match: StringFuzzyMatch,
    /// Flags determining the completion behaviour.
    pub flags: CompleteFlags,
}

impl Default for Completion {
    fn default() -> Self {
        Self {
            completion: WString::default(),
            description: WString::default(),
            r#match: StringFuzzyMatch::exact_match(),
            flags: CompleteFlags::default(),
        }
    }
}

impl From<WString> for Completion {
    fn from(completion: WString) -> Completion {
        Completion {
            completion,
            ..Default::default()
        }
    }
}

impl Completion {
    /// A completion of `completion`, described by `description`, matched as
    /// `match` says: an automatic suffix is resolved by the completion's last
    /// character, and a match that is no prefix replaces the whole token.
    #[must_use]
    pub fn new(
        completion: WString,
        description: WString,
        r#match: StringFuzzyMatch,
        mut flags: CompleteFlags,
    ) -> Self {
        resolve_auto_space(&completion, &mut flags.wants_suffix);
        if r#match.requires_full_replacement() && !flags.replaces_line() {
            flags.replaces = Some(ReplacementScope::Token(WillReplaceToken::default()));
        }
        Self {
            completion,
            description,
            r#match,
            flags,
        }
    }

    /// An exact completion of `completion` without a description.
    #[must_use]
    pub fn from_completion(completion: WString) -> Self {
        Self::with_desc(completion, WString::new())
    }

    /// An exact completion of `completion` described by `description`.
    #[must_use]
    pub fn with_desc(completion: WString, description: WString) -> Self {
        Self::new(
            completion,
            description,
            StringFuzzyMatch::exact_match(),
            CompleteFlags::default(),
        )
    }

    /// Make this completion replace its token. Returns whether it did not
    /// before.
    ///
    /// # Panics
    ///
    /// Where the completion replaces a whole line: a line's completion
    /// (from the history) is never made to replace a token.
    pub fn set_replaces_token(&mut self) -> bool {
        match self.flags.replaces {
            Some(ReplacementScope::Token(_)) => false,
            None => {
                self.flags.replaces = Some(ReplacementScope::Token(WillReplaceToken::default()));
                true
            }
            Some(ReplacementScope::Line) => {
                unreachable!("a completion of a whole line is never made to replace its token")
            }
        }
    }

    /// Returns whether this replaces its token.
    #[must_use]
    pub fn replaces_token(&self) -> bool {
        self.flags.replaces_token()
    }

    /// Whether this completion wants the pager to show the prefix shared among completions.
    pub(crate) fn wants_pager_prefix(&self) -> bool {
        self.flags.replaces.is_none_or(|replaces| match replaces {
            ReplacementScope::Token(will_replace_token) => will_replace_token.show_pager_prefix,
            ReplacementScope::Line => true,
        })
    }

    /// Returns whether this replaces an entire line.
    #[must_use]
    pub fn replaces_line(&self) -> bool {
        self.flags.replaces_line()
    }

    /// Returns the completion's match rank. Lower ranks are better completions.
    #[must_use]
    pub fn rank(&self) -> u32 {
        self.r#match.rank()
    }

    /// If this completion replaces the entire token, prepend a prefix. Otherwise do nothing.
    pub fn prepend_token_prefix(&mut self, prefix: &wstr) {
        if self.replaces_token() {
            self.completion.insert_utfstr(0, prefix);
        }
    }
}

/// What a completion is asked for: a person's Tab, or an autosuggestion.
#[derive(Debug, Clone, Copy, Default)]
pub enum CompletionRequestOptions {
    /// Ordinary completion.
    #[default]
    Completion,
    /// Requesting autosuggestion.
    Autosuggestion,
}

impl CompletionRequestOptions {
    /// Whether an autosuggestion is asked for.
    fn autosuggestion(self) -> bool {
        matches!(self, CompletionRequestOptions::Autosuggestion)
    }

    /// Whether descriptions are made: for a person's Tab alone.
    fn descriptions(self) -> bool {
        !self.autosuggestion()
    }

    /// Whether a match need not be a prefix: for a person's Tab alone.
    fn fuzzy_match(self) -> bool {
        !self.autosuggestion()
    }
}

/// A completion receiver accepts completions. It is essentially a wrapper around `Vec` with
/// some conveniences.
#[derive(Debug)]
pub struct CompletionReceiver {
    /// Our list of completions.
    completions: Vec<Completion>,
    /// The maximum number of completions to add. If our list length exceeds this, then new
    /// completions are not added. Note 0 has no special significance here - use
    /// `usize::MAX` instead.
    limit: usize,
}

// We are only wrapping a `Vec<Completion>`, any non-mutable methods can be safely deferred to the
// Vec-impl
impl Deref for CompletionReceiver {
    type Target = [Completion];

    fn deref(&self) -> &Self::Target {
        self.completions.as_slice()
    }
}

impl DerefMut for CompletionReceiver {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.completions.as_mut_slice()
    }
}

/// The refusal of a completion beyond a receiver's limit.
#[derive(Debug)]
pub struct CompletionOverflow;

impl CompletionReceiver {
    /// Construct as empty, with a limit.
    #[must_use]
    pub fn new(limit: usize) -> Self {
        Self {
            completions: vec![],
            limit,
        }
    }

    /// Acquire an existing list, with a limit. A list as long as the limit
    /// or longer leaves no room for another completion.
    #[must_use]
    pub fn from_list(completions: Vec<Completion>, limit: usize) -> Self {
        Self { completions, limit }
    }

    /// How many completions may still be added.
    fn room(&self) -> usize {
        self.limit.saturating_sub(self.completions.len())
    }

    /// Add a completion.
    ///
    /// # Errors
    ///
    /// [`CompletionOverflow`] where the receiver holds as many completions
    /// as its limit; the completion is not added.
    pub fn add(&mut self, completion: impl Into<Completion>) -> Result<(), CompletionOverflow> {
        if self.room() == 0 {
            return Err(CompletionOverflow);
        }
        self.completions.push(completion.into());
        Ok(())
    }

    /// Adds the completions of `iter`, all of them or none.
    ///
    /// # Errors
    ///
    /// [`CompletionOverflow`] where they would exceed the limit; none is
    /// added.
    pub fn extend(
        &mut self,
        iter: impl IntoIterator<Item = Completion, IntoIter = impl ExactSizeIterator<Item = Completion>>,
    ) -> Result<(), CompletionOverflow> {
        let iter = iter.into_iter();
        let room = self.room();
        if iter.len() > room {
            return Err(CompletionOverflow);
        }
        // `take` holds the limit even where an iterator says a wrong length.
        self.completions.extend(iter.take(room));
        Ok(())
    }

    /// Clear the list of completions. This retains the storage inside `completions` which can be
    /// useful to prevent allocations.
    pub fn clear(&mut self) {
        self.completions.clear();
    }

    /// Returns whether our completion list is empty.
    #[must_use]
    pub fn empty(&self) -> bool {
        self.completions.is_empty()
    }

    /// Returns how many completions we have stored.
    #[must_use]
    pub fn size(&self) -> usize {
        self.completions.len()
    }

    /// Returns the list of completions.
    #[must_use]
    pub fn as_list(&self) -> &[Completion] {
        &self.completions
    }

    /// Returns the list of completions.
    pub fn as_list_mut(&mut self) -> &mut [Completion] {
        &mut self.completions
    }

    /// Returns the list of completions, clearing it.
    pub fn take(&mut self) -> Vec<Completion> {
        std::mem::take(&mut self.completions)
    }

    /// Returns a new, empty receiver whose limit is our remaining capacity.
    /// This is useful for e.g. recursive calls when you want to act on the result before adding it.
    #[must_use]
    pub fn subreceiver(&self) -> Self {
        Self::new(self.room())
    }
}

/// How the option of a completion rule is written.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum CompleteOptionType {
    /// No option: the rule completes the command's arguments.
    ArgsOnly,
    /// `-x`
    Short,
    /// `-foo`
    SingleLong,
    /// `--foo`
    DoubleLong,
}

/// Struct describing a completion rule for options to a command.
///
/// If option is empty, the comp field must not be empty and contains a list of arguments to the
/// command.
///
/// The type field determines how the option is to be interpreted: either empty (`ArgsOnly`) or
/// short, single-long ("old") or double-long ("GNU"). An invariant is that the option is empty if
/// and only if the type is `ArgsOnly`.
///
/// If option is non-empty, it specifies a switch for the command. If `comp` is also not empty, it
/// contains a list of non-switch arguments that may only follow directly after the specified
/// switch.
#[derive(Debug, Clone)]
struct CompleteEntryOpt {
    /// Text of the option (like 'foo').
    option: WString,
    /// Arguments to the option; may be a subshell expression expanded at evaluation time.
    comp: WString,
    /// Description of the completion.
    desc: WString,
    /// Conditions under which to use the option, expanded and evaluated at completion time.
    conditions: Box<[WString]>,
    /// Type of the option: `ArgsOnly`, `Short`, `SingleLong`, or `DoubleLong`.
    typ: CompleteOptionType,
    /// Determines how completions should be performed on the argument after the switch.
    argument_policy: ArgumentPolicy,
    /// Completion flags.
    flags: CompleteFlags,
}

impl CompleteEntryOpt {
    /// How many dashes the option is written with.
    fn expected_dash_count(&self) -> usize {
        match self.typ {
            CompleteOptionType::ArgsOnly => 0,
            CompleteOptionType::Short | CompleteOptionType::SingleLong => 1,
            CompleteOptionType::DoubleLong => 2,
        }
    }
}

/// Last value used in the order field of [`CompletionEntry`].
static COMPLETE_ORDER: AtomicUsize = AtomicUsize::new(0);

/// The completion rules of one command.
#[derive(Clone)]
struct CompletionEntry {
    /// List of all options.
    /// The most recently added options are at the end; use the `iter()` method to iterate in recency order.
    options: Vec<CompleteEntryOpt>,
    /// Order for when this completion was created. This aids in outputting completions sorted by
    /// time.
    order: usize,
}

/// The rules of an entry, the most recently added first.
type CompletionEntryIter<'a> = std::iter::Rev<std::slice::Iter<'a, CompleteEntryOpt>>;

impl CompletionEntry {
    /// An entry without rules, ordered after every entry made before it.
    fn new() -> Arc<Self> {
        Arc::new(Self {
            options: vec![],
            order: COMPLETE_ORDER.fetch_add(1, atomic::Ordering::Relaxed),
        })
    }

    /// Getters for option list.
    fn get_options(&self) -> &[CompleteEntryOpt] {
        &self.options
    }

    /// Adds an option.
    fn add_option(&mut self, opt: CompleteEntryOpt) {
        self.options.push(opt);
    }

    /// Remove all completion options in the specified entry that match the specified short / long
    /// option strings. Returns true if it is now empty and should be deleted, false if it's not
    /// empty.
    fn remove_option(&mut self, option: &wstr, typ: CompleteOptionType) -> bool {
        self.options
            .retain(|opt| opt.option != option || opt.typ != typ);
        self.options.is_empty()
    }

    /// Return an iterator over the entry options from most recently added to least recent.
    fn iter(&self) -> CompletionEntryIter<'_> {
        // Reverse, so later items are returned first.
        self.options.iter().rev()
    }
}

impl<'a> IntoIterator for &'a CompletionEntry {
    type Item = &'a CompleteEntryOpt;
    type IntoIter = CompletionEntryIter<'a>;
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// Set of all completion entries. Keyed by the command name, and whether it is a path.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct CompletionEntryKey {
    /// The command's name, or its path where `is_path` holds.
    name: WString,
    /// Whether `name` is a path (`complete -p`).
    is_path: bool,
}

/// Completion entries are stored in an Arc so options can be read outside of the global
/// completion lock without copying everything. `make_mut()` is used during mutations.
type CompletionEntryMap = BTreeMap<CompletionEntryKey, Arc<CompletionEntry>>;

/// Every command's completion rules.
static COMPLETION_MAP: Mutex<CompletionEntryMap> = Mutex::new(BTreeMap::new());

/// The commands whose completions a person erased: never autoloaded again.
static COMPLETION_TOMBSTONES: LazyLock<Mutex<HashSet<WString>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

/// Completion "wrapper" support. The map goes from wrapping-command to wrapped-command-list.
type WrapperMap = HashMap<WString, Vec<WString>>;

/// Every command's wrap targets.
static WRAPPER_MAP: LazyLock<Mutex<WrapperMap>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// The autoloader of completion files, from `$fish_complete_path` and the
/// data directory.
static COMPLETION_AUTOLOADER: LazyLock<Mutex<Autoload>> =
    LazyLock::new(|| Mutex::new(Autoload::new(L!("fish_complete_path"))));

/// Locks one of this module's tables.
///
/// A table is changed by single insertions and removals, each whole before
/// any code that could panic runs; and the Shell's product build aborts on
/// a panic (the release profile's `panic = "abort"`). So a lock a panic
/// poisoned guards a table as consistent as before, and it is taken as it
/// is.
fn lock<T>(table: &Mutex<T>) -> MutexGuard<'_, T> {
    table.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Replace `WantsSuffix::Auto` appropriately depending on the suffix of the string.
fn resolve_auto_space(completion: &wstr, wants_suffix: &mut WantsSuffix) {
    if *wants_suffix == WantsSuffix::Auto {
        *wants_suffix = if matches!(
            completion.as_char_slice().last(),
            Some('/' | '=' | '@' | ':' | '.' | ',' | '-')
        ) {
            WantsSuffix::No
        } else {
            WantsSuffix::Yes(SuffixType::DEFAULT)
        };
    }
}

// If these functions aren't force inlined, it is actually faster to call
// stable_sort twice rather than to iterate once performing all comparisons in one go!

/// Natural order of the completions' text, those that keep their own order
/// (`--keep-order`) first and among themselves unsorted.
#[expect(
    clippy::inline_always,
    reason = "fish measured the sort slower without it (the comment above), and the comparison runs once per pair of candidates"
)]
#[inline(always)]
fn natural_compare_completions(a: &Completion, b: &Completion) -> Ordering {
    if a.flags.dont_sort && b.flags.dont_sort {
        // Both completions are from a source with the --keep-order flag.
        return Ordering::Equal;
    }
    if a.flags.dont_sort {
        return Ordering::Less;
    }
    if b.flags.dont_sort {
        return Ordering::Greater;
    }
    wcsfilecmp(&a.completion, &b.completion)
}

/// Those that duplicate an argument already on the line last.
#[expect(
    clippy::inline_always,
    reason = "fish measured the sort slower without it (the comment above), and the comparison runs once per pair of candidates"
)]
#[inline(always)]
fn compare_completions_by_duplicate_arguments(a: &Completion, b: &Completion) -> Ordering {
    a.flags
        .duplicates_argument
        .cmp(&b.flags.duplicates_argument)
}

/// Those that end in `~` (an editor's backup file) last.
#[expect(
    clippy::inline_always,
    reason = "fish measured the sort slower without it (the comment above), and the comparison runs once per pair of candidates"
)]
#[inline(always)]
fn compare_completions_by_tilde(a: &Completion, b: &Completion) -> Ordering {
    if a.completion.is_empty() || b.completion.is_empty() {
        return Ordering::Equal;
    }
    a.completion
        .ends_with('~')
        .cmp(&b.completion.ends_with('~'))
}

/// Unique the list of completions, without perturbing their order.
fn unique_completions_retaining_order(completions: &mut Vec<Completion>) {
    let mut seen = HashSet::with_capacity(completions.len());
    let first: Vec<bool> = completions
        .iter()
        .map(|completion| seen.insert(&completion.completion))
        .collect();
    let mut first = first.into_iter();
    completions.retain(|_| first.next().unwrap_or(true));
}

/// Sorts and removes any duplicate completions in the completion list, then puts them in priority
/// order.
pub fn sort_and_prioritise(completions: &mut Vec<Completion>, flags: CompletionRequestOptions) {
    // Find the best rank.
    let Some(best_rank) = completions.iter().map(Completion::rank).min() else {
        return;
    };

    // Throw out completions of worse ranks.
    completions.retain(|c| c.rank() == best_rank);

    // Deduplicate both sorted and unsorted results.
    unique_completions_retaining_order(completions);

    // Sort, provided DONT_SORT isn't set.
    // Here we do not pass suppress_exact, so that exact matches appear first.
    completions.sort_by(natural_compare_completions);

    // Lastly, if this is for an autosuggestion, prefer to avoid completions that duplicate
    // arguments, and penalise files that end in tilde - they're frequently autosave files from e.g.
    // emacs. Also prefer samecase to smartcase.
    if flags.autosuggestion() {
        completions.sort_by(|a, b| {
            a.r#match
                .case_fold
                .cmp(&b.r#match.case_fold)
                .then_with(|| compare_completions_by_duplicate_arguments(a, b))
                .then_with(|| compare_completions_by_tilde(a, b))
        });
    }
}

/// Add an unexpanded completion "rule" to generate completions from for a command.
///
/// # Examples
///
/// The command 'gcc -o' requires that a file follows it, so the `requires_param` mode is suitable.
/// This can be done using the following line:
///
/// complete -c gcc -s o -r
///
/// The command 'grep -d' required that one of the strings 'read', 'skip' or 'recurse' is used. As
/// such, it is suitable to specify that a completion requires one of them. This can be done using
/// the following line:
///
/// complete -c grep -s d -x -a "read skip recurse"
///
/// - `cmd`: Command to complete.
/// - `cmd_is_path`: If `true`, cmd will be interpreted as the absolute
///   path of the program (optionally containing wildcards), otherwise it
///   will be interpreted as the command name.
/// - `option`: The name of an option.
/// - `option_type`: The type of option: can be `Short` (-x),
///   `SingleLong` (-foo), `DoubleLong` (--bar).
/// - `argument_policy`: Controls how to search further completions when this completion has been
///   successfully matched.
/// - `comp`: A space separated list of completions which may contain subshells.
/// - `desc`: A description of the completion.
/// - `condition`: a command to be run to check it this completion should be used. If `condition`
///   is empty, the completion is always used.
/// - `flags`: A set of completion flags
///
/// # Panics
///
/// Where `option` is empty but `option_type` is no [`CompleteOptionType::ArgsOnly`], or the
/// reverse: the `complete` builtin makes the two together from one switch.
#[expect(
    clippy::too_many_arguments,
    reason = "one argument per part of a rule, as the builtin's options give them"
)]
pub fn complete_add(
    cmd: WString,
    cmd_is_path: bool,
    option: WString,
    option_type: CompleteOptionType,
    argument_policy: ArgumentPolicy,
    condition: Vec<WString>,
    comp: WString,
    desc: WString,
    flags: CompleteFlags,
) {
    // option should be empty iff the option type is arguments only.
    assert_eq!(
        option.is_empty(),
        (option_type == CompleteOptionType::ArgsOnly),
        "a rule has an option exactly where its option type is no ArgsOnly"
    );

    // Lock the lock that allows us to edit the completion entry list.
    let mut completion_map = lock(&COMPLETION_MAP);
    let entry = completion_map
        .entry(CompletionEntryKey {
            name: cmd,
            is_path: cmd_is_path,
        })
        .or_insert_with(CompletionEntry::new);

    // Create our new option.
    let opt = CompleteEntryOpt {
        option,
        typ: option_type,
        argument_policy,
        comp,
        desc,
        conditions: condition.into_boxed_slice(),
        flags,
    };
    Arc::make_mut(entry).add_option(opt);
}

/// Remove a previously defined completion.
pub fn complete_remove(cmd: WString, cmd_is_path: bool, option: &wstr, typ: CompleteOptionType) {
    let mut completion_map = lock(&COMPLETION_MAP);
    let key = CompletionEntryKey {
        name: cmd,
        is_path: cmd_is_path,
    };
    if let Some(entry) = completion_map.get_mut(&key) {
        let delete_it = Arc::make_mut(entry).remove_option(option, typ);
        if delete_it {
            completion_map.remove(&key);
        }
    }
}

/// Removes all completions for a given command; `explicit` (a person's
/// `complete -e`) keeps a command that had none from being autoloaded.
pub fn complete_remove_all(cmd: WString, cmd_is_path: bool, explicit: bool) {
    let key = CompletionEntryKey {
        name: cmd,
        is_path: cmd_is_path,
    };
    let removed = lock(&COMPLETION_MAP).remove(&key).is_some();
    lock(&WRAPPER_MAP).remove(&key.name);
    if explicit && !removed && !key.is_path {
        lock(&COMPLETION_TOMBSTONES).insert(key.name);
    }
}

/// Returns all completions of the command cmd.
/// If `ctx` contains a parser, this will autoload functions and completions as needed.
/// If it does not contain a parser, then any completions which need autoloading will be returned.
pub fn complete(
    cmd_with_subcmds: &wstr,
    flags: CompletionRequestOptions,
    ctx: &mut OperationContext<'_>,
) -> (Vec<Completion>, Vec<WString>) {
    // Determine the innermost subcommand.
    let cmdsubst = get_cmdsubst_extent(cmd_with_subcmds, cmd_with_subcmds.len());
    let mut completer = Completer::new(ctx, flags);
    completer.perform_for_commandline(&cmd_with_subcmds[cmdsubst]);

    (
        completer.acquire_completions(),
        completer.acquire_needs_load(),
    )
}

/// Print the short switch `opt`, and the argument `arg` to the specified
/// [`WString`], but only if `argument` isn't an empty string.
fn append_switch_short_arg(out: &mut WString, opt: char, arg: &wstr) {
    if arg.is_empty() {
        return;
    }

    sprintf!(=> out, " -%c %s", opt, escape(arg));
}

/// Print the short switch `opt` without an argument.
fn append_switch_short(out: &mut WString, opt: char) {
    sprintf!(=> out, " -%c", opt);
}

/// Print the long switch `opt` without an argument.
fn append_switch_long(out: &mut WString, opt: &wstr) {
    sprintf!(=> out, " --%s", opt);
}

/// The `complete` command that adds the rule `o` of the command `key`.
fn completion2string(key: &CompletionEntryKey, o: &CompleteEntryOpt) -> WString {
    let mut out = WString::from(L!("complete"));

    if o.flags.dont_sort {
        append_switch_short(&mut out, 'k');
    }

    let ArgumentPolicy {
        files,
        requires_param,
    } = o.argument_policy;
    if files == FileCompletionPolicy::Skip && requires_param {
        append_switch_long(&mut out, L!("exclusive"));
    } else if files == FileCompletionPolicy::Skip {
        append_switch_long(&mut out, L!("no-files"));
    } else if files == FileCompletionPolicy::Force {
        append_switch_long(&mut out, L!("force-files"));
    } else if requires_param {
        append_switch_long(&mut out, L!("require-parameter"));
    }

    if key.is_path {
        append_switch_short_arg(&mut out, 'p', &key.name);
    } else {
        out.push(' ');
        out.push_utfstr(&escape(&key.name));
    }

    match o.typ {
        CompleteOptionType::ArgsOnly => {}
        CompleteOptionType::Short => append_switch_short_arg(&mut out, 's', &o.option[..1]),
        CompleteOptionType::SingleLong => append_switch_short_arg(&mut out, 'o', &o.option),
        CompleteOptionType::DoubleLong => append_switch_short_arg(&mut out, 'l', &o.option),
    }

    append_switch_short_arg(&mut out, 'd', &o.desc);
    append_switch_short_arg(&mut out, 'a', &o.comp);
    for c in &o.conditions {
        append_switch_short_arg(&mut out, 'n', c);
    }
    out.push('\n');

    out
}

/// Load command-specific completions for the specified command.
/// Returns `true` if something new was loaded, `false` if not.
pub fn complete_load(cmd: &wstr, parser: &mut Parser) -> bool {
    if lock(&COMPLETION_TOMBSTONES).contains(cmd) {
        return false;
    }

    let mut loaded_new = false;

    // We have to load this as a function, since it may define a --wraps or signature.
    // See fish-shell issue 2466.
    if function::load(cmd, parser) {
        // We autoloaded something; check if we have a --wraps.
        loaded_new |= complete_wrap_map().get(cmd).is_some();
    }

    // It's important to NOT hold the lock around completion loading.
    // We need to take the lock to decide what to load, drop it to perform the load, then reacquire
    // it.
    // Note we only look at the global fish_function_path and fish_complete_path.
    let path_to_load = lock(&COMPLETION_AUTOLOADER).resolve_command(cmd, EnvStack::globals());
    match path_to_load {
        AutoloadResult::Path(path_to_load) => {
            Autoload::perform_autoload(&path_to_load, parser);
            lock(&COMPLETION_AUTOLOADER).mark_autoload_finished(cmd);
            loaded_new = true;
        }
        AutoloadResult::None | AutoloadResult::Loaded | AutoloadResult::Pending => {}
    }
    loaded_new
}

/// Return a list of all current completions.
/// Used by the bare `complete`, loaded completions are printed out as commands
#[must_use]
pub fn complete_print(cmd: &wstr) -> WString {
    let mut out = WString::new();

    // Get references to our completions and sort them by order.
    let completions = lock(&COMPLETION_MAP);
    let mut completion_refs: Vec<_> = completions.iter().collect();
    completion_refs.sort_by_key(|(_, entry)| entry.order);

    for (key, entry) in completion_refs {
        if !cmd.is_empty() && key.name != cmd {
            continue;
        }

        // Output in reverse order to preserve legacy behaviour (see fish-shell issue 9221).
        for o in entry.get_options().iter().rev() {
            out.push_utfstr(&completion2string(key, o));
        }
    }
    drop(completions);

    // Append wraps.
    let wrappers = lock(&WRAPPER_MAP);
    for (source, targets) in wrappers.iter() {
        if !cmd.is_empty() && source != cmd {
            continue;
        }
        for target in targets {
            out.push_utfstr(L!("complete "));
            out.push_utfstr(&escape(source));
            // A wrap target is never empty (`complete_add_wrapper`).
            sprintf!(=> &mut out, " --wraps %s", escape(target));
            out.push_utfstr(L!("\n"));
        }
    }

    out
}

/// Observes that `fish_complete_path` has changed.
pub fn complete_invalidate_path() {
    // TODO: here we unload all completions for commands that are loaded by the autoloader. We also
    // unload any completions that the user may specified on the command line. We should in
    // principle track those completions loaded by the autoloader alone.

    let mut autoload = lock(&COMPLETION_AUTOLOADER);
    let cmds = autoload.get_autoloaded_commands();
    for cmd in cmds {
        complete_remove_all(cmd, /*cmd_is_path=*/ false, /*explicit=*/ false);
    }
    autoload.clear();
}

/// Adds a "wrap target." A wrap target is a command that completes like another command.
/// Returns whether the command and the target make a wrap: neither empty, and not one command.
#[expect(
    clippy::must_use_candidate,
    reason = "the builtins `complete` and `function` add a wrap whatever the answer; their tests read it"
)]
pub fn complete_add_wrapper(command: WString, new_target: WString) -> bool {
    if command.is_empty() || new_target.is_empty() {
        return false;
    }

    // If the command and the target are the same,
    // there's no point in following the wrap-chain because we'd only complete the same thing.
    // TODO: This should maybe include full cycle detection.
    if command == new_target {
        return false;
    }

    let mut wrappers = lock(&WRAPPER_MAP);
    let targets = wrappers.entry(command).or_default();
    // If it's already present, we do nothing.
    if !targets.contains(&new_target) {
        targets.push(new_target);
    }

    true
}

/// Removes a wrap target from every command it wraps; returns whether one
/// was removed. An empty `command` or target removes nothing.
#[expect(
    clippy::needless_pass_by_value,
    reason = "the builtin (another block's file) hands the command over by value; as in fish, it is only checked for being empty, and the target leaves every command it wraps"
)]
#[expect(
    clippy::must_use_candidate,
    reason = "the builtin `complete` removes a wrap whatever the answer; its tests read it"
)]
pub fn complete_remove_wrapper(command: WString, target_to_remove: &wstr) -> bool {
    if command.is_empty() || target_to_remove.is_empty() {
        return false;
    }

    let mut wrappers = lock(&WRAPPER_MAP);
    let mut result = false;
    for targets in wrappers.values_mut() {
        if let Some(pos) = targets.iter().position(|t| t == target_to_remove) {
            targets.remove(pos);
            result = true;
        }
    }

    result
}

/// Returns the map of every command's wrap targets, locked.
pub fn complete_wrap_map() -> MutexGuard<'static, HashMap<WString, Vec<WString>>> {
    lock(&WRAPPER_MAP)
}

/// Returns a list of wrap targets for a given command.
#[must_use]
pub fn complete_get_wrap_targets(command: &wstr) -> Vec<WString> {
    if command.is_empty() {
        return vec![];
    }

    lock(&WRAPPER_MAP).get(command).cloned().unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use std::cmp::Ordering;

    use atomos_aosh_wcstringutil::{CaseSensitivity, ContainType, StringFuzzyMatch};

    use super::{
        ArgumentPolicy, CompleteEntryOpt, CompleteFlags, CompleteOptionType, Completion,
        CompletionReceiver, CompletionRequestOptions, FileCompletionPolicy, ReplacementScope,
        SuffixType, WantsEscaping, WantsSuffix, WillReplaceToken, compare_completions_by_tilde,
        complete_add, complete_add_wrapper, complete_get_wrap_targets, complete_invalidate_path,
        complete_load, complete_print, complete_remove, complete_remove_all,
        complete_remove_wrapper, complete_wrap_map, sort_and_prioritise,
    };
    use crate::io::IoChain;
    use crate::prelude::*;
    use crate::tests::prelude::*;

    /// No wrap target.
    const NO_TARGET: [WString; 0] = [];

    /// A candidate `text` matched as `typ` with `case_fold`.
    fn candidate(text: &str, typ: ContainType, case_fold: CaseSensitivity) -> Completion {
        Completion::new(
            WString::from(text),
            WString::new(),
            StringFuzzyMatch::new(typ, case_fold),
            CompleteFlags::default(),
        )
    }

    /// The candidates' texts, in their order.
    fn texts(completions: &[Completion]) -> Vec<String> {
        completions
            .iter()
            .map(|completion| completion.completion.to_string())
            .collect()
    }

    /// Verifies: REQ-SHELL-53. Technique: decision-table. Oracle: specification.
    #[test]
    fn only_candidates_of_the_best_match_rank_are_offered() {
        // An exact match ranks as a prefix match, and a smart-case match as one of the
        // same case; a case-insensitive match is worse, a substring worse still, and a
        // match found after a separator worse than any found from the token's start.
        let mut completions = vec![
            candidate("xfoo", ContainType::Substr, CaseSensitivity::Sensitive),
            candidate("FOObar", ContainType::Prefix, CaseSensitivity::Insensitive),
            candidate("foobar", ContainType::Prefix, CaseSensitivity::Smart),
            candidate("foo", ContainType::Exact, CaseSensitivity::Sensitive),
        ];
        sort_and_prioritise(&mut completions, CompletionRequestOptions::Completion);
        assert_eq!(texts(&completions), ["foo", "foobar"]);

        let mut completions = vec![
            candidate("xfoo", ContainType::Substr, CaseSensitivity::Sensitive),
            candidate("FOObar", ContainType::Prefix, CaseSensitivity::Insensitive),
        ];
        sort_and_prioritise(&mut completions, CompletionRequestOptions::Completion);
        assert_eq!(texts(&completions), ["FOObar"]);

        let mut from_separator = candidate("bar", ContainType::Prefix, CaseSensitivity::Sensitive);
        from_separator.r#match.from_separator = true;
        let mut completions = vec![
            from_separator,
            candidate("fbr", ContainType::Subseq, CaseSensitivity::Insensitive),
        ];
        sort_and_prioritise(&mut completions, CompletionRequestOptions::Completion);
        assert_eq!(texts(&completions), ["fbr"]);

        let mut completions = Vec::new();
        sort_and_prioritise(&mut completions, CompletionRequestOptions::Completion);
        assert_eq!(completions, [] as [Completion; 0]);
    }

    /// Verifies: REQ-SHELL-53. Technique: partition. Oracle: specification.
    #[test]
    fn candidates_are_sorted_naturally_each_once() {
        // `doc_src/language.rst` (Wildcards): "1, 5, 12", numbers sorted naturally.
        let prefix = |text| candidate(text, ContainType::Prefix, CaseSensitivity::Sensitive);
        let mut completions = vec![
            prefix("file12"),
            prefix("file5"),
            prefix("file1"),
            prefix("file5"),
        ];
        sort_and_prioritise(&mut completions, CompletionRequestOptions::Completion);
        assert_eq!(texts(&completions), ["file1", "file5", "file12"]);
    }

    /// Verifies: REQ-SHELL-53. Technique: partition. Oracle: specification.
    #[test]
    fn candidates_of_a_kept_order_rule_come_first_in_their_order() {
        // `doc_src/cmds/complete.rst`: `--keep-order` keeps the order of the arguments.
        let kept = |text| {
            let mut completion = candidate(text, ContainType::Prefix, CaseSensitivity::Sensitive);
            completion.flags.dont_sort = true;
            completion
        };
        let sorted = |text| candidate(text, ContainType::Prefix, CaseSensitivity::Sensitive);
        let mut completions = vec![sorted("d"), kept("b"), sorted("c"), kept("a")];
        sort_and_prioritise(&mut completions, CompletionRequestOptions::Completion);
        assert_eq!(texts(&completions), ["b", "a", "c", "d"]);
    }

    /// Verifies: REQ-SHELL-53. Technique: decision-table. Oracle: specification.
    #[test]
    fn an_autosuggestion_prefers_the_same_case_then_new_arguments_then_no_backup_file() {
        let mut duplicate = candidate("gamma", ContainType::Prefix, CaseSensitivity::Sensitive);
        duplicate.flags.duplicates_argument = true;
        let candidates = vec![
            candidate("alpha", ContainType::Prefix, CaseSensitivity::Smart),
            candidate("beta~", ContainType::Prefix, CaseSensitivity::Sensitive),
            duplicate,
            candidate("delta", ContainType::Prefix, CaseSensitivity::Sensitive),
        ];
        let mut suggestions = candidates.clone();
        sort_and_prioritise(&mut suggestions, CompletionRequestOptions::Autosuggestion);
        assert_eq!(texts(&suggestions), ["delta", "beta~", "gamma", "alpha"]);
        // A person's Tab sorts them naturally alone.
        let mut completions = candidates;
        sort_and_prioritise(&mut completions, CompletionRequestOptions::Completion);
        assert_eq!(texts(&completions), ["alpha", "beta~", "delta", "gamma"]);
        // An empty candidate, the token already whole, is no backup file.
        let prefix = |text| candidate(text, ContainType::Prefix, CaseSensitivity::Sensitive);
        assert_eq!(
            compare_completions_by_tilde(&prefix(""), &prefix("beta~")),
            Ordering::Equal
        );
        assert_eq!(
            compare_completions_by_tilde(&prefix("beta~"), &prefix("")),
            Ordering::Equal
        );
        assert_eq!(
            compare_completions_by_tilde(&prefix("beta~"), &prefix("delta")),
            Ordering::Greater
        );
    }

    /// Verifies: REQ-SHELL-231. Technique: partition. Oracle: specification.
    #[test]
    fn a_completion_replaces_its_token_the_whole_line_or_neither() {
        let made = |flags| {
            Completion::new(
                WString::from("word"),
                WString::new(),
                StringFuzzyMatch::exact_match(),
                flags,
            )
        };
        let mut suffix = made(CompleteFlags::default());
        assert!(!suffix.replaces_token());
        assert!(!suffix.replaces_line());
        assert!(suffix.wants_pager_prefix());
        // Made to replace its token once; a second time changes nothing.
        assert!(suffix.set_replaces_token());
        assert!(suffix.replaces_token());
        assert!(!suffix.set_replaces_token());
        assert!(suffix.wants_pager_prefix());
        let without_prefix = made(CompleteFlags {
            replaces: Some(ReplacementScope::Token(WillReplaceToken {
                show_pager_prefix: false,
            })),
            ..CompleteFlags::default()
        });
        assert!(without_prefix.replaces_token());
        assert!(!without_prefix.wants_pager_prefix());
        let line = made(CompleteFlags {
            replaces: Some(ReplacementScope::Line),
            ..CompleteFlags::default()
        });
        assert!(line.replaces_line());
        assert!(!line.replaces_token());
        assert!(line.wants_pager_prefix());
    }

    /// Verifies: REQ-SHELL-231. Technique: fault-injection. Oracle: invariant.
    #[test]
    #[should_panic(expected = "a completion's automatic suffix is resolved when it is made")]
    fn asking_the_suffix_of_flags_no_completion_was_made_with_is_a_programming_error() {
        let open = CompleteFlags {
            wants_suffix: WantsSuffix::Auto,
            ..CompleteFlags::default()
        };
        _ = open.suffix_type();
    }

    /// Verifies: REQ-SHELL-231. Technique: fault-injection. Oracle: invariant.
    #[test]
    #[should_panic(expected = "only a completion that is escaped can keep its tildes unescaped")]
    fn keeping_the_tildes_of_an_unescaped_completion_is_a_programming_error() {
        let mut unescaped = CompleteFlags {
            wants_escaping: WantsEscaping::No,
            ..CompleteFlags::default()
        };
        unescaped.dont_escape_tildes();
    }

    /// Verifies: REQ-SHELL-231. Technique: fault-injection. Oracle: invariant.
    #[test]
    #[should_panic(expected = "a completion of a whole line is never made to replace its token")]
    fn making_a_whole_line_completion_replace_its_token_is_a_programming_error() {
        let mut line = Completion::new(
            WString::from("echo"),
            WString::new(),
            StringFuzzyMatch::exact_match(),
            CompleteFlags {
                replaces: Some(ReplacementScope::Line),
                ..CompleteFlags::default()
            },
        );
        _ = line.set_replaces_token();
    }

    /// Verifies: REQ-SHELL-228. Technique: partition. Oracle: specification.
    #[test]
    fn an_option_rule_is_written_with_the_dashes_of_its_style() {
        // `doc_src/cmds/complete.rst`: `-s` a short option (`-x`), `-o` an
        // old-style one (`-foo`), `-l` a GNU long one (`--foo`).
        let dashes = |typ| {
            CompleteEntryOpt {
                option: WString::from("x"),
                comp: WString::new(),
                desc: WString::new(),
                conditions: Box::new([]),
                typ,
                argument_policy: ArgumentPolicy::default(),
                flags: CompleteFlags::default(),
            }
            .expected_dash_count()
        };
        assert_eq!(dashes(CompleteOptionType::ArgsOnly), 0);
        assert_eq!(dashes(CompleteOptionType::Short), 1);
        assert_eq!(dashes(CompleteOptionType::SingleLong), 1);
        assert_eq!(dashes(CompleteOptionType::DoubleLong), 2);
    }

    /// Verifies: REQ-SHELL-231. Technique: partition. Oracle: specification.
    #[test]
    fn an_open_suffix_is_a_space_unless_the_candidate_ends_in_a_separator() {
        let open = CompleteFlags {
            wants_suffix: WantsSuffix::Auto,
            ..CompleteFlags::default()
        };
        let made = |text: &str, flags| {
            Completion::new(
                WString::from(text),
                WString::new(),
                StringFuzzyMatch::exact_match(),
                flags,
            )
            .flags
            .suffix_type()
        };
        for separator in ["dir/", "key=", "user@", "host:", "name.", "a,", "x-"] {
            assert_eq!(made(separator, open), None, "{separator}");
        }
        assert_eq!(made("word", open), Some(SuffixType::DEFAULT));
        assert_eq!(made("", open), Some(SuffixType::DEFAULT));
        // A rule's own choice stands, whatever the last character.
        assert_eq!(
            made("dir/", CompleteFlags::default()),
            Some(SuffixType::DEFAULT)
        );
        assert_eq!(made("word", CompleteFlags::NO_SPACE), None);
    }

    /// Verifies: REQ-SHELL-232. Technique: boundary. Oracle: specification.
    #[test]
    fn a_receiver_takes_completions_up_to_its_limit_and_no_group_beyond() {
        let one = |text: &str| Completion::from_completion(WString::from(text));
        let mut receiver = CompletionReceiver::new(3);
        assert!(receiver.empty());
        assert!(receiver.add(one("a")).is_ok());
        assert_eq!(receiver.subreceiver().room(), 2);
        // A group one beyond the room is refused whole.
        assert!(receiver.extend(vec![one("b"), one("c"), one("d")]).is_err());
        assert_eq!(receiver.size(), 1);
        // A group that fills the room is taken.
        assert!(receiver.extend(vec![one("b"), one("c")]).is_ok());
        assert_eq!(texts(receiver.as_list()), ["a", "b", "c"]);
        assert!(receiver.add(one("d")).is_err());
        assert_eq!(receiver.subreceiver().room(), 0);
        receiver.as_list_mut()[0].completion = WString::from("z");
        assert_eq!(texts(&receiver.take()), ["z", "b", "c"]);
        assert!(receiver.empty());
        assert!(receiver.add(one("e")).is_ok());
        receiver.clear();
        assert_eq!(receiver.size(), 0);

        // A list made longer than its limit has no room left.
        let mut full = CompletionReceiver::from_list(vec![one("a"), one("b")], 1);
        assert!(full.add(one("c")).is_err());
        assert!(full.extend(Vec::new()).is_ok());
        assert_eq!(full.subreceiver().room(), 0);
    }

    /// Verifies: REQ-SHELL-230. Technique: decision-table. Oracle: specification.
    #[test]
    fn listed_rules_are_the_complete_commands_that_define_them() {
        let _serial = serial();
        let command = || WString::from("aoshm5listed");
        let rule = |option: &str, typ, files, requires_param, condition: Vec<WString>| {
            complete_add(
                command(),
                false,
                WString::from(option),
                typ,
                ArgumentPolicy {
                    files,
                    requires_param,
                },
                condition,
                WString::new(),
                WString::new(),
                CompleteFlags::default(),
            );
        };
        rule(
            "s",
            CompleteOptionType::Short,
            FileCompletionPolicy::Force,
            false,
            vec![],
        );
        rule(
            "old",
            CompleteOptionType::SingleLong,
            FileCompletionPolicy::Inherit,
            true,
            vec![],
        );
        rule(
            "long",
            CompleteOptionType::DoubleLong,
            FileCompletionPolicy::Skip,
            false,
            vec![WString::from("true"), WString::from("test -n x")],
        );
        complete_add(
            command(),
            false,
            WString::new(),
            CompleteOptionType::ArgsOnly,
            ArgumentPolicy {
                files: FileCompletionPolicy::Skip,
                requires_param: true,
            },
            vec![],
            WString::from("a b"),
            WString::from("Arguments"),
            CompleteFlags {
                dont_sort: true,
                ..CompleteFlags::default()
            },
        );
        complete_add(
            WString::from("/opt/aoshm5listed"),
            true,
            WString::from("p"),
            CompleteOptionType::Short,
            ArgumentPolicy::default(),
            vec![],
            WString::new(),
            WString::new(),
            CompleteFlags::default(),
        );
        assert!(complete_add_wrapper(command(), WString::from("ls")));

        // The newest rule first, as fish lists them; the wraps after the rules.
        assert_eq!(
            complete_print(L!("aoshm5listed")).to_string(),
            "complete -k --exclusive aoshm5listed -d Arguments -a 'a b'\n\
             complete --no-files aoshm5listed -l long -n true -n 'test -n x'\n\
             complete --require-parameter aoshm5listed -o old\n\
             complete --force-files aoshm5listed -s s\n\
             complete aoshm5listed --wraps ls\n"
        );
        let everything = complete_print(L!("")).to_string();
        assert!(everything.contains("complete -p /opt/aoshm5listed -s p\n"));
        assert!(everything.contains("complete aoshm5listed --wraps ls\n"));

        // Taking the rules away one by one, the last takes the command's entry.
        complete_remove(command(), false, L!("long"), CompleteOptionType::DoubleLong);
        complete_remove(command(), false, L!("long"), CompleteOptionType::SingleLong);
        complete_remove(command(), false, L!("old"), CompleteOptionType::SingleLong);
        complete_remove(command(), false, L!("s"), CompleteOptionType::Short);
        assert_eq!(
            complete_print(L!("aoshm5listed")).to_string(),
            "complete -k --exclusive aoshm5listed -d Arguments -a 'a b'\n\
             complete aoshm5listed --wraps ls\n"
        );
        complete_remove(command(), false, L!(""), CompleteOptionType::ArgsOnly);
        complete_remove(command(), false, L!(""), CompleteOptionType::ArgsOnly);
        assert_eq!(
            complete_print(L!("aoshm5listed")).to_string(),
            "complete aoshm5listed --wraps ls\n"
        );
        complete_remove_all(WString::from("/opt/aoshm5listed"), true, true);
        complete_remove_all(command(), false, false);
        assert_eq!(complete_print(L!("aoshm5listed")).to_string(), "");
        assert!(!complete_print(L!("")).to_string().contains("aoshm5listed"));
    }

    /// Verifies: REQ-SHELL-229. Technique: partition. Oracle: specification.
    #[test]
    fn the_listing_of_one_command_leaves_out_another_command_s_wraps() {
        let _serial = serial();
        let name = WString::from;
        assert!(complete_add_wrapper(
            name("aoshm5shown"),
            name("aoshm5first")
        ));
        assert!(complete_add_wrapper(
            name("aoshm5hidden"),
            name("aoshm5second")
        ));
        let shown = complete_print(L!("aoshm5shown")).to_string();
        let everything = complete_print(L!("")).to_string();
        assert!(complete_remove_wrapper(
            name("aoshm5shown"),
            L!("aoshm5first")
        ));
        assert!(complete_remove_wrapper(
            name("aoshm5hidden"),
            L!("aoshm5second")
        ));
        assert_eq!(shown, "complete aoshm5shown --wraps aoshm5first\n");
        assert!(everything.contains("complete aoshm5hidden --wraps aoshm5second\n"));
    }

    /// Verifies: REQ-SHELL-229. Technique: state-transition. Oracle: specification.
    #[test]
    fn wrap_targets_are_added_once_and_taken_away_from_every_command() {
        let _serial = serial();
        let name = WString::from;
        assert_eq!(complete_get_wrap_targets(L!("aoshm5wrapper1")), NO_TARGET);
        assert_eq!(complete_get_wrap_targets(L!("")), NO_TARGET);
        assert!(complete_add_wrapper(
            name("aoshm5wrapper1"),
            name("aoshm5wrapper2")
        ));
        assert!(complete_add_wrapper(
            name("aoshm5wrapper1"),
            name("aoshm5wrapper2")
        ));
        assert_eq!(
            complete_get_wrap_targets(L!("aoshm5wrapper1")),
            [name("aoshm5wrapper2")]
        );
        assert!(complete_add_wrapper(
            name("aoshm5wrapper2"),
            name("aoshm5wrapper3")
        ));
        // A cycle is kept as written: the walk visits each command once.
        assert!(complete_add_wrapper(
            name("aoshm5wrapper3"),
            name("aoshm5wrapper1")
        ));
        assert_eq!(
            complete_wrap_map().get(L!("aoshm5wrapper3")),
            Some(&vec![name("aoshm5wrapper1")])
        );
        // A command never wraps itself, and an empty name wraps nothing.
        assert!(!complete_add_wrapper(
            name("aoshm5wrapper1"),
            name("aoshm5wrapper1")
        ));
        assert!(!complete_add_wrapper(name(""), name("aoshm5wrapper1")));
        assert!(!complete_add_wrapper(name("aoshm5wrapper1"), name("")));

        // Removing a target takes it from every command that wraps it.
        assert!(complete_add_wrapper(
            name("aoshm5wrapper4"),
            name("aoshm5wrapper2")
        ));
        assert!(complete_remove_wrapper(
            name("aoshm5wrapper1"),
            L!("aoshm5wrapper2")
        ));
        assert_eq!(complete_get_wrap_targets(L!("aoshm5wrapper1")), NO_TARGET);
        assert_eq!(complete_get_wrap_targets(L!("aoshm5wrapper4")), NO_TARGET);
        assert!(!complete_remove_wrapper(
            name("aoshm5wrapper1"),
            L!("aoshm5wrapper2")
        ));
        assert!(!complete_remove_wrapper(name(""), L!("aoshm5wrapper3")));
        assert!(!complete_remove_wrapper(name("aoshm5wrapper2"), L!("")));

        // Removing a command's completions removes its wraps.
        complete_remove_all(name("aoshm5wrapper2"), false, false);
        complete_remove_all(name("aoshm5wrapper3"), false, false);
        assert_eq!(complete_get_wrap_targets(L!("aoshm5wrapper2")), NO_TARGET);
        assert_eq!(complete_get_wrap_targets(L!("aoshm5wrapper3")), NO_TARGET);
    }

    /// Verifies: REQ-SHELL-245. Technique: state-transition. Oracle: specification.
    #[test]
    fn completions_a_person_erased_are_not_autoloaded_again() {
        let _serial = serial();
        test_init();
        let mut parser = TestParser::new();
        // An explicit erasure of a command without rules keeps its file from loading.
        complete_remove_all(WString::from("aoshm5erased"), false, true);
        assert!(!complete_load(L!("aoshm5erased"), &mut parser.parser));
    }

    /// Verifies: REQ-SHELL-55. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_changed_completion_path_unloads_the_autoloaded_rules_to_load_them_again() {
        let _serial = serial();
        test_init();
        let directory = atomos_aosh_tempfile::new_dir().expect("a test's directory is made");
        std::fs::write(
            directory.path().join("aoshm5reloaded.fish"),
            "complete -c aoshm5reloaded -s x\n",
        )
        .expect("the completion file is written");
        let TestParser { ref mut parser, .. } = TestParser::new();
        let path = format!("set -g fish_complete_path '{}'", directory.path().display());
        parser.eval(&WString::from_str(&path), &IoChain::new());
        let name = L!("aoshm5reloaded");
        // The path directory's `aoshm5reloaded.fish` is the file for the command.
        complete_invalidate_path();
        assert_eq!(complete_print(name).to_string(), "");
        assert!(complete_load(name, parser));
        assert_ne!(complete_print(name).to_string(), "");
        // Loaded once, the file is not loaded again.
        assert!(!complete_load(name, parser));
        // A changed `$fish_complete_path` drops what was loaded, and the next
        // lookup loads it again.
        complete_invalidate_path();
        assert_eq!(complete_print(name).to_string(), "");
        assert!(complete_load(name, parser));
        assert_ne!(complete_print(name).to_string(), "");
        parser.eval(L!("set -e -g fish_complete_path"), &IoChain::new());
        complete_invalidate_path();
    }
}
