// SPDX-License-Identifier: Apache-2.0

//! A Rust file read as the compiler reads it, and what every rule that
//! reads Rust asks of it: where a place is, and whether code is a test's.

use std::any::{Any, TypeId};
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::{Arc, Mutex, OnceLock};

use proc_macro2::{Delimiter, Span, TokenStream, TokenTree};

use crate::{Finding, Tree, flat};

/// The deepest the groups of a file a rule reads nest: `(`, `[` and `{`.
pub const DEEPEST: usize = 64;

/// The most tokens a rule reads in a row within one group, between two of
/// its separators -- `,` and `;` -- or its ends, or between the items and
/// statements a `{..}` group ends: one followed by an attribute's `#` or by
/// a word no expression goes on with -- any but `else`, `as` and a `for`
/// loop's `in`. After such a group the parser is back at the group's items,
/// statements or arms, which it reads in a loop, so the items of a file
/// each start a run anew; an `else if` chain, a cast before an assignment's
/// `=` and a struct's pattern before `in` recurse on, and run on. An
/// attribute -- `#`, an inner one's `!`, and its `[..]` -- counts nothing:
/// syn reads attributes in a loop, so a module's documentation, a `//!`
/// line each, is as long as it needs to be, while what the attributes
/// stand between counts as ever.
pub const LONGEST: usize = 512;

/// The stack a check runs on. syn's parser recurses about a frame for each
/// group a token is nested in and for each prefix before it -- a `!`, a
/// `&`, a path's segment -- so a file's depth is bounded by [`DEEPEST`]
/// times [`LONGEST`], and this holds that bound in an unoptimised build;
/// only the pages used are the machine's.
pub const STACK: usize = 512 << 20;

/// The file at `path`, read as its tokens, flat ([`flat::Tokens`]) -- its
/// comments and the insides of its literals gone, the bodies of its macros
/// kept -- with its text; or the finding that it is no Rust a rule can
/// read, which the compiler refuses too, so that a rule fails closed rather
/// than pass what it could not read. A byte-order mark is the lexer's to
/// pass over, as the compiler's does. Read once in a run of [`memoised`]
/// for every rule on every thread that hands in the same bytes, anew
/// otherwise.
pub(crate) fn lexed<'a>(
    path: &str,
    bytes: &'a [u8],
    rule: &'static str,
) -> Result<(&'a str, Arc<flat::Tokens>), Finding> {
    #[cfg(test)]
    held_to_its_word(rule, false);
    let unread = |why: String| Finding {
        path: path.to_owned(),
        line: 0,
        column: 0,
        rule,
        message: format!("is no Rust the rule can read ({why}; the compiler refuses it too)"),
    };
    let tokens = flat_tokens(path, bytes).map_err(|Unreadable(why)| unread(why))?;
    let text = std::str::from_utf8(bytes).map_err(|why| unread(why.to_string()))?;
    Ok((text, tokens))
}

/// The file at `path` of `bytes`, its tokens flat: the run's reading where
/// it reads the same bytes at `path` ([`Run`]), read once by whichever
/// thread first asks for it, every other waiting -- but a file a rule that
/// parses may read, which no thread but the first reads while the first
/// runs those rules: it lexes the file for the parse too ([`tokens`]), and
/// the parse takes those tokens ([`taken`]). Lexed anew where the run reads
/// no such file. So a file no rule asks for is never read, and none is
/// lexed twice.
fn flat_tokens(path: &str, bytes: &[u8]) -> Result<Arc<flat::Tokens>, Unreadable> {
    let run = RUN.with(|run| run.borrow().clone());
    let Some((run, slot)) = run.as_deref().and_then(|run| {
        run.files
            .get(path)
            .filter(|slot| *slot.bytes == *bytes)
            .map(|slot| (run, slot))
    }) else {
        return flattened(path, bytes, tokens(path, bytes));
    };
    let parses = PARSES.with(std::cell::Cell::get);
    if slot.parsed && !parses {
        run.parsed_or_parsing(slot);
    }
    let mut read_here = false;
    let read = slot
        .read
        .get_or_init(|| {
            read_here = true;
            let lexed = if slot.parsed && parses {
                tokens(path, &slot.bytes)
            } else {
                lexed_anew(path, &slot.bytes)
            };
            flattened(path, &slot.bytes, lexed)
        })
        .clone();
    if read_here && slot.parsed {
        run.read_one();
    }
    read
}

/// Whether the run on this thread reads the file at `path` of `bytes`
/// ([`flat_tokens`]).
fn run_reads(path: &str, bytes: &[u8]) -> bool {
    RUN.with(|run| {
        run.borrow()
            .as_deref()
            .and_then(|run| run.files.get(path))
            .is_some_and(|slot| *slot.bytes == *bytes)
    })
}

/// The file at `path` of `bytes`, `lexed` by proc-macro2, kept flat.
fn flattened(
    path: &str,
    bytes: &[u8],
    lexed: Result<TokenStream, Unreadable>,
) -> Result<Arc<flat::Tokens>, Unreadable> {
    let tokens = lexed?;
    let text = std::str::from_utf8(bytes).map_err(|why| Unreadable(why.to_string()))?;
    counted(path, std::any::type_name::<flat::Tokens>());
    let read = flat::Tokens::of(text, tokens).map_err(|_| Unreadable(TOO_LARGE.into()))?;
    Ok(Arc::new(read))
}

/// A reading of the file at `path` into the type named `kind` counted, in
/// the test build alone ([`READINGS`]), so that a test can see that a run
/// reads each file once.
fn counted(path: &str, kind: &'static str) {
    #[cfg(not(test))]
    let _ = (path, kind);
    #[cfg(test)]
    READINGS.with(|readings| {
        *readings
            .borrow_mut()
            .entry((path.to_owned(), kind))
            .or_default() += 1;
    });
}

/// Why a file is no Rust a flat reading holds: more tokens or text than
/// its counts of 32 bits count.
const TOO_LARGE: &str = "more tokens or text than a reading counts, four thousand million";

/// The tokens of the file at `path`, as proc-macro2 lexes them, once on
/// a thread in a run ([`memoised`]): what [`read`] parses, and what
/// [`flattened`] keeps flat.
fn tokens(path: &str, bytes: &[u8]) -> Result<TokenStream, Unreadable> {
    remembered(&LEXED, path, bytes, || lex(bytes))
}

/// The tokens of the file at `path` of `bytes` for its parse: those the run
/// kept ([`tokens`]), taken from it -- the parse is kept instead -- so that
/// syn reads tokens no other holds, which it moves rather than copies; or
/// lexed anew.
fn taken(path: &str, bytes: &[u8]) -> Result<TokenStream, Unreadable> {
    let kept = LEXED.with(|memory| {
        let mut memory = memory.borrow_mut();
        let kept = memory.as_mut()?;
        if kept.get(path).is_some_and(|kept| *kept.bytes == *bytes) {
            kept.remove(path).map(|kept| kept.read)
        } else {
            None
        }
    });
    kept.unwrap_or_else(|| lexed_anew(path, bytes))
}

/// The file at `path` of `bytes` lexed by proc-macro2, kept by none
/// ([`lex`]); the test build counts it.
fn lexed_anew(path: &str, bytes: &[u8]) -> Result<TokenStream, Unreadable> {
    counted(path, std::any::type_name::<TokenStream>());
    lex(bytes)
}

/// `bytes` lexed by proc-macro2, as the compiler lexes them.
fn lex(bytes: &[u8]) -> Result<TokenStream, Unreadable> {
    let text = std::str::from_utf8(bytes).map_err(|why| Unreadable(why.to_string()))?;
    text.parse().map_err(|why: proc_macro2::LexError| {
        let (line, column) = place(why.span());
        Unreadable(format!("line {line}, column {column}: {why}"))
    })
}

/// What one run of the rules over a tree has read on one thread
/// ([`memoised`]): each file by its path, with the bytes it was read from
/// and what reading them gave.
type Read<T> = RefCell<Option<HashMap<String, Kept<T>>>>;

/// A file a run has read: its bytes, compared whole with those a rule
/// hands in, and what reading them gave.
struct Kept<T> {
    /// The bytes read.
    bytes: Box<[u8]>,
    /// What reading them gave.
    read: Result<T, Unreadable>,
}

/// Why a file is no Rust a rule can read, as its finding says it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Unreadable(String);

thread_local! {
    /// The files lexed by proc-macro2 on this thread in the run, each once
    /// ([`tokens`]): the first thread's, which parses.
    static LEXED: Read<TokenStream> = const { RefCell::new(None) };
    /// The files parsed in the run, each once ([`read`]).
    static PARSED: Read<Rc<syn::File>> = const { RefCell::new(None) };
    /// The run this thread reads for ([`memoised`]).
    static RUN: RefCell<Option<Arc<Run>>> = const { RefCell::new(None) };
    /// Whether this thread is the run's first, which runs the rules that
    /// parse ([`memoised`]).
    static PARSES: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
thread_local! {
    /// How often this thread lexed or parsed each file, by its path and
    /// the reading's kind: what the test build counts, so that a test can
    /// see that a run reads each file once.
    static READINGS: RefCell<std::collections::BTreeMap<(String, &'static str), usize>> =
        const { RefCell::new(std::collections::BTreeMap::new()) };
}

/// How often this thread has lexed or parsed each file since it last
/// asked, by its path and the reading's kind (the test build's count).
#[cfg(test)]
pub(crate) fn readings() -> std::collections::BTreeMap<(String, &'static str), usize> {
    READINGS.with(|readings| std::mem::take(&mut *readings.borrow_mut()))
}

#[cfg(test)]
thread_local! {
    /// What the rule a run of the rules runs on this thread says it reads
    /// ([`crate::Rule::reads`]), while it runs ([`Running`]).
    static RUNNING: std::cell::Cell<Option<crate::Reads>> = const { std::cell::Cell::new(None) };
}

/// While it lives, the rule a run of the rules runs on this thread says
/// it reads Rust or none ([`held_to_its_word`]); what was said before is
/// said again when it drops, however the rule ended.
#[cfg(test)]
pub(crate) struct Running {
    /// What was said before it.
    before: Option<crate::Reads>,
}

#[cfg(test)]
impl Running {
    /// The rule now running says it reads `reads`.
    pub(crate) fn rule(reads: crate::Reads) -> Self {
        Self {
            before: RUNNING.with(|running| running.replace(Some(reads))),
        }
    }
}

#[cfg(test)]
impl Drop for Running {
    fn drop(&mut self) {
        RUNNING.with(|running| running.set(self.before));
    }
}

/// Fails a reading of a file's tokens ([`lexed`], [`from_tokens`]) or
/// its syntax tree ([`read`]) -- `parses` -- read anew or kept from an
/// earlier reading, where a rule that says it reads less asks it: no Rust
/// at all ([`crate::Reads::Text`]), or a syntax tree where it says it reads
/// tokens alone ([`crate::Reads::Tokens`]). Held for the rule a run of the
/// rules is running ([`Running`]), whatever id the reading is for -- a
/// shared helper reads under an id of its own -- or, outside a run, as a
/// rule's own tests call it, for the rule whose id `rule` is. The
/// conformance crate's tests hold each rule to its word so in every test
/// that reaches its reading, not over its cases alone; an id of no rule (a
/// test's own) is held to nothing outside a run.
#[cfg(test)]
fn held_to_its_word(rule: &'static str, parses: bool) {
    let running = RUNNING.with(std::cell::Cell::get);
    let said = crate::RULES
        .iter()
        .find(|each| each.id == rule)
        .map(|each| each.reads);
    let refused = |reads: Option<crate::Reads>| match reads {
        Some(crate::Reads::Text) => true,
        Some(crate::Reads::Tokens) => parses,
        Some(crate::Reads::Rust) | None => false,
    };
    assert!(
        !refused(running) && !refused(said),
        "a file's {} read for {rule} while a rule that says it reads less asks it (the rule \
         running: {running:?}; {rule}: {said:?})",
        if parses { "syntax tree" } else { "tokens" }
    );
}

/// Whether `readings` count a parse of any file.
#[cfg(test)]
pub(crate) fn parsed_any(
    readings: &std::collections::BTreeMap<(String, &'static str), usize>,
) -> bool {
    let parsed = std::any::type_name::<Rc<syn::File>>();
    readings.keys().any(|(_, kind)| *kind == parsed)
}

/// Another thread's `readings` counted as this thread's: a run on several
/// threads ([`crate::check_costed`]) hands its threads' counts to the
/// thread that started it, so that a test reads one run's readings whole.
#[cfg(test)]
pub(crate) fn count(readings: std::collections::BTreeMap<(String, &'static str), usize>) {
    READINGS.with(|counted| {
        let mut counted = counted.borrow_mut();
        for (read, times) in readings {
            *counted.entry(read).or_default() += times;
        }
    });
}

/// What one run of the rules reads, shared by all its threads
/// ([`crate::check_costed`]): each Rust file its rules may lex, read once
/// when a rule first asks for it and kept flat for every thread
/// ([`flat_tokens`]); what its rules derive from a file's tokens, and from
/// the tree it reads whole, derived once by whichever thread first asks
/// ([`made_once`]).
pub(crate) struct Run {
    /// The tree the run reads whole, by its address alone -- never read
    /// through it: the run borrows it to its end, so that no other tree
    /// can stand at its address while the run lasts.
    whole: usize,
    /// The files its rules may lex, by path.
    files: HashMap<String, Slot>,
    /// Whether the first thread still runs the rules that parse: while it
    /// does, no other thread reads a file they may parse.
    parsing: Mutex<bool>,
    /// Woken when the first thread has read such a file, and when it has
    /// run those rules.
    read: std::sync::Condvar,
    /// What was derived from a file's tokens, by the kind and the path.
    from_tokens: Mutex<HashMap<(TypeId, String), Making>>,
    /// What was derived from the tree read whole, by its kind.
    derived: Mutex<HashMap<TypeId, Making>>,
    /// Woken when a derivation is made, or its maker let it go unmade.
    made: std::sync::Condvar,
}

/// A derivation of a run: being made by one of its threads, or made.
enum Making {
    /// Being made by a thread.
    Being,
    /// Made: a value of the kind its key names.
    Made(Shared),
}

/// Something derived once and shared by the threads of a run, of a kind
/// its key names.
type Shared = Arc<dyn Any + Send + Sync>;

/// A file a run may lex: its bytes, compared whole with those a rule hands
/// in, and its tokens flat, once read.
struct Slot {
    /// The bytes read.
    bytes: Box<[u8]>,
    /// Whether a rule that parses may read it: the first thread keeps its
    /// proc-macro2 tokens for the parse ([`tokens`]), and no other reads it
    /// while that thread runs those rules; any other file, the thread that
    /// reads it lets them go as soon as they are flat.
    parsed: bool,
    /// Its tokens, flat, or why it is no Rust a rule can read.
    read: OnceLock<Result<Arc<flat::Tokens>, Unreadable>>,
}

impl Run {
    /// A run over `whole` that may lex the files `lexed`, by path with
    /// their bytes and whether a rule that parses may read it.
    pub(crate) fn new<'t>(
        whole: &Tree,
        lexed: impl IntoIterator<Item = (&'t str, &'t [u8], bool)>,
    ) -> Self {
        let mut files = HashMap::new();
        for (path, bytes, parsed) in lexed {
            files.entry(path.to_owned()).or_insert_with(|| Slot {
                bytes: bytes.into(),
                parsed,
                read: OnceLock::new(),
            });
        }
        Self {
            whole: std::ptr::from_ref(whole).addr(),
            files,
            parsing: Mutex::new(true),
            read: std::sync::Condvar::new(),
            from_tokens: Mutex::new(HashMap::new()),
            derived: Mutex::new(HashMap::new()),
            made: std::sync::Condvar::new(),
        }
    }

    /// Waits, on a thread but the first, until `slot` -- a file a rule that
    /// parses may read -- is read, or the first thread has run those rules.
    fn parsed_or_parsing(&self, slot: &Slot) {
        let mut parsing = self
            .parsing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while *parsing && slot.read.get().is_none() {
            parsing = self
                .read
                .wait(parsing)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }

    /// Wakes the threads waiting for a file the first thread read.
    fn read_one(&self) {
        let _parsing = self
            .parsing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.read.notify_all();
    }

    /// The first thread has run the rules that parse, or ended: every
    /// thread may read any file from now on, and those waiting are woken.
    fn parsed_all(&self) {
        let mut parsing = self
            .parsing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *parsing = false;
        self.read.notify_all();
    }
}

/// The first thread of the run on this thread has run the rules that parse
/// ([`Run`]): the files they may parse are any thread's to read now.
pub(crate) fn parsed_all() {
    if let Some(run) = RUN.with(|run| run.borrow().clone()) {
        run.parsed_all();
    }
    // This thread parses no more: what it lexes from now on is let go as
    // soon as it is flat, and it waits for others as any thread does.
    PARSES.with(|parses| parses.set(false));
}

/// `run`, on this thread, in `reading` -- what this run of the rules reads,
/// shared by its threads ([`Run`]) -- every file a rule of it lexes or
/// parses read once, however many rules read it: the rules of one stage
/// read the same files, and each read them all anew (a third of a second
/// for the parse alone, the CI research measured, for every rule that
/// reads every file). The thread that `parses` -- the first, which runs
/// the rules that parse -- reads the files they may parse, and no other
/// does until it says it has run them ([`parsed_all`]), or ends however it
/// ends ([`flat_tokens`]). What is read is kept by the file's path
/// with its bytes, and handed only to a rule that hands in the same bytes,
/// compared whole -- so that a rule that reads a text of its own making is
/// never handed another's, and a rule's part of the tree
/// ([`crate::Scope`]) is handed the whole tree's reading -- and this
/// thread's part of it is let go when `run` ends, however it ends, as
/// `ending` says. What the rules derive from the tree the run reads whole
/// is derived once too ([`derived`]).
pub(crate) fn memoised<T>(
    reading: &Arc<Run>,
    parses: bool,
    ending: Ending,
    run: impl FnOnce() -> T,
) -> T {
    /// Lets this thread's part of the run go when dropped, and says the
    /// rules that parse are run where this thread ran them.
    struct Forget(Ending);
    impl Drop for Forget {
        fn drop(&mut self) {
            if PARSES.with(|parses| parses.replace(false)) {
                parsed_all();
            }
            let lexed = LEXED.with(|read| read.borrow_mut().take());
            let parsed = PARSED.with(|read| read.borrow_mut().take());
            let shared = RUN.with(|run| run.borrow_mut().take());
            if self.0 == Ending::WithTheProcess {
                std::mem::forget((lexed, parsed, shared));
            }
        }
    }
    LEXED.with(|read| *read.borrow_mut() = Some(HashMap::new()));
    PARSED.with(|read| *read.borrow_mut() = Some(HashMap::new()));
    RUN.with(|run| *run.borrow_mut() = Some(Arc::clone(reading)));
    PARSES.with(|first| first.set(parses));
    let _forget = Forget(ending);
    run()
}

/// How what a run of the rules read is let go when it ends
/// ([`crate::check_costed`]): it is kept by none either way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ending {
    /// Freed, a file at a time: a run in a program that goes on after it.
    Freed,
    /// Left to the process, which ends with the run and gives the system its
    /// memory back whole: freeing a whole tree's tokens and syntax trees a
    /// piece at a time cost the lint set's job 4 s of the processor, a
    /// twelfth of all it spent (measurement 0220, "The reading's cost").
    WithTheProcess,
}

/// What `derive` gives of `tree`, an index of the whole tree that more
/// than one rule asks for (the crates' test code, [`crate::test_code`]):
/// derived once in a run of [`memoised`], by whichever thread first asks,
/// where `tree` is the very tree the run reads whole -- the one at its
/// address, which the run borrows to its end -- and anew for any other
/// tree: a rule's part of it ([`crate::Scope`]), a tree of a rule's own
/// making, or outside a run. One index a type: `derive` must say all of
/// what `T` is of the tree.
pub(crate) fn derived<T: Send + Sync + 'static>(
    tree: &Tree,
    derive: impl FnOnce(&Tree) -> T,
) -> Arc<T> {
    let run = RUN.with(|run| run.borrow().clone());
    let Some(run) = run.filter(|run| run.whole == std::ptr::from_ref(tree).addr()) else {
        return Arc::new(derive(tree));
    };
    made_once(&run.derived, &run.made, TypeId::of::<T>(), || {
        Arc::new(derive(tree))
    })
}

/// What `make` makes, made once in a run whose derivations of a kind are
/// `kept` by `key`, `woken` as each is made: by whichever thread asks
/// first, every other thread waiting for it -- but the first, which runs
/// the rules that parse ([`memoised`]) and makes its own where another is
/// making it: that other may be waiting for a file the first thread is to
/// parse ([`Run::parsed_or_parsing`]), so the first thread waits for no
/// other, and the run cannot deadlock. A maker that ends unwinding lets
/// the derivation go unmade, and the next to ask makes it. One kind a
/// key: a value kept under it of another kind is made anew.
fn made_once<K, V>(
    kept: &Mutex<HashMap<K, Making>>,
    woken: &std::sync::Condvar,
    key: K,
    make: impl FnOnce() -> V,
) -> V
where
    K: Eq + std::hash::Hash + Clone,
    V: Clone + Send + Sync + 'static,
{
    /// A derivation being made, let go unmade where its maker unwinds.
    struct Unmade<'k, K: Eq + std::hash::Hash> {
        /// The run's derivations.
        kept: &'k Mutex<HashMap<K, Making>>,
        /// Woken as a derivation is made or let go.
        made: &'k std::sync::Condvar,
        /// The derivation's key, until it is made.
        key: Option<K>,
    }
    impl<K: Eq + std::hash::Hash> Drop for Unmade<'_, K> {
        fn drop(&mut self) {
            if let Some(key) = self.key.take() {
                self.kept
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&key);
                self.made.notify_all();
            }
        }
    }
    let first = PARSES.with(std::cell::Cell::get);
    let mut held = kept
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    loop {
        match held.get(&key) {
            Some(Making::Made(value)) => {
                let value = value.downcast_ref::<V>().cloned();
                drop(held);
                return value.unwrap_or_else(make);
            }
            Some(Making::Being) if first => {
                drop(held);
                return make();
            }
            Some(Making::Being) => {
                held = woken
                    .wait(held)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
            }
            None => break,
        }
    }
    held.insert(key.clone(), Making::Being);
    drop(held);
    let mut unmade = Unmade {
        kept,
        made: woken,
        key: Some(key.clone()),
    };
    let value = make();
    // Made: kept for every thread, never let go.
    unmade.key = None;
    kept.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(key, Making::Made(Arc::new(value.clone())));
    woken.notify_all();
    value
}

/// What `derive` makes of the tokens of the file at `path` of `bytes`
/// ([`lexed`]), a `T`, or why it cannot -- a group nested past what it
/// reads, said as [`Past`] says it: derived once in a run of [`memoised`]
/// for every rule on every thread that asks it of the same bytes the run
/// reads ([`Run`]), by whichever thread first asks, and anew otherwise; or the
/// finding of `rule` that the file is no Rust the rule can read, said as
/// [`lexed`] says it. One derivation a type: `derive` must say all of what
/// `T` is of the tokens.
pub(crate) fn from_tokens<T: Send + Sync + 'static>(
    path: &str,
    bytes: &[u8],
    rule: &'static str,
    derive: impl FnOnce(flat::Stream<'_>) -> Result<T, String>,
) -> Result<Arc<T>, Finding> {
    #[cfg(test)]
    held_to_its_word(rule, false);
    let unread = |Unreadable(why)| Finding {
        path: path.to_owned(),
        line: 0,
        column: 0,
        rule,
        message: format!("is no Rust the rule can read ({why})"),
    };
    let fresh = || -> Result<Arc<T>, Unreadable> {
        let tokens = flat_tokens(path, bytes)
            .map_err(|Unreadable(why)| Unreadable(format!("{why}; the compiler refuses it too")))?;
        derive(tokens.stream()).map(Arc::new).map_err(Unreadable)
    };
    let run = RUN.with(|run| run.borrow().clone());
    let Some(run) = run.filter(|_| run_reads(path, bytes)) else {
        return fresh().map_err(unread);
    };
    made_once(
        &run.from_tokens,
        &run.made,
        (TypeId::of::<T>(), path.to_owned()),
        fresh,
    )
    .map_err(unread)
}

/// What `read` gives for the file at `path` of `bytes`: kept in `memory`
/// where a run of [`memoised`] keeps what it reads, read anew otherwise.
fn remembered<T: Clone>(
    memory: &'static std::thread::LocalKey<Read<T>>,
    path: &str,
    bytes: &[u8],
    read: impl FnOnce() -> Result<T, Unreadable>,
) -> Result<T, Unreadable> {
    let kept = memory.with(|memory| {
        memory
            .borrow()
            .as_ref()
            .and_then(|kept| kept.get(path))
            .filter(|kept| *kept.bytes == *bytes)
            .map(|kept| kept.read.clone())
    });
    if let Some(found) = kept {
        return found;
    }
    #[cfg(test)]
    READINGS.with(|readings| {
        *readings
            .borrow_mut()
            .entry((path.to_owned(), std::any::type_name::<T>()))
            .or_default() += 1;
    });
    let found = read();
    // Kept where a run keeps what it reads, the first bytes read at a path
    // the ones kept; read anew otherwise.
    memory.with(|memory| {
        if let Some(kept) = memory.borrow_mut().as_mut() {
            kept.entry(path.to_owned()).or_insert_with(|| Kept {
                bytes: bytes.into(),
                read: found.clone(),
            });
        }
    });
    found
}

/// Whether the file at `path` has the extension `extension`, as written:
/// the index's paths are matched as Git's pathspecs match them, by case.
pub(crate) fn has_extension(path: &str, extension: &str) -> bool {
    std::path::Path::new(path)
        .extension()
        .is_some_and(|found| found == extension)
}

/// Whether `path` is a Rust file's: its extension is `rs`.
pub(crate) fn is_rust(path: &str) -> bool {
    has_extension(path, "rs")
}

/// Whether `token`, of a file's tokens read flat, is the punctuation
/// `character`.
pub(crate) fn is_punct(token: Option<&flat::Token<'_>>, character: char) -> bool {
    matches!(token, Some(flat::Token::Punct(punct)) if punct.as_char() == character)
}

/// Whether `token`, of proc-macro2's -- syn's, within a syntax tree -- is
/// the punctuation `character`.
pub(crate) fn is_punct_of(token: Option<&TokenTree>, character: char) -> bool {
    matches!(token, Some(TokenTree::Punct(punct)) if punct.as_char() == character)
}

/// Every file of `tree` under `places` that `reads` takes as Rust, read,
/// in the order of their paths: each a syntax tree, or a finding of `rule`
/// in `found` where it is no Rust the rule can read ([`read`]).
pub(crate) fn parsed<'t>(
    tree: &'t Tree,
    places: &'t [&'t str],
    reads: fn(&Tree, &str) -> bool,
    rule: &'static str,
    found: &mut Vec<Finding>,
) -> Vec<(&'t str, Rc<syn::File>)> {
    tree.under(places)
        .filter(|(path, _)| reads(tree, path))
        .filter_map(|(path, bytes)| match read(path, bytes, rule) {
            Ok(file) => Some((path, file)),
            Err(unread) => {
                found.push(unread);
                None
            }
        })
        .collect()
}

/// The file at `path`, read: its syntax tree, or the finding that it is no
/// Rust a rule can read -- which the compiler refuses too, or which nests
/// past what a rule reads -- so a rule fails closed rather than pass what
/// it could not read.
pub(crate) fn read(path: &str, bytes: &[u8], rule: &'static str) -> Result<Rc<syn::File>, Finding> {
    #[cfg(test)]
    held_to_its_word(rule, true);
    remembered(&PARSED, path, bytes, || {
        syntax_tree(path, bytes).map(Rc::new)
    })
    .map_err(|why| Finding {
        path: path.to_owned(),
        line: 0,
        column: 0,
        rule,
        message: format!("is no Rust the rule can read ({})", why.0),
    })
}

/// The file at `path` of `bytes` parsed as a file of Rust, from its tokens
/// as the run read them ([`taken`]), or why it is none a rule reads.
fn syntax_tree(path: &str, bytes: &[u8]) -> Result<syn::File, Unreadable> {
    let text = std::str::from_utf8(bytes).map_err(|why| Unreadable(why.to_string()))?;
    let refused = |why: String| Unreadable(format!("{why}; the compiler refuses it too"));
    // The tokens first, which proc-macro2 reads without recursing: how
    // deep the file goes is known before syn's parser, which recurses, is
    // given them -- from the file's tokens read flat, the run's where it
    // read them ahead.
    // The run's reading first, which keeps the tokens it lexed on this
    // thread for the parse to take; then the tokens, those or lexed anew.
    let (flat, tokens) = if run_reads(path, bytes) {
        let flat = flat_tokens(path, bytes);
        (flat, taken(path, bytes))
    } else {
        let tokens = taken(path, bytes);
        (flattened(path, bytes, tokens.clone()), tokens)
    };
    let tokens = tokens.map_err(|Unreadable(why)| refused(why))?;
    let flat = flat.map_err(|Unreadable(why)| refused(why))?;
    if let Some(past) = past_the_bounds(flat.stream()) {
        return Err(Unreadable(past.said()));
    }
    // A script's first line, `#!` but no inner attribute's `#![`, is
    // syn's to pass over from the text, as the compiler does; every other
    // file is parsed from the tokens already read.
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let parsed = if text.starts_with("#!") && !text.starts_with("#![") {
        syn::parse_file(text)
    } else {
        syn::parse2(tokens)
    };
    let mut file = parsed.map_err(|why| {
        let start = why.span().start();
        refused(format!(
            "line {}, column {}: {why}",
            start.line,
            start.column + 1
        ))
    })?;
    laid_out(&mut file.items, path.starts_with(ERROR_CRATE));
    Ok(file)
}

/// The crate whose own files name its macro of error types `crate::error`.
const ERROR_CRATE: &str = "crates/atomos-error/";

/// Each type a file declares inside `atomos_error::error!` -- the one way
/// an error's type is made (§5d rule 22) -- laid in `items` as the struct or
/// the enum it is, its `#[error(...)]`, `#[source]` and `#[from]` marks
/// with it, so that every rule reads it as it reads any other item: at
/// the top of a file, in a module, and in the body of a function, a
/// method or a trait's provided method. `own` is whether the file is
/// atomos-error's, which names the macro `crate::error`. A macro whose
/// tokens are no item stays as it is: the compiler refuses it.
fn laid_out(items: &mut [syn::Item], own: bool) {
    for item in items {
        lay_out(item, own);
    }
}

/// One item of [`laid_out`], and the items inside it.
fn lay_out(item: &mut syn::Item, own: bool) {
    match item {
        syn::Item::Macro(invocation) if declares_error(&invocation.mac.path, own) => {
            if let Ok(declared) = syn::parse2::<syn::Item>(invocation.mac.tokens.clone()) {
                let attributes = std::mem::take(&mut invocation.attrs);
                *item = attributed(declared, attributes);
            }
        }
        syn::Item::Mod(module) => {
            if let Some((_, items)) = &mut module.content {
                laid_out(items, own);
            }
        }
        syn::Item::Fn(function) => laid_out_in(&mut function.block, own),
        syn::Item::Impl(implementation) => {
            for inner in &mut implementation.items {
                if let syn::ImplItem::Fn(method) = inner {
                    laid_out_in(&mut method.block, own);
                }
            }
        }
        syn::Item::Trait(declaration) => {
            for inner in &mut declaration.items {
                if let syn::TraitItem::Fn(method) = inner
                    && let Some(block) = &mut method.default
                {
                    laid_out_in(block, own);
                }
            }
        }
        _ => {}
    }
}

/// The statements of `block`, each type declared in `atomos_error::error!`
/// among them laid out as [`laid_out`] lays one.
fn laid_out_in(block: &mut syn::Block, own: bool) {
    for statement in &mut block.stmts {
        match statement {
            syn::Stmt::Item(item) => lay_out(item, own),
            syn::Stmt::Macro(invocation) if declares_error(&invocation.mac.path, own) => {
                if let Ok(declared) = syn::parse2::<syn::Item>(invocation.mac.tokens.clone()) {
                    let attributes = std::mem::take(&mut invocation.attrs);
                    *statement = syn::Stmt::Item(attributed(declared, attributes));
                }
            }
            _ => {}
        }
    }
}

/// `declared`, the item a declaration of the error macro holds, with the
/// attributes written on the macro's invocation before its own -- a
/// `#[cfg(test)]` the item is compiled under among them. A struct and an
/// enum hold them; the macro declares nothing else.
fn attributed(mut declared: syn::Item, attributes: Vec<syn::Attribute>) -> syn::Item {
    let own = match &mut declared {
        syn::Item::Struct(declaration) => &mut declaration.attrs,
        syn::Item::Enum(declaration) => &mut declaration.attrs,
        _ => return declared,
    };
    own.splice(0..0, attributes);
    declared
}

/// Whether `path`, a macro's, names `atomos_error::error`, or
/// `crate::error` in atomos-error's own files.
fn declares_error(path: &syn::Path, own: bool) -> bool {
    let names: Vec<String> = path
        .segments
        .iter()
        .map(|segment| segment.ident.to_string())
        .collect();
    matches!(names.as_slice(), [first, last]
        if last == "error" && (first == "atomos_error" || (own && first == "crate")))
}

/// Where a file's tokens first go past what a rule reads, and which bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Past {
    /// Its line, from one.
    line: usize,
    /// Its column, from one.
    column: usize,
    /// Whether groups nest too deep there, rather than run too long.
    deep: bool,
}

impl Past {
    /// Where, and which bound, as the finding says it.
    fn said(self) -> String {
        let Self { line, column, deep } = self;
        if deep {
            format!("line {line}, column {column}: groups nested more than {DEEPEST} deep")
        } else {
            format!(
                "line {line}, column {column}: more than {LONGEST} tokens in a row with no `,` or `;`"
            )
        }
    }
}

/// A group of tokens being read for [`past_the_bounds`].
struct Open<'a> {
    /// Its tokens still to read.
    tokens: flat::Iter<'a>,
    /// How many in a row.
    run: usize,
    /// Whether the last was a `{..}` group.
    braced: bool,
    /// The tokens of an attribute begun and not yet counted: its `#`, and
    /// an inner one's `!`.
    attribute: usize,
}

/// Where `tokens` first nest deeper than [`DEEPEST`] or run longer than
/// [`LONGEST`]; none where they never do.
fn past_the_bounds(tokens: flat::Stream<'_>) -> Option<Past> {
    let mut open = vec![Open {
        tokens: tokens.into_iter(),
        run: 0,
        braced: false,
        attribute: 0,
    }];
    while let Some(group) = open.last_mut() {
        let Some(token) = group.tokens.next() else {
            open.pop();
            continue;
        };
        if group.braced && starts_anew(&token) {
            group.run = 0;
        }
        group.braced =
            matches!(&token, flat::Token::Group(inner) if inner.delimiter() == Delimiter::Brace);
        // An attribute -- its `#`, an inner one's `!` and its `[..]` --
        // counts nothing toward the run: syn reads attributes in a loop.
        let begun = group.attribute;
        match &token {
            flat::Token::Group(inner) if begun > 0 && inner.delimiter() == Delimiter::Bracket => {
                group.attribute = 0;
            }
            flat::Token::Punct(punct) if begun == 1 && punct.as_char() == '!' => {
                group.attribute = 2;
            }
            flat::Token::Punct(punct) if punct.as_char() == '#' => {
                group.run += begun;
                group.attribute = 1;
            }
            _ => {
                group.run += begun + 1;
                group.attribute = 0;
            }
        }
        // Where the token is, asked of the file's lines only where a bound
        // is passed: once a file, never a token at a time.
        let past = |deep| {
            let (line, column) = place(token.span());
            Past { line, column, deep }
        };
        if group.run > LONGEST {
            return Some(past(false));
        }
        match &token {
            flat::Token::Punct(punct) if matches!(punct.as_char(), ',' | ';') => {
                group.run = 0;
            }
            flat::Token::Group(inner) => {
                if open.len() >= DEEPEST {
                    return Some(past(true));
                }
                open.push(Open {
                    tokens: inner.stream().into_iter(),
                    run: 0,
                    braced: false,
                    attribute: 0,
                });
            }
            _ => {}
        }
    }
    None
}

/// Whether `token`, after a `{..}` group, starts an item, a statement or
/// an arm anew ([`LONGEST`]): an attribute's `#`, or a word but `else`,
/// `as` and `in`.
fn starts_anew(token: &flat::Token<'_>) -> bool {
    match token {
        flat::Token::Ident(word) => !["else", "as", "in"].iter().any(|going_on| word == going_on),
        flat::Token::Punct(punct) => punct.as_char() == '#',
        _ => false,
    }
}

/// The line and column, from one, where `span` starts: proc-macro2's
/// place of a token, or a token's of a file read flat.
pub(crate) fn place(span: impl Placed) -> (usize, usize) {
    let (line, column) = span.started();
    (line, column + 1)
}

/// Where a token starts: its line from one, and its column from zero.
pub(crate) trait Placed: Copy {
    /// Its line, from one, and column, from zero.
    fn started(&self) -> (usize, usize);
}

impl Placed for Span {
    fn started(&self) -> (usize, usize) {
        let start = self.start();
        (start.line, start.column)
    }
}

impl Placed for flat::Span {
    fn started(&self) -> (usize, usize) {
        let start = self.start();
        (start.line, start.column)
    }
}

/// Whether `attributes` make what they are on a test's: `#[test]`, or
/// `#[cfg(test)]` -- `test` anywhere in a `cfg`'s predicate but under a
/// `not`, which `cfg(not(test))` is the code outside the tests.
pub(crate) fn is_test(attributes: &[syn::Attribute]) -> bool {
    attributes
        .iter()
        .any(|attribute| is_test_meta(&attribute.meta))
}

/// Whether the item of an `impl`, `item`, is a test's ([`is_test`]).
pub(crate) fn is_test_impl_item(item: &syn::ImplItem) -> bool {
    let attributes: &[syn::Attribute] = match item {
        syn::ImplItem::Const(item) => &item.attrs,
        syn::ImplItem::Fn(item) => &item.attrs,
        syn::ImplItem::Type(item) => &item.attrs,
        syn::ImplItem::Macro(item) => &item.attrs,
        _ => &[],
    };
    is_test(attributes)
}

/// Whether the item of a `trait`, `item`, is a test's ([`is_test`]).
pub(crate) fn is_test_trait_item(item: &syn::TraitItem) -> bool {
    let attributes: &[syn::Attribute] = match item {
        syn::TraitItem::Const(item) => &item.attrs,
        syn::TraitItem::Fn(item) => &item.attrs,
        syn::TraitItem::Type(item) => &item.attrs,
        syn::TraitItem::Macro(item) => &item.attrs,
        _ => &[],
    };
    is_test(attributes)
}

/// Whether `attributes` make the function they are on a test: `#[test]`,
/// as [`is_test`] without the `cfg` a test module carries.
pub(crate) fn is_test_function(attributes: &[syn::Attribute]) -> bool {
    attributes
        .iter()
        .any(|attribute| is_test_function_meta(&attribute.meta))
}

/// Whether an attribute's `path` names a test: one whose last segment is
/// `test` -- `test`, `tokio::test`, `::core::prelude::v1::test`.
fn names_a_test(path: &syn::Path) -> bool {
    path.segments
        .last()
        .is_some_and(|segment| segment.ident == "test")
}

/// Whether the attribute `meta` makes what it is on a test function: a
/// path that names a test, alone or with its arguments in parentheses.
pub(crate) fn is_test_function_meta(meta: &syn::Meta) -> bool {
    match meta {
        syn::Meta::Path(path) => names_a_test(path),
        syn::Meta::List(list) => {
            names_a_test(&list.path) && matches!(list.delimiter, syn::MacroDelimiter::Paren(_))
        }
        syn::Meta::NameValue(_) => false,
    }
}

/// Whether the attribute `meta` is a `cfg` whose predicate holds only in a
/// test build.
fn is_test_condition_meta(meta: &syn::Meta) -> bool {
    matches!(meta, syn::Meta::List(list) if list.path.is_ident("cfg")
        && list
            .parse_args::<syn::Meta>()
            .is_ok_and(|predicate| holds_only_in_tests(&predicate)))
}

/// Whether the attribute `meta` makes what it is on test code: a test
/// function's, or a `cfg` whose predicate holds only in a test build.
fn is_test_meta(meta: &syn::Meta) -> bool {
    is_test_function_meta(meta) || is_test_condition_meta(meta)
}

/// The attribute whose tokens within its brackets are `body`, where they
/// are one of a path or a list -- what every caller asks about: a test's
/// path, a `cfg`'s list. A name and its value, `name = ...`, is neither,
/// and is not parsed: every line of a documentation comment is one,
/// `doc = "..."`, most of the attributes a file holds.
fn meta(body: &[flat::Token<'_>]) -> Option<syn::Meta> {
    if matches!(body, [_, flat::Token::Punct(equals), ..] if equals.as_char() == '=') {
        return None;
    }
    syn::parse2(flat::rebuilt(body.iter().copied())).ok()
}

/// Whether an attribute's tokens within its brackets, `body`, make what it
/// is on a test function ([`is_test`] of a rule that reads tokens, without
/// the `cfg`).
pub(crate) fn is_test_function_attribute(body: &[flat::Token<'_>]) -> bool {
    meta(body).is_some_and(|meta| is_test_function_meta(&meta))
}

/// Whether an attribute's tokens within its brackets, `body`, are a `cfg`
/// whose predicate holds only in a test build.
pub(crate) fn is_test_condition_attribute(body: &[flat::Token<'_>]) -> bool {
    meta(body).is_some_and(|meta| is_test_condition_meta(&meta))
}

/// The features an attribute's tokens within its brackets, `body`, require
/// of what it is on, where it is a `cfg`: each its predicate names as
/// `feature = "..."`, alone or among `all(...)`'s. `any(...)` and
/// `not(...)` require none, as no other attribute does.
pub(crate) fn required_features(body: &[flat::Token<'_>]) -> std::collections::BTreeSet<String> {
    let mut features = std::collections::BTreeSet::new();
    if let Some(syn::Meta::List(list)) = meta(body)
        && list.path.is_ident("cfg")
        && let Ok(predicate) = list.parse_args::<syn::Meta>()
    {
        conjoined(&predicate, &mut features);
    }
    features
}

/// The features `predicate` requires, added to `features`.
fn conjoined(predicate: &syn::Meta, features: &mut std::collections::BTreeSet<String>) {
    match predicate {
        syn::Meta::NameValue(pair) if pair.path.is_ident("feature") => {
            if let syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(name),
                ..
            }) = &pair.value
            {
                features.insert(name.value());
            }
        }
        syn::Meta::List(list) if list.path.is_ident("all") => {
            if let Ok(nested) = list.parse_args_with(
                syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
            ) {
                for each in &nested {
                    conjoined(each, features);
                }
            }
        }
        _ => {}
    }
}

/// Whether an attribute's tokens within its brackets, `body`, make what it
/// is on test code: [`is_test`] of a rule that reads tokens.
pub(crate) fn is_test_attribute(body: &[flat::Token<'_>]) -> bool {
    meta(body).is_some_and(|meta| is_test_meta(&meta))
}

/// Whether an attribute's tokens within its brackets, `body`, of
/// proc-macro2's -- a macro's tokens, within a syntax tree -- make what it
/// is on a test's ([`is_test_attribute`]).
pub(crate) fn is_test_attribute_of(body: TokenStream) -> bool {
    syn::parse2(body).is_ok_and(|meta| is_test_meta(&meta))
}

/// `name` as it is spelt, without a raw identifier's `r#`: `r#loop` is
/// `loop`.
pub(crate) fn unraw(name: &impl std::fmt::Display) -> String {
    let name = name.to_string();
    match name.strip_prefix("r#") {
        Some(word) => word.to_owned(),
        None => name,
    }
}

/// The value of `token`, of a file's tokens read flat, where it is a
/// string literal: `"x"`, `r#"x"#`.
pub(crate) fn string_value(token: &flat::Token<'_>) -> Option<String> {
    match token {
        flat::Token::Literal(literal) => literal.value().map(str::to_owned),
        _ => None,
    }
}

/// The value of `token`, of proc-macro2's -- syn's, within a syntax tree --
/// where it is a string literal: `"x"`, `r#"x"#`.
pub(crate) fn string_value_of(token: &TokenTree) -> Option<String> {
    syn::parse2::<syn::LitStr>(TokenStream::from(token.clone()))
        .ok()
        .map(|literal| literal.value())
}

/// Whether a `cfg`'s `predicate` holds only in a test build: `test`, and
/// `all(test, unix)`, but not `any(test, feature = "kms")`, which holds in
/// the product with the feature, nor `not(test)`.
pub(crate) fn holds_only_in_tests(predicate: &syn::Meta) -> bool {
    implied(predicate).0 == Some(true)
}

/// What a `cfg` predicate says of `test`: where it is true, and where it is
/// false -- `Some(true)` where that holds only in a test build, `Some(false)`
/// only outside one, `None` in both: `any(unix, test)` is code of the
/// product on unix, and `not(any(unix, not(test)))` code of tests alone.
fn implied(predicate: &syn::Meta) -> (Option<bool>, Option<bool>) {
    let syn::Meta::List(list) = predicate else {
        return if predicate.path().is_ident("test") && matches!(predicate, syn::Meta::Path(_)) {
            (Some(true), Some(false))
        } else {
            (None, None)
        };
    };
    let inner: Vec<(Option<bool>, Option<bool>)> = list
        .parse_args_with(syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated)
        .map_or_else(
            |_| Vec::new(),
            |nested| nested.iter().map(implied).collect(),
        );
    // Each of `all` is true where it is: one that says something says it;
    // it is false where one is, which says only what each says alike.
    let one = |said: Vec<Option<bool>>| said.into_iter().flatten().next();
    let alike = |said: Vec<Option<bool>>| {
        let first = *said.first()?;
        said.iter()
            .all(|each| *each == first)
            .then_some(first)
            .flatten()
    };
    let (true_, false_): (Vec<_>, Vec<_>) = inner.iter().copied().unzip();
    if list.path.is_ident("not") {
        return match inner.as_slice() {
            [(when_true, when_false)] => (*when_false, *when_true),
            _ => (None, None),
        };
    }
    if list.path.is_ident("all") {
        return (one(true_), alike(false_));
    }
    if list.path.is_ident("any") {
        return (alike(true_), one(false_));
    }
    (None, None)
}

/// Whether `path` is a crate's code outside its tests: a Rust file under
/// its `src/`, or its build script. Only the crate's own `tests/`,
/// `benches/` and `examples/` -- beside `src/`, as Cargo finds its test
/// targets -- hold the tests: a module under `src/tests/` is the crate's
/// code like any other, compiled into it, whatever its directory is named.
pub(crate) fn is_production(path: &str) -> bool {
    let within = within_crate(path);
    std::path::Path::new(path)
        .extension()
        .is_some_and(|extension| extension == "rs")
        && (within.starts_with("src/") || within == "build.rs")
}

/// Whether `bytes` hold `word` anywhere: a file's text looked through
/// before it is read, where only a file that names `word` can break a rule,
/// so that a file without a word every finding names is not lexed. Searched
/// as a run of bytes is, never a window at a time, and an empty `word` is
/// held by every text.
pub(crate) fn holds(bytes: &[u8], word: &[u8]) -> bool {
    memchr::memmem::find(bytes, word).is_some()
}

/// A test target of a crate, as Cargo finds it: its root file,
/// `<crate's directory>/tests/<name>.rs` ([`crate::domains::in_crate`]).
pub(crate) struct Target<'t> {
    /// Its root file.
    pub(crate) root: &'t str,
    /// The directory of its name beside its root, where its modules lie:
    /// `<crate's directory>/tests/<name>/`.
    pub(crate) directory: String,
    /// Its crate's `tests/common/`, which every target of the crate may
    /// take shared modules from.
    pub(crate) common: String,
}

/// The test targets of the crates under `places` whose root file holds
/// `word`, in the order of their paths.
pub(crate) fn targets_naming<'t>(
    tree: &'t Tree,
    places: &'t [&'t str],
    word: &[u8],
) -> Vec<Target<'t>> {
    tree.under(places)
        .filter_map(|(path, bytes)| {
            let krate = crate::domains::in_crate(path)?;
            let name = krate.within.strip_prefix("tests/")?.strip_suffix(".rs")?;
            (!name.contains('/') && holds(bytes, word)).then(|| Target {
                root: path,
                directory: format!("{}/tests/{name}/", krate.directory),
                common: format!("{}/tests/common/", krate.directory),
            })
        })
        .collect()
}

/// `path` from its crate's root: what follows the crate's directory,
/// `crates/<name>/` or `crates/<place>/<name>/` ([`crate::domains::in_crate`]),
/// or the whole path where it is no workspace crate's.
pub(crate) fn within_crate(path: &str) -> &str {
    crate::domains::in_crate(path).map_or(path, |krate| krate.within)
}

/// The last segment of `path`, by its name: a function's, a type's or a
/// macro's own name, whatever path it is written by.
pub(crate) fn last_name(path: &syn::Path) -> String {
    path.segments
        .last()
        .map_or_else(String::new, |segment| segment.ident.to_string())
}

#[cfg(test)]
mod tests {
    use std::rc::Rc;
    use std::sync::Arc;

    use super::{
        DEEPEST, Ending, LONGEST, Making, PARSES, Run, Running, derived, from_tokens, holds,
        is_production, is_rust, is_test, lexed, made_once, memoised, read, required_features,
    };
    use crate::{Scope, Set, Tree, check, flat, of, owners};

    /// Verifies: REQ-CI-42 (one reading shared by the threads of a run).
    /// Technique: state-transition over a derivation's states -- absent,
    /// being made by another thread, made, its maker unwound. Oracle:
    /// specification -- the first thread never waits for a derivation
    /// another thread is making, which may wait for a file the first
    /// thread is to parse; a made one is handed to every thread; one whose
    /// maker unwound is made by the next to ask.
    #[test]
    fn the_first_thread_never_waits_for_a_derivation_another_is_making() {
        let kept = std::sync::Mutex::new(std::collections::HashMap::new());
        let made = std::sync::Condvar::new();
        kept.lock().expect("held").insert(1, Making::Being);
        PARSES.with(|parses| parses.set(true));
        assert_eq!(made_once(&kept, &made, 1, || 7), 7);
        PARSES.with(|parses| parses.set(false));
        assert!(matches!(
            kept.lock().expect("held").get(&1),
            Some(Making::Being)
        ));
        assert_eq!(made_once(&kept, &made, 2, || 8), 8);
        assert_eq!(made_once(&kept, &made, 2, || 9), 8);
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            made_once(&kept, &made, 3, || -> u32 { panic!("the maker unwinds") })
        }));
        assert!(unwound.is_err());
        assert!(kept.lock().expect("held").get(&3).is_none());
        assert_eq!(made_once(&kept, &made, 3, || 10), 10);
        // Outside a run, the first thread's end of its parsing is its own.
        PARSES.with(|parses| parses.set(true));
        super::parsed_all();
        assert!(!PARSES.with(std::cell::Cell::get));
    }

    /// `run` within a run of the rules over `whole` on this thread, the
    /// first, which may lex and parse the files `ahead`, its reading let go
    /// as `ending` says.
    fn within<T>(
        whole: &Tree,
        ahead: &[(&str, &[u8])],
        ending: Ending,
        run: impl FnOnce() -> T,
    ) -> T {
        memoised(
            &Arc::new(Run::new(
                whole,
                ahead.iter().map(|&(path, bytes)| (path, bytes, true)),
            )),
            true,
            ending,
            run,
        )
    }

    /// Verifies: REQ-CI-668. Technique: partition over a `cfg`'s predicate
    /// -- a feature alone, among `all(...)`'s, under `any(...)` or
    /// `not(...)`, a value that is no string, an `all(...)` that does not
    /// parse, and an attribute that is no `cfg`. Oracle: specification (the
    /// Rust reference's conditional compilation: `all` requires each of
    /// its predicates, `any` and `not` none).
    #[test]
    fn a_condition_requires_the_features_its_predicate_holds_only_with() {
        let required = |body: &str| -> Vec<String> {
            let tokens = flat::Tokens::of(body, body.parse().unwrap_or_default()).expect("counted");
            let body: Vec<flat::Token<'_>> = tokens.stream().into_iter().collect();
            required_features(&body).into_iter().collect()
        };
        assert_eq!(required("cfg(feature = \"a\")"), ["a"]);
        assert_eq!(
            required("cfg(all(test, feature = \"a\", all(feature = \"b\")))"),
            ["a", "b"]
        );
        for body in [
            "cfg(any(feature = \"a\", feature = \"b\"))",
            "cfg(not(feature = \"a\"))",
            "cfg(feature = 1)",
            "cfg(all(feature = \"a\" feature = \"b\"))",
            "doc = \"feature\"",
            "cfg_attr(feature = \"a\", allow(dead_code))",
        ] {
            assert_eq!(required(body), Vec::<String>::new(), "{body}");
        }
    }

    /// Verifies: REQ-CI-42. Technique: boundary value analysis over where a
    /// word lies -- at the text's start, at its end, nowhere, longer than
    /// the text, and empty. Oracle: specification (a word is held where its
    /// bytes lie in a run; the empty word lies in every text, as
    /// `str::contains("")` holds).
    #[test]
    fn a_text_holds_a_word_wherever_its_bytes_lie_in_a_run() {
        for (text, word, held) in [
            (&b"unsafe fn f() {}"[..], &b"unsafe"[..], true),
            (b"fn f() { test }", b"test }", true),
            (b"fn f() {}", b"unsafe", false),
            (b"fn", b"fn f", false),
            (b"", b"", true),
            (b"fn", b"", true),
        ] {
            assert_eq!(holds(text, word), held, "{text:?} {word:?}");
        }
    }

    /// Verifies: REQ-CI-42 (the stage1clock block). Technique: partition
    /// over the three readings -- tokens, tokens derived, a syntax tree --
    /// the id they are for -- a rule's that says it reads Rust, one's that
    /// says it reads none, an id of no rule -- and the rule running, where
    /// one runs; outside a run and within one, where the file is kept.
    /// Oracle: each rule's own word ([`crate::Rule::reads`]) -- the
    /// conformance crate's tests fail a reading for a rule that says it
    /// reads no Rust, or while one runs, and pass the others.
    #[test]
    fn a_rule_that_says_it_reads_no_rust_fails_where_it_reads_some() {
        let said = |reads: crate::Reads| {
            crate::RULES
                .iter()
                .find(|rule| rule.reads == reads)
                .map_or("", |rule| rule.id)
        };
        let (rust, tokens, text) = (
            said(crate::Reads::Rust),
            said(crate::Reads::Tokens),
            said(crate::Reads::Text),
        );
        let file = b"fn f() {}\n";
        let readings = |rule: &'static str| -> [bool; 3] {
            [
                std::panic::catch_unwind(|| lexed("a.rs", file, rule).is_ok()),
                std::panic::catch_unwind(|| from_tokens("a.rs", file, rule, |_| Ok(())).is_ok()),
                std::panic::catch_unwind(|| read("a.rs", file, rule).is_ok()),
            ]
            .map(|read| read.unwrap_or(false))
        };
        let running = |reads: crate::Reads, rule: &'static str| {
            let _running = Running::rule(reads);
            readings(rule)
        };
        assert_eq!(readings(rust), [true; 3]);
        assert_eq!(readings("\u{a7}0"), [true; 3]);
        assert_eq!(readings(tokens), [true, true, false]);
        assert_eq!(readings(text), [false; 3]);
        assert_eq!(running(crate::Reads::Rust, "\u{a7}0"), [true; 3]);
        assert_eq!(
            running(crate::Reads::Tokens, "\u{a7}0"),
            [true, true, false]
        );
        assert_eq!(running(crate::Reads::Tokens, rust), [true, true, false]);
        assert_eq!(running(crate::Reads::Text, "\u{a7}0"), [false; 3]);
        assert_eq!(running(crate::Reads::Text, rust), [false; 3]);
        // Said again as before once the rule has run.
        assert_eq!(readings("\u{a7}0"), [true; 3]);
        // Kept from the reading a rule that reads Rust asked, or read
        // ahead: held all the same.
        within(&Tree::new(), &[("a.rs", file)], Ending::Freed, || {
            assert_eq!(readings(rust), [true; 3]);
            assert_eq!(readings(tokens), [true, true, false]);
            assert_eq!(readings(text), [false; 3]);
            assert_eq!(running(crate::Reads::Text, "\u{a7}0"), [false; 3]);
        });
    }

    /// Verifies: REQ-CI-42 (a rule reads every item a file declares).
    /// Technique: partition over the places a type is declared in
    /// `atomos_error::error!` -- a file's top, a module, a function, a
    /// method, a trait's provided method, a statement -- and over what is
    /// not one: another macro, `crate::error` outside atomos-error, tokens
    /// that are no item. Oracle: specification -- each declared type is the
    /// item it declares, its marks with it; anything else stays a macro.
    #[test]
    fn a_type_declared_in_the_error_macro_is_read_as_its_item() {
        let declared = "atomos_error::error! {\n    /// Why.\n    #[derive(Debug)]\n    pub enum E {\n        #[error(\"x\")]\n        A,\n    }\n}\n";
        let text = format!(
            "{declared}mod m {{ {declared} }}\nfn f() {{ {declared} }}\n\
             impl S {{ fn g() {{ {declared} }} }}\ntrait T {{ fn h() {{ {declared} }} fn i(); }}\n\
             mod n;\nfn j() {{ let _ = 1; }}\nother::error! {{ struct O; }}\n\
             crate::error! {{ struct C; }}\natomos_error::error! {{ 1 + }}\n\
             atomos_error::error! {{ fn k() {{}} }}\n\
             fn l() {{ atomos_error::error! {{ 1 + }} }}\nuse std::fmt;\n"
        );
        let file = read("crates/a/src/lib.rs", text.as_bytes(), "\u{a7}0").expect("Rust");
        let shown: Vec<String> = file
            .items
            .iter()
            .map(|item| match item {
                syn::Item::Enum(declared) => format!(
                    "enum {} {}",
                    declared.ident,
                    declared.variants[0].attrs[0].path().is_ident("error")
                ),
                syn::Item::Mod(module) => format!(
                    "mod {}",
                    module.content.as_ref().map_or(0, |(_, items)| {
                        items
                            .iter()
                            .filter(|item| matches!(item, syn::Item::Enum(_)))
                            .count()
                    })
                ),
                syn::Item::Fn(function) => format!(
                    "fn {}",
                    function
                        .block
                        .stmts
                        .iter()
                        .filter(|statement| matches!(
                            statement,
                            syn::Stmt::Item(syn::Item::Enum(_))
                        ))
                        .count()
                ),
                syn::Item::Impl(implementation) => format!(
                    "impl {}",
                    implementation.items.iter().any(|inner| matches!(
                        inner,
                        syn::ImplItem::Fn(method)
                            if matches!(method.block.stmts[0], syn::Stmt::Item(syn::Item::Enum(_)))
                    ))
                ),
                syn::Item::Trait(declaration) => format!(
                    "trait {}",
                    declaration.items.iter().any(|inner| matches!(
                        inner,
                        syn::TraitItem::Fn(method)
                            if method.default.as_ref().is_some_and(|block| matches!(
                                block.stmts[0],
                                syn::Stmt::Item(syn::Item::Enum(_))
                            ))
                    ))
                ),
                syn::Item::Macro(invocation) => {
                    format!("macro {}", invocation.mac.path.segments[0].ident)
                }
                _ => "other".to_owned(),
            })
            .collect();
        assert_eq!(
            shown,
            [
                "enum E true",
                "mod 1",
                "fn 1",
                "impl true",
                "trait true",
                "mod 0",
                "fn 0",
                "macro other",
                "macro crate",
                "macro atomos_error",
                "fn 0",
                "fn 0",
                "other"
            ]
        );
    }

    /// Verifies: REQ-CI-42. Technique: example, atomos-error's own
    /// invocation beside an item that is none. Oracle: specification --
    /// atomos-error names its own macro `crate::error`, and the attributes
    /// on an invocation, a `cfg` among them, are the item's, before its own.
    #[test]
    fn atomos_error_s_own_declaration_is_its_item_with_the_invocation_s_attributes() {
        let own = read(
            "crates/atomos-error/src/lib.rs",
            b"#[cfg(test)]\ncrate::error! { #[error(\"x\")] #[derive(Debug)] struct C; }\n\
              use c::D;\n",
            "\u{a7}0",
        )
        .expect("Rust");
        let paths: Vec<Vec<String>> = own
            .items
            .iter()
            .map(|item| match item {
                syn::Item::Struct(declared) => declared
                    .attrs
                    .iter()
                    .map(|attribute| attribute.path().segments[0].ident.to_string())
                    .collect(),
                _ => vec!["other".to_owned()],
            })
            .collect();
        assert_eq!(paths, [vec!["cfg", "error", "derive"], vec!["other"]]);
    }

    /// Verifies: REQ-CI-42. Technique: state transition (outside a run, in
    /// one, after it, after one that panicked). Oracle: invariant -- a file
    /// is read once within a run, by its path and its bytes, and a run keeps
    /// nothing after it ends.
    #[test]
    fn a_run_reads_each_file_once_and_keeps_nothing_after_it() {
        let file = b"fn f() {}\n";
        // Outside a run, each read is a reading of its own.
        let first = read("a.rs", file, "\u{a7}0").expect("Rust");
        let second = read("a.rs", file, "\u{a7}0").expect("Rust");
        assert!(!Rc::ptr_eq(&first, &second));
        within(&Tree::new(), &[("a.rs", file)], Ending::Freed, || {
            let first = read("a.rs", file, "\u{a7}0").expect("Rust");
            let again = read("a.rs", file, "\u{a7}1").expect("Rust");
            assert!(Rc::ptr_eq(&first, &again));
            // Other bytes at the path, or the bytes at another path, are
            // read anew.
            let changed = read("a.rs", b"fn g() {}\n", "\u{a7}0").expect("Rust");
            assert!(!Rc::ptr_eq(&first, &changed));
            let elsewhere = read("b.rs", file, "\u{a7}0").expect("Rust");
            assert!(!Rc::ptr_eq(&first, &elsewhere));
            // What could not be read is said for each rule that asks.
            let Err(unread) = read("c.rs", b"fn f( {", "\u{a7}0") else {
                panic!("no Rust")
            };
            let Err(again) = read("c.rs", b"fn f( {", "\u{a7}1") else {
                panic!("no Rust")
            };
            assert_eq!((unread.rule, again.rule), ("\u{a7}0", "\u{a7}1"));
            assert_eq!(unread.message, again.message);
            // The run's reading of the tokens, one for every rule; other
            // bytes at the path are read anew.
            let (_, tokens) = lexed("a.rs", file, "\u{a7}0").expect("Rust");
            let (_, kept) = lexed("a.rs", file, "\u{a7}1").expect("Rust");
            assert!(Arc::ptr_eq(&tokens, &kept));
            assert_eq!(kept.stream().to_string(), "fn f () { }");
            let (_, other) = lexed("a.rs", b"fn g() {}\n", "\u{a7}0").expect("Rust");
            assert_eq!(other.stream().to_string(), "fn g () { }");
            let unlexed = lexed("d.rs", &[0xff], "\u{a7}0").expect_err("no text");
            assert!(unlexed.message.starts_with("is no Rust the rule can read"));
        });
        // A run that panics keeps nothing either.
        let panicked = std::panic::catch_unwind(|| {
            within(&Tree::new(), &[], Ending::Freed, || {
                let _ = read("a.rs", file, "\u{a7}0");
                panic!("the run's own");
            })
        });
        assert!(panicked.is_err());
        let after = read("a.rs", file, "\u{a7}0").expect("Rust");
        let again = read("a.rs", file, "\u{a7}0").expect("Rust");
        assert!(!Rc::ptr_eq(&after, &again));
        // A run whose reading is left to the process keeps it within the
        // run alone too.
        let kept = within(
            &Tree::new(),
            &[("a.rs", file)],
            Ending::WithTheProcess,
            || {
                let first = read("a.rs", file, "\u{a7}0").expect("Rust");
                let again = read("a.rs", file, "\u{a7}1").expect("Rust");
                assert!(Rc::ptr_eq(&first, &again));
                first
            },
        );
        let after = read("a.rs", file, "\u{a7}0").expect("Rust");
        assert!(!Rc::ptr_eq(&kept, &after));
        let again = read("a.rs", file, "\u{a7}0").expect("Rust");
        assert!(!Rc::ptr_eq(&after, &again));
    }

    /// Verifies: REQ-CI-42 (roadmap M0.213). Technique: state transition
    /// (outside a run, in one over its whole tree, over another tree in
    /// it, after it). Oracle: invariant -- an index of the run's whole tree
    /// is derived once, however often it is asked for, and anew for any
    /// other tree and outside a run.
    #[test]
    fn an_index_of_the_run_s_whole_tree_is_derived_once() {
        let mut whole = Tree::new();
        whole.insert("crates/a/src/lib.rs", "fn f() {}\n");
        let part = whole.clone();
        let derivations = std::cell::Cell::new(0);
        let count = |tree: &Tree| {
            derivations.set(derivations.get() + 1);
            tree.len()
        };
        // Outside a run, each asking derives.
        let first = derived(&whole, count);
        let second = derived(&whole, count);
        assert!(!Arc::ptr_eq(&first, &second));
        assert_eq!(derivations.get(), 2);
        within(&whole, &[], Ending::Freed, || {
            let first = derived(&whole, count);
            let again = derived(&whole, count);
            assert!(Arc::ptr_eq(&first, &again));
            assert_eq!(derivations.get(), 3);
            // Another tree, though it holds the same, is derived anew, and
            // kept nowhere.
            let other = derived(&part, count);
            let other_again = derived(&part, count);
            assert!(!Arc::ptr_eq(&other, &other_again));
            assert_eq!((*other, derivations.get()), (1, 5));
            // An index of another type is one of its own.
            let named = derived(&whole, |tree: &Tree| tree.holds("crates/"));
            assert!(*named);
            assert!(Arc::ptr_eq(&first, &derived(&whole, count)));
            assert_eq!(derivations.get(), 5);
        });
        // After it, nothing is kept.
        let after = derived(&whole, count);
        assert!(!Arc::ptr_eq(&first, &after));
        assert_eq!(derivations.get(), 6);
    }

    /// Verifies: REQ-CI-42 (roadmap M0.213). Technique: state transition
    /// (outside a run, in one, after it) and partition (the same bytes,
    /// others at the path, another type, a file the lexer refuses, one the
    /// derivation refuses). Oracle: invariant -- what is derived from a
    /// file's tokens is derived once a run for the bytes first read at its
    /// path, anew outside a run, and a file that cannot be read is each
    /// rule's finding, said as the lexer's are.
    #[test]
    fn what_a_file_s_tokens_give_is_derived_once_a_run() {
        let derivations = std::cell::Cell::new(0);
        let count = |tokens: flat::Stream<'_>| {
            derivations.set(derivations.get() + 1);
            Ok::<usize, String>(tokens.into_iter().count())
        };
        let file = b"fn f() {}\n";
        let first = from_tokens("a.rs", file, "\u{a7}0", count).expect("Rust");
        let second = from_tokens("a.rs", file, "\u{a7}0", count).expect("Rust");
        assert!(!Arc::ptr_eq(&first, &second));
        assert_eq!((*first, derivations.get()), (4, 2));
        let ahead: [(&str, &[u8]); 3] = [("a.rs", file), ("b.rs", b"fn f( {"), ("c.rs", file)];
        within(&Tree::new(), &ahead, Ending::Freed, || {
            let first = from_tokens("a.rs", file, "\u{a7}0", count).expect("Rust");
            let again = from_tokens("a.rs", file, "\u{a7}1", count).expect("Rust");
            assert!(Arc::ptr_eq(&first, &again));
            assert_eq!(derivations.get(), 3);
            // Other bytes at the path are read anew and kept nowhere.
            let other = from_tokens("a.rs", b"fn g() {}\n", "\u{a7}0", count).expect("Rust");
            assert_eq!((*other, derivations.get()), (4, 4));
            assert!(Arc::ptr_eq(
                &first,
                &from_tokens("a.rs", file, "\u{a7}0", count).expect("Rust")
            ));
            // Another type is a derivation of its own.
            let named = from_tokens("a.rs", file, "\u{a7}0", |tokens: flat::Stream<'_>| {
                Ok(tokens.to_string())
            })
            .expect("Rust");
            assert_eq!(named.as_str(), "fn f () { }");
            // Refused by the lexer, or by the derivation: each rule's
            // finding, the refusal kept.
            for rule in ["\u{a7}0", "\u{a7}1"] {
                let unlexed = from_tokens("b.rs", b"fn f( {", rule, count).expect_err("refused");
                assert_eq!(
                    (unlexed.path.as_str(), unlexed.line, unlexed.rule),
                    ("b.rs", 0, rule)
                );
                assert!(
                    unlexed
                        .message
                        .starts_with("is no Rust the rule can read (line ")
                        && unlexed.message.ends_with("; the compiler refuses it too)"),
                    "{unlexed:?}"
                );
                let refused = from_tokens("c.rs", file, rule, |_| -> Result<u8, String> {
                    Err("too deep".to_owned())
                })
                .expect_err("refused");
                assert_eq!(
                    (refused.rule, refused.message.as_str()),
                    (rule, "is no Rust the rule can read (too deep)")
                );
            }
            assert_eq!(derivations.get(), 4);
        });
        let after = from_tokens("a.rs", file, "\u{a7}0", count).expect("Rust");
        assert!(!Arc::ptr_eq(&first, &after));
        assert_eq!(derivations.get(), 5);
    }

    /// Verifies: REQ-CI-42 (the oneparse block). Technique: state-based,
    /// by the test build's count of the readings. Oracle: invariant -- a
    /// file a run parses is lexed once, the syntax tree built from the
    /// tokens a rule that lexes it is handed, and a script's first line is
    /// passed over as the compiler passes over it.
    #[test]
    fn a_file_is_parsed_from_the_tokens_the_run_lexed() {
        let file = b"fn f() {}\n";
        let _ = super::readings();
        within(&Tree::new(), &[("a.rs", file)], Ending::Freed, || {
            let (_, tokens) = lexed("a.rs", file, "\u{a7}0").expect("Rust");
            let parsed = read("a.rs", file, "\u{a7}0").expect("Rust");
            assert_eq!(parsed.items.len(), 1);
            assert_eq!(tokens.stream().to_string(), "fn f () { }");
        });
        let kinds: Vec<(String, &str, usize)> = super::readings()
            .into_iter()
            .map(|((path, kind), count)| (path, kind.rsplit("::").next().unwrap_or(kind), count))
            .collect();
        assert_eq!(
            kinds,
            [
                ("a.rs".to_owned(), "File>", 1),
                ("a.rs".to_owned(), "Tokens", 1),
                ("a.rs".to_owned(), "TokenStream", 1)
            ]
        );
        let script = read("s.rs", b"#!/usr/bin/env run\nfn f() {}\n", "\u{a7}0").expect("a script");
        assert_eq!(script.shebang.as_deref(), Some("#!/usr/bin/env run"));
        let attribute =
            read("t.rs", b"#![forbid(unsafe_code)]\nfn f() {}\n", "\u{a7}0").expect("Rust");
        assert_eq!(
            (attribute.shebang.clone(), attribute.attrs.len()),
            (None, 1)
        );
    }

    fn attributes(source: &str) -> Vec<syn::Attribute> {
        syn::parse_str::<syn::ItemFn>(&format!("{source} fn f() {{}}"))
            .expect("a function")
            .attrs
    }

    #[test]
    fn code_is_known_as_a_test_s_by_its_attributes_but_under_a_not() {
        for test in [
            "#[test]",
            "#[cfg(test)]",
            "#[cfg(all(test, unix))]",
            "#[cfg(any(test, all(test, unix)))]",
            "#[cfg(not(not(test)))]",
            "#[cfg(all(unix, not(not(test))))]",
            "#[cfg(not(any(unix, not(test))))]",
            "#[cfg(not(any(not(test))))]",
        ] {
            assert!(is_test(&attributes(test)), "{test}");
        }
        for code in [
            "",
            "#[inline]",
            "#[cfg(unix)]",
            "#[cfg(not(test))]",
            "#[cfg(all(unix, not(test)))]",
            "#[cfg(any(unix, test))]",
            "#[cfg(any(test, not(test)))]",
            "#[cfg(not(any(unix, test)))]",
            "#[cfg(not(all(unix, test)))]",
            "#[cfg(not(unix))]",
            "#[cfg(not())]",
            "#[cfg(any())]",
            "#[cfg(doc)]",
            "#[cfg(target_os(linux))]",
            "#[cfg(any(\"test\"))]",
            "#[cfg(feature = \"test\")]",
            "#[cfg()]",
        ] {
            assert!(!is_test(&attributes(code)), "{code}");
        }
    }

    /// A function whose body nests `depth` groups, each after `prefix`
    /// `!`s, around one name.
    fn nested(depth: usize, prefix: usize) -> String {
        let open = format!("{}(", "!".repeat(prefix));
        format!(
            "fn f() -> bool {{ {}x{} }}\n",
            open.repeat(depth),
            ")".repeat(depth)
        )
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "each bound of the check's stack and the one past it, in one sequence of depths"
    )]
    fn a_file_at_every_bound_is_read_on_the_check_s_stack_and_past_one_is_refused() {
        // The file, the function's body and its parameters' group are
        // three; the rest are the body's parentheses, each after the most
        // `!`s a run holds but the group and the name.
        let deepest = nested(DEEPEST - 2, LONGEST - 1);
        let mut tree = Tree::new();
        // Its SPDX line and its `//!`, which §5d rule 5 asks for.
        let deepest = format!("// SPDX-License-Identifier: Apache-2.0\n\n//! Deep.\n\n{deepest}");
        tree.insert("crates/atomos-ci/src/deep.rs", deepest.as_bytes());
        // The gtk-rs macros' list, which R6.5 finds absent otherwise, the
        // macros' list, which rule 46 does, and the protocols' generated
        // code, which M22.74 does.
        tree.insert("ci/gtk-macros.tsv", "clone\tglib::clone!\n");
        // The text formats' readers, which the place rule finds absent
        // otherwise.
        tree.insert("ci/text-readers.tsv", "# No reader.\n");
        // The accuracy statement's list, which the rule finds absent
        // otherwise: it holds no crate.
        tree.insert("ci/accuracy.tsv", "# None.\n");
        // The oracle groups, which §5d rule 33 finds absent otherwise.
        tree.insert("ci/oracles.tsv", "");
        // The registry of generated files, which C-GENERATED-1 finds
        // absent otherwise.
        tree.insert(
            "ci/generated.tsv",
            "# kind: data\n# columns:\tpath\tgenerator\tinputs\twhy\n",
        );
        // A crate a secret passes through, which §6 secret causes finds
        // absent otherwise.
        tree.insert(
            "crates/atomos-secret/Cargo.toml",
            "[package]\nname = \"atomos-secret\"\n",
        );
        // An owner table of no rows, and the entries it generates, which
        // the rule of \u{a7}7a rule 17 finds absent otherwise.
        let none = owners::Table::default();
        tree.insert(owners::TABLE, "");
        tree.insert(owners::CLIPPY, owners::clippy_entries(&none));
        tree.insert(owners::DENY, owners::deny_entries(&none));
        // The long files', the temporary code's and the own binaries' lists
        // of exceptions, which their rules find absent otherwise, and a crate
        // root that declares the file, which the public surfaces' rule walks
        // from.
        tree.insert("ci/long-files.tsv", "");
        tree.insert("ci/temporary-code.tsv", "");
        tree.insert("ci/own-binaries.tsv", "");
        tree.insert(
            "crates/atomos-ci/src/lib.rs",
            "//! A crate.\n\n#![forbid(unsafe_code)]\n\nmod deep;\n",
        );
        tree.insert("ci/macros.tsv", "# none\n");
        tree.insert(
            "crates/atomos-wayland-protocols/src/generated/mod.rs",
            "//! Generated.\n",
        );
        // The names' lists, and a module of the configuration's blocks,
        // which \u{a7}5d rules 14 to 19 find absent otherwise.
        for list in [
            "ci/foreign-words.tsv",
            "ci/parser-names.tsv",
            "ci/cross-block-modules.tsv",
        ] {
            tree.insert(list, "# None.\n");
        }
        tree.insert("crates/atomos-config/src/schema/users.rs", "//! Users.\n");
        tree.insert(
            "crates/atomos-config/src/coherence/users.rs",
            "//! Users.\n",
        );
        // The places the rules of one place find absent otherwise: the
        // programs that write the journal on their standard error, the unit
        // module's baseline and its page, and the unit writers' exceptions,
        // each Rust file with the docs \u{a7}5d rules 5 and 13 ask of it.
        for program in ["dyndns", "keyring", "login"] {
            tree.insert(format!("crates/atomos-{program}/src/say.rs"), "//! Say.\n");
        }
        for (path, text) in crate::hardening::WRITTEN_AND_SAID
            .iter()
            .chain(&crate::hardening::EXCEPTIONS)
        {
            if is_rust(path) {
                let documented = text.replace("pub const", "/// A unit.\npub const");
                tree.insert(*path, format!("//! A module.\n\n{documented}"));
            } else {
                tree.insert(*path, *text);
            }
        }
        // The rules that read Rust: nothing is found in the file, which
        // each reads -- the rules of other places find those absent, and the
        // records' rule, which reads no Rust, says only that the records are
        // not in this tree.
        let found: Vec<_> = check(
            &[of(Set::Lint), of(Set::Unsafe)].concat(),
            &tree,
            Scope::Whole,
        )
        .into_iter()
        .filter(|finding| finding.path == "crates/atomos-ci/src/deep.rs")
        .collect();
        assert_eq!(found, [], "read, and nothing found in it");
        let finding = read("a.rs", nested(DEEPEST - 1, 1).as_bytes(), "\u{a7}0")
            .err()
            .expect("too deep");
        assert!(
            finding
                .message
                .contains(&format!("groups nested more than {DEEPEST} deep")),
            "{}",
            finding.message
        );
        let finding = read("b.rs", nested(1, LONGEST + 1).as_bytes(), "\u{a7}0")
            .err()
            .expect("too long");
        assert!(
            finding.message.contains(&format!(
                "more than {LONGEST} tokens in a row with no `,` or `;`"
            )),
            "{}",
            finding.message
        );
        // A separator starts a run anew.
        let separated = format!("const A: [u8; 2] = [{}];\n", "1, ".repeat(LONGEST * 2));
        assert!(read("c.rs", separated.as_bytes(), "\u{a7}0").is_ok());
        let finding = read("d.rs", b"fn f() { \"open }", "\u{a7}0")
            .err()
            .expect("no tokens");
        assert!(
            finding.message.ends_with("; the compiler refuses it too)"),
            "{}",
            finding.message
        );
        assert!(
            read("e.rs", "\u{feff}fn f() {}".as_bytes(), "\u{a7}0").is_ok(),
            "a byte order mark"
        );
    }

    #[test]
    fn items_each_start_a_run_and_what_recurses_on_runs_on() {
        // A module's documentation, a `//!` line each, and outer attributes
        // in a row: attributes, which count nothing toward a run.
        let documented = format!(
            "{}{}fn f() {{}}\n",
            "//! A line.\n".repeat(LONGEST),
            "#[doc = \"a\"]\n".repeat(LONGEST)
        );
        assert!(read("d.rs", documented.as_bytes(), "\u{a7}0").is_ok());
        // What the attributes stand between counts as ever: a minus after
        // each pair recurses in syn, and runs on; and so does a `#` that
        // begins no attribute.
        for running in [
            format!(
                "fn f() {{ let _ = {}0; }}",
                "- #[a] #![b] ".repeat(LONGEST + 1)
            ),
            format!("fn f() {{ m!({}); }}", "# x ".repeat(LONGEST)),
        ] {
            let finding = read("i.rs", running.as_bytes(), "\u{a7}0")
                .err()
                .expect("too long");
            assert!(
                finding
                    .message
                    .contains("tokens in a row with no `,` or `;`"),
                "{}",
                finding.message
            );
        }
        // More tokens than a run holds, none of them a separator: items,
        // each after an attribute or a word that ends the one before.
        let items = "/// An item.\npub fn f(&self) -> bool { true }\n".repeat(LONGEST / 4);
        assert!(read("a.rs", items.as_bytes(), "§0").is_ok());
        let arms = format!(
            "fn f() {{ match x {{ {} }} }}",
            "S {} => {} ".repeat(LONGEST)
        );
        assert!(read("b.rs", arms.as_bytes(), "§0").is_ok());
        // An else if chain, casts before assignments and a for loop's
        // patterns before in go on after a group, and are counted on; so
        // are a label and a group after one, which the bound does not tell
        // from what goes on.
        for going_on in [
            format!(
                "fn f() {{ if a {{}} {}}}",
                "else if a {} ".repeat(LONGEST / 4)
            ),
            format!("fn f() {{ x {}; }}", "= {} as T ".repeat(LONGEST / 4)),
            format!("fn f() {{ {}x {{}} }}", "for S {} in ".repeat(LONGEST / 4)),
            format!("fn f() {{ {} }}", "{} 'a: loop {} ".repeat(LONGEST / 4)),
        ] {
            let finding = read("c.rs", going_on.as_bytes(), "§0")
                .err()
                .expect("too long");
            assert!(
                finding
                    .message
                    .contains("tokens in a row with no `,` or `;`"),
                "{}",
                finding.message
            );
        }
    }

    #[test]
    fn production_code_is_a_crate_s_source_outside_its_tests() {
        assert!(is_production("crates/atomos-ci/src/plan.rs"));
        assert!(!is_production("crates/atomos-ci/tests/plan.rs"));
        assert!(!is_production("crates/atomos-ci/benches/plan.rs"));
        assert!(!is_production("crates/atomos-ci/examples/plan.rs"));
        // A module's directory named as a test target's is the crate's
        // code all the same.
        assert!(is_production("crates/atomos-ci/src/tests/plan.rs"));
        assert!(is_production("crates/atomos-ci/src/examples/plan.rs"));
        assert!(is_production("crates/atomos-ci/src/benches/plan.rs"));
        assert!(is_production("crates/atomos-ci/src/bin/tests.rs"));
        assert!(!is_production("crates/atomos-ci/tests/src/plan.rs"));
        assert!(!is_production("crates/atomos-ci/src"));
        assert!(!is_production("crates/atomos-ci/data/build.rs"));
        assert!(is_production("src/plan.rs"), "a crate at the root");
        assert!(!is_production("crates/atomos-ci/Cargo.toml"));
        assert!(is_production("crates/atomos-ci/build.rs"));
        assert!(!is_production("crates/atomos-ci/data/plan.txt"));
        // The same after the move, a crate's directory under its place.
        for directory in [
            "crates/tools/atomos-ci",
            "crates/desktop/libraries/atomos-kit",
            "crates/desktop/apps/clocks/atomos-clocks",
        ] {
            for (within, production) in [
                ("src/plan.rs", true),
                ("src/tests/plan.rs", true),
                ("build.rs", true),
                ("tests/plan.rs", false),
                ("tests/src/plan.rs", false),
                ("data/build.rs", false),
                ("Cargo.toml", false),
            ] {
                let path = format!("{directory}/{within}");
                assert_eq!(is_production(&path), production, "{path}");
            }
        }
    }

    #[test]
    fn a_file_that_is_no_rust_is_a_finding_at_its_place() {
        let finding = read("a.rs", b"fn (", "\u{a7}0").err().expect("no Rust");
        assert_eq!((finding.line, finding.column), (0, 0));
        assert!(
            finding
                .message
                .starts_with("is no Rust the rule can read (line 1, column 4"),
            "{}",
            finding.message
        );
        // Tokens the lexer reads, which are no Rust syntax: syn's answer.
        let finding = read("c.rs", b"fn f() -> {}", "\u{a7}0")
            .err()
            .expect("no item");
        assert!(
            finding
                .message
                .starts_with("is no Rust the rule can read (line 1, column ")
                && finding.message.ends_with("; the compiler refuses it too)"),
            "{}",
            finding.message
        );
        let finding = read("b.rs", &[0xff, 0xfe], "\u{a7}0")
            .err()
            .expect("no text");
        assert!(
            finding.message.contains("invalid utf-8"),
            "{}",
            finding.message
        );
        assert!(read("c.rs", b"fn f() {}", "\u{a7}0").is_ok());
    }
}
