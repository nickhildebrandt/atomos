// SPDX-License-Identifier: Apache-2.0

//! A Rust file read as the compiler reads it, and what every rule that
//! reads Rust asks of it: where a place is, and whether code is a test's.

use std::any::{Any, TypeId};
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use proc_macro2::{Delimiter, Span, TokenStream, TokenTree};

use crate::imports::Imports;
use crate::{Finding, Tree};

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

/// The file at `path`, read as its tokens -- its comments and the insides
/// of its literals gone, the bodies of its macros kept -- with its text; or
/// the finding that it is no Rust a rule can read, which the compiler
/// refuses too, so that a rule fails closed rather than pass what it could
/// not read. A byte-order mark is the lexer's to pass over, as the
/// compiler's does, so that every token's byte offset is one in the text.
pub(crate) fn lexed<'a>(
    path: &str,
    bytes: &'a [u8],
    rule: &'static str,
) -> Result<(&'a str, TokenStream), Finding> {
    #[cfg(test)]
    held_to_its_word(rule);
    let unread = |why: String| Finding {
        path: path.to_owned(),
        line: 0,
        column: 0,
        rule,
        message: format!("is no Rust the rule can read ({why}; the compiler refuses it too)"),
    };
    let tokens = tokens(path, bytes).map_err(|Unreadable(why)| unread(why))?;
    let text = std::str::from_utf8(bytes).map_err(|why| unread(why.to_string()))?;
    Ok((text, tokens))
}

/// The tokens of the file at `path`, read once in a run ([`memoised`]):
/// what [`lexed`] hands a rule, and what [`read`] parses.
fn tokens(path: &str, bytes: &[u8]) -> Result<TokenStream, Unreadable> {
    remembered(&LEXED, path, bytes, || {
        let text = std::str::from_utf8(bytes).map_err(|why| Unreadable(why.to_string()))?;
        text.parse().map_err(|why: proc_macro2::LexError| {
            let (line, column) = place(why.span());
            Unreadable(format!("line {line}, column {column}: {why}"))
        })
    })
}

/// What one run of the rules over a tree has read ([`memoised`]): each
/// file by its path, with the bytes it was read from and what reading them
/// gave.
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
    /// The files lexed in the run, each once ([`lexed`]).
    static LEXED: Read<TokenStream> = const { RefCell::new(None) };
    /// The files parsed in the run, each once ([`read`]).
    static PARSED: Read<Rc<syn::File>> = const { RefCell::new(None) };
    /// What the run derived once from the tree it reads whole
    /// ([`derived`]).
    static DERIVED: RefCell<Option<Derived>> = const { RefCell::new(None) };
    /// What the run derived from each file's tokens, once a file and kind
    /// ([`from_tokens`]).
    static FROM_TOKENS: RefCell<Option<FromTokens>> = const { RefCell::new(None) };
    /// The imports of each file the run parsed, laid once a file and
    /// module ([`imports`]).
    static IMPORTS: RefCell<Option<Laid>> = const { RefCell::new(None) };
}

/// The imports a run laid of each file ([`imports`]): by the file's path
/// and the module it was read as.
type Laid = HashMap<(String, Vec<String>), Rc<Imports>>;

/// What a run derived from each file's tokens ([`from_tokens`]): by the
/// kind derived and the file's path, with the bytes it was read from.
type FromTokens = HashMap<(TypeId, String), Kept<Rc<dyn Any>>>;

/// What a run has derived from the tree it reads whole ([`derived`]): the
/// tree, by its address alone -- never read through it -- and each index
/// by its type.
struct Derived {
    /// The tree the run reads whole: borrowed for the whole run, so that
    /// no other tree can stand at its address while the run lasts, and
    /// what it holds cannot change.
    whole: *const Tree,
    /// Each index derived from it, by its type.
    kept: HashMap<TypeId, Rc<dyn Any>>,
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

/// Fails a reading of a file's tokens or syntax tree ([`lexed`],
/// [`read`], [`from_tokens`]), read anew or kept from an earlier reading,
/// where a rule that says it reads no Rust ([`crate::Reads::Text`]) asks
/// it: the rule a run of the rules is running ([`Running`]), whatever id
/// the reading is for -- a shared helper reads under an id of its own --
/// or, outside a run, as a rule's own tests call it, the rule whose id
/// `rule` is. The conformance crate's tests hold each rule to its word so
/// in every test that reaches its reading, not over its cases alone; an id
/// of no rule (a test's own) is held to nothing outside a run.
#[cfg(test)]
fn held_to_its_word(rule: &'static str) {
    let running = RUNNING.with(std::cell::Cell::get);
    let said = crate::RULES
        .iter()
        .find(|each| each.id == rule)
        .map(|each| each.reads);
    assert!(
        running != Some(crate::Reads::Text) && said != Some(crate::Reads::Text),
        "a file's tokens or syntax tree read for {rule} while a rule that says it reads no \
         Rust asks it (the rule running: {running:?}; {rule}: {said:?})"
    );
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

/// `run`, every file a rule of it lexes or parses read once, however many
/// rules read it: the rules of one stage read the same files, and each
/// read them all anew (a third of a second for the parse alone, the CI
/// research measured, for every rule that reads every file). What is
/// read is kept by the file's path with its bytes, and handed only to a
/// rule that hands in the same bytes, compared whole -- so that a rule
/// that reads a text of its own making is never handed another's, and a
/// rule's part of the tree ([`crate::Scope`]) is handed the whole tree's
/// reading -- and it is let go when `run` ends, however it ends, as
/// `ending` says. What the rules derive from `whole`, the tree the run reads
/// whole, is derived once too ([`derived`]).
pub(crate) fn memoised<T>(whole: &Tree, ending: Ending, run: impl FnOnce() -> T) -> T {
    /// Lets the run's files go when dropped.
    struct Forget(Ending);
    impl Drop for Forget {
        fn drop(&mut self) {
            let lexed = LEXED.with(|read| read.borrow_mut().take());
            let parsed = PARSED.with(|read| read.borrow_mut().take());
            let derived = DERIVED.with(|derived| derived.borrow_mut().take());
            let from_tokens = FROM_TOKENS.with(|kept| kept.borrow_mut().take());
            let imports = IMPORTS.with(|kept| kept.borrow_mut().take());
            if self.0 == Ending::WithTheProcess {
                std::mem::forget((lexed, parsed, derived, from_tokens, imports));
            }
        }
    }
    LEXED.with(|read| *read.borrow_mut() = Some(HashMap::new()));
    PARSED.with(|read| *read.borrow_mut() = Some(HashMap::new()));
    FROM_TOKENS.with(|kept| *kept.borrow_mut() = Some(HashMap::new()));
    IMPORTS.with(|kept| *kept.borrow_mut() = Some(HashMap::new()));
    DERIVED.with(|derived| {
        *derived.borrow_mut() = Some(Derived {
            whole: std::ptr::from_ref(whole),
            kept: HashMap::new(),
        });
    });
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
/// derived once in a run of [`memoised`], where `tree` is the very tree the
/// run reads whole -- the one at its address, which the run borrows to its
/// end -- and anew for any other tree: a rule's part of it
/// ([`crate::Scope`]), a tree of a rule's own making, or outside a run.
/// One index a type: `derive` must say all of what `T` is of the tree.
pub(crate) fn derived<T: 'static>(tree: &Tree, derive: impl FnOnce(&Tree) -> T) -> Rc<T> {
    let kept = DERIVED.with(|derived| {
        derived
            .borrow()
            .as_ref()
            .filter(|derived| std::ptr::eq(derived.whole, tree))
            .map(|derived| {
                derived
                    .kept
                    .get(&TypeId::of::<T>())
                    .and_then(|kept| Rc::clone(kept).downcast::<T>().ok())
            })
    });
    match kept {
        // The run's whole tree, the index derived before.
        Some(Some(index)) => index,
        // The run's whole tree, the index not yet derived.
        Some(None) => {
            let index = Rc::new(derive(tree));
            let kept: Rc<T> = Rc::clone(&index);
            let kept: Rc<dyn Any> = kept;
            // Kept where the lookup found the run's whole tree, which the
            // run keeps to its end.
            DERIVED.with(|derived| {
                derived
                    .borrow_mut()
                    .as_mut()
                    .map(|derived| derived.kept.insert(TypeId::of::<T>(), kept))
            });
            index
        }
        None => Rc::new(derive(tree)),
    }
}

/// What `derive` makes of the tokens of the file at `path` of `bytes`
/// ([`lexed`]), a `T`, or why it cannot -- a group nested past what it
/// reads, said as [`Past`] says it: derived once in a run of [`memoised`]
/// for every rule that asks it of the same bytes, as a file is lexed once,
/// and anew outside a run; or the finding of `rule` that the file is no
/// Rust the rule can read, said as [`lexed`] says it. One derivation a
/// type: `derive` must say all of what `T` is of the tokens.
pub(crate) fn from_tokens<T: 'static>(
    path: &str,
    bytes: &[u8],
    rule: &'static str,
    derive: impl FnOnce(TokenStream) -> Result<T, String>,
) -> Result<Rc<T>, Finding> {
    #[cfg(test)]
    held_to_its_word(rule);
    let key = (TypeId::of::<T>(), path.to_owned());
    let kept = FROM_TOKENS.with(|kept| {
        kept.borrow()
            .as_ref()
            .and_then(|kept| kept.get(&key))
            .filter(|kept| *kept.bytes == *bytes)
            .map(|kept| kept.read.clone())
    });
    let found = match kept.map(|read| read.map(Rc::downcast::<T>)) {
        Some(Ok(Ok(derived))) => Ok(derived),
        Some(Err(unread)) => Err(unread),
        // Not derived yet in the run, or outside one.
        Some(Ok(Err(_))) | None => {
            let found = tokens(path, bytes)
                .map_err(|Unreadable(why)| {
                    Unreadable(format!("{why}; the compiler refuses it too"))
                })
                .and_then(|tokens| derive(tokens).map_err(Unreadable))
                .map(Rc::new);
            let read = found.clone().map(|derived| -> Rc<dyn Any> { derived });
            // The first bytes read at a path the ones kept, as [`remembered`]
            // keeps them.
            FROM_TOKENS.with(|kept| {
                if let Some(kept) = kept.borrow_mut().as_mut() {
                    kept.entry(key).or_insert_with(|| Kept {
                        bytes: bytes.into(),
                        read,
                    });
                }
            });
            found
        }
    };
    found.map_err(|Unreadable(why)| Finding {
        path: path.to_owned(),
        line: 0,
        column: 0,
        rule,
        message: format!("is no Rust the rule can read ({why})"),
    })
}

/// The imports of `file`, the file at `path` of `tree` read as a file of
/// `module`, as `lay` lays them: once in a run of [`memoised`], where
/// `tree` is the tree the run reads whole ([`derived`]) and `file` the
/// syntax tree the run read at `path` ([`read`]) -- the one at its
/// address, which the run keeps to its end -- so that each rule that
/// resolves the file's paths as that module's reads the one laying; anew
/// for any other tree or file, or outside a run.
pub(crate) fn imports(
    tree: &Tree,
    (path, module): (&str, &[String]),
    file: &syn::File,
    lay: impl FnOnce() -> Imports,
) -> Rc<Imports> {
    let whole = DERIVED.with(|derived| {
        derived
            .borrow()
            .as_ref()
            .is_some_and(|derived| std::ptr::eq(derived.whole, tree))
    });
    let read = whole
        && PARSED.with(|parsed| {
            parsed
                .borrow()
                .as_ref()
                .and_then(|parsed| parsed.get(path))
                .is_some_and(
                    |kept| matches!(&kept.read, Ok(read) if std::ptr::eq(Rc::as_ptr(read), file)),
                )
        });
    let key = (path.to_owned(), module.to_vec());
    let kept = IMPORTS.with(|kept| {
        kept.borrow()
            .as_ref()
            .filter(|_| read)
            .and_then(|kept| kept.get(&key))
            .cloned()
    });
    if let Some(kept) = kept {
        return kept;
    }
    let laid = Rc::new(lay());
    if read {
        IMPORTS.with(|kept| {
            kept.borrow_mut()
                .as_mut()
                .map(|kept| kept.insert(key, Rc::clone(&laid)))
        });
    }
    laid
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

/// Whether `token` is the punctuation `character`.
pub(crate) fn is_punct(token: Option<&TokenTree>, character: char) -> bool {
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
    held_to_its_word(rule);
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
/// as the run read them ([`tokens`]), or why it is none a rule reads.
fn syntax_tree(path: &str, bytes: &[u8]) -> Result<syn::File, Unreadable> {
    let text = std::str::from_utf8(bytes).map_err(|why| Unreadable(why.to_string()))?;
    let refused = |why: String| Unreadable(format!("{why}; the compiler refuses it too"));
    // The tokens first, which proc-macro2 reads without recursing: how
    // deep the file goes is known before syn's parser, which recurses, is
    // given them.
    let tokens = tokens(path, bytes).map_err(|Unreadable(why)| refused(why))?;
    if let Some(past) = past_the_bounds(tokens.clone()) {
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
    parsed.map_err(|why| {
        let start = why.span().start();
        refused(format!(
            "line {}, column {}: {why}",
            start.line,
            start.column + 1
        ))
    })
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
struct Open {
    /// Its tokens still to read.
    tokens: proc_macro2::token_stream::IntoIter,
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
fn past_the_bounds(tokens: proc_macro2::TokenStream) -> Option<Past> {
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
            matches!(&token, TokenTree::Group(inner) if inner.delimiter() == Delimiter::Brace);
        // An attribute -- its `#`, an inner one's `!` and its `[..]` --
        // counts nothing toward the run: syn reads attributes in a loop.
        let begun = group.attribute;
        match &token {
            TokenTree::Group(inner) if begun > 0 && inner.delimiter() == Delimiter::Bracket => {
                group.attribute = 0;
            }
            TokenTree::Punct(punct) if begun == 1 && punct.as_char() == '!' => {
                group.attribute = 2;
            }
            TokenTree::Punct(punct) if punct.as_char() == '#' => {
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
            TokenTree::Punct(punct) if matches!(punct.as_char(), ',' | ';') => {
                group.run = 0;
            }
            TokenTree::Group(inner) => {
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
fn starts_anew(token: &proc_macro2::TokenTree) -> bool {
    match token {
        proc_macro2::TokenTree::Ident(word) => {
            !["else", "as", "in"].iter().any(|going_on| word == going_on)
        }
        proc_macro2::TokenTree::Punct(punct) => punct.as_char() == '#',
        _ => false,
    }
}

/// The line and column, from one, where `span` starts.
pub(crate) fn place(span: Span) -> (usize, usize) {
    let start = span.start();
    (start.line, start.column + 1)
}

/// Whether `attributes` make what they are on a test's: `#[test]`, or
/// `#[cfg(test)]` -- `test` anywhere in a `cfg`'s predicate but under a
/// `not`, which `cfg(not(test))` is the code outside the tests.
pub(crate) fn is_test(attributes: &[syn::Attribute]) -> bool {
    attributes
        .iter()
        .any(|attribute| is_test_meta(&attribute.meta))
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
fn meta(body: &[TokenTree]) -> Option<syn::Meta> {
    if matches!(body, [_, TokenTree::Punct(equals), ..] if equals.as_char() == '=') {
        return None;
    }
    syn::parse2(body.iter().cloned().collect()).ok()
}

/// Whether an attribute's tokens within its brackets, `body`, make what it
/// is on a test function ([`is_test`] of a rule that reads tokens, without
/// the `cfg`).
pub(crate) fn is_test_function_attribute(body: &[TokenTree]) -> bool {
    meta(body).is_some_and(|meta| is_test_function_meta(&meta))
}

/// Whether an attribute's tokens within its brackets, `body`, are a `cfg`
/// whose predicate holds only in a test build.
pub(crate) fn is_test_condition_attribute(body: &[TokenTree]) -> bool {
    meta(body).is_some_and(|meta| is_test_condition_meta(&meta))
}

/// The features an attribute's tokens within its brackets, `body`, require
/// of what it is on, where it is a `cfg`: each its predicate names as
/// `feature = "..."`, alone or among `all(...)`'s. `any(...)` and
/// `not(...)` require none, as no other attribute does.
pub(crate) fn required_features(body: &[TokenTree]) -> std::collections::BTreeSet<String> {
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
pub(crate) fn is_test_attribute(body: &[TokenTree]) -> bool {
    meta(body).is_some_and(|meta| is_test_meta(&meta))
}

/// `name` as it is spelt, without a raw identifier's `r#`: `r#loop` is
/// `loop`.
pub(crate) fn unraw(name: &proc_macro2::Ident) -> String {
    let name = name.to_string();
    match name.strip_prefix("r#") {
        Some(word) => word.to_owned(),
        None => name,
    }
}

/// The value of `token`, where it is a string literal: `"x"`, `r#"x"#`.
pub(crate) fn string_value(token: &TokenTree) -> Option<String> {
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

#[cfg(test)]
mod tests {
    use std::rc::Rc;

    use super::{
        DEEPEST, Ending, LONGEST, Running, derived, from_tokens, holds, imports, is_production,
        is_rust, is_test, lexed, memoised, read, required_features,
    };
    use crate::{Scope, Set, Tree, check, of, owners};

    /// Verifies: REQ-CI-668. Technique: partition over a `cfg`'s predicate
    /// -- a feature alone, among `all(...)`'s, under `any(...)` or
    /// `not(...)`, a value that is no string, an `all(...)` that does not
    /// parse, and an attribute that is no `cfg`. Oracle: specification (the
    /// Rust reference's conditional compilation: `all` requires each of
    /// its predicates, `any` and `not` none).
    #[test]
    fn a_condition_requires_the_features_its_predicate_holds_only_with() {
        let required = |body: &str| -> Vec<String> {
            let tokens: proc_macro2::TokenStream = body.parse().unwrap_or_default();
            let body: Vec<proc_macro2::TokenTree> = tokens.into_iter().collect();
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
        let (rust, text) = (said(crate::Reads::Rust), said(crate::Reads::Text));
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
        assert_eq!(readings(text), [false; 3]);
        assert_eq!(running(crate::Reads::Rust, "\u{a7}0"), [true; 3]);
        assert_eq!(running(crate::Reads::Text, "\u{a7}0"), [false; 3]);
        assert_eq!(running(crate::Reads::Text, rust), [false; 3]);
        // Said again as before once the rule has run.
        assert_eq!(readings("\u{a7}0"), [true; 3]);
        // Kept from the reading a rule that reads Rust asked: held all the same.
        memoised(&Tree::new(), Ending::Freed, || {
            assert_eq!(readings(rust), [true; 3]);
            assert_eq!(readings(text), [false; 3]);
            assert_eq!(running(crate::Reads::Text, "\u{a7}0"), [false; 3]);
        });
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
        memoised(&Tree::new(), Ending::Freed, || {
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
            let (_, tokens) = lexed("a.rs", file, "\u{a7}0").expect("Rust");
            let (_, kept) = lexed("a.rs", file, "\u{a7}0").expect("Rust");
            assert_eq!(tokens.to_string(), kept.to_string());
            let unlexed = lexed("d.rs", &[0xff], "\u{a7}0").expect_err("no text");
            assert!(unlexed.message.starts_with("is no Rust the rule can read"));
        });
        // A run that panics keeps nothing either.
        let panicked = std::panic::catch_unwind(|| {
            memoised(&Tree::new(), Ending::Freed, || {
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
        let within = memoised(&Tree::new(), Ending::WithTheProcess, || {
            let first = read("a.rs", file, "\u{a7}0").expect("Rust");
            let again = read("a.rs", file, "\u{a7}1").expect("Rust");
            assert!(Rc::ptr_eq(&first, &again));
            first
        });
        let after = read("a.rs", file, "\u{a7}0").expect("Rust");
        assert!(!Rc::ptr_eq(&within, &after));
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
        assert!(!Rc::ptr_eq(&first, &second));
        assert_eq!(derivations.get(), 2);
        memoised(&whole, Ending::Freed, || {
            let first = derived(&whole, count);
            let again = derived(&whole, count);
            assert!(Rc::ptr_eq(&first, &again));
            assert_eq!(derivations.get(), 3);
            // Another tree, though it holds the same, is derived anew, and
            // kept nowhere.
            let other = derived(&part, count);
            let other_again = derived(&part, count);
            assert!(!Rc::ptr_eq(&other, &other_again));
            assert_eq!((*other, derivations.get()), (1, 5));
            // An index of another type is one of its own.
            let named = derived(&whole, |tree: &Tree| tree.holds("crates/"));
            assert!(*named);
            assert!(Rc::ptr_eq(&first, &derived(&whole, count)));
            assert_eq!(derivations.get(), 5);
        });
        // After it, nothing is kept.
        let after = derived(&whole, count);
        assert!(!Rc::ptr_eq(&first, &after));
        assert_eq!(derivations.get(), 6);
    }

    /// Verifies: REQ-CI-6169. Technique: state transition (outside a run,
    /// in one over its whole tree, over another tree or another reading of
    /// the file in it, the file as another module, after it). Oracle:
    /// invariant -- a file's imports are laid once in a run and module, for
    /// the run's own reading of it in its whole tree, and anew otherwise.
    #[test]
    fn a_file_s_imports_are_laid_once_in_a_run() {
        let path = "crates/a/src/lib.rs";
        let bytes = "use a::b as c;\nfn f() { c::D }\n";
        let mut whole = Tree::new();
        whole.insert(path, bytes);
        let part = whole.clone();
        let layings = std::cell::Cell::new(0);
        let module = ["m".to_owned()];
        let laid_as = |tree: &Tree, file: &syn::File, module: &[String]| {
            imports(tree, (path, module), file, || {
                layings.set(layings.get() + 1);
                crate::imports::Imports::of(file, module)
            })
        };
        let laid = |tree: &Tree, file: &syn::File| laid_as(tree, file, &[]);
        let file = read(path, bytes.as_bytes(), "\u{a7}0").expect("Rust");
        // Outside a run, each asking lays.
        assert!(!Rc::ptr_eq(
            &laid(&whole, file.as_ref()),
            &laid(&whole, file.as_ref())
        ));
        assert_eq!(layings.get(), 2);
        memoised(&whole, Ending::Freed, || {
            let file = read(path, bytes.as_bytes(), "\u{a7}0").expect("Rust");
            let first = laid(&whole, file.as_ref());
            assert!(Rc::ptr_eq(&first, &laid(&whole, file.as_ref())));
            assert_eq!(layings.get(), 3);
            // Another tree, or a reading of the file not the run's, is laid
            // anew.
            assert!(!Rc::ptr_eq(&first, &laid(&part, file.as_ref())));
            let other = syn::parse_file(bytes).expect("Rust");
            assert!(!Rc::ptr_eq(&first, &laid(&whole, &other)));
            assert_eq!(layings.get(), 5);
            // The file read as another module's is laid once as that one.
            let moved = laid_as(&whole, file.as_ref(), &module);
            assert!(Rc::ptr_eq(&moved, &laid_as(&whole, file.as_ref(), &module)));
            assert!(!Rc::ptr_eq(&first, &moved));
            assert_eq!(layings.get(), 6);
        });
        // After it, nothing is kept.
        let file = read(path, bytes.as_bytes(), "\u{a7}0").expect("Rust");
        assert!(!Rc::ptr_eq(
            &laid(&whole, file.as_ref()),
            &laid(&whole, file.as_ref())
        ));
        assert_eq!(layings.get(), 8);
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
        let count = |tokens: proc_macro2::TokenStream| {
            derivations.set(derivations.get() + 1);
            Ok::<usize, String>(tokens.into_iter().count())
        };
        let file = b"fn f() {}\n";
        let first = from_tokens("a.rs", file, "\u{a7}0", count).expect("Rust");
        let second = from_tokens("a.rs", file, "\u{a7}0", count).expect("Rust");
        assert!(!Rc::ptr_eq(&first, &second));
        assert_eq!((*first, derivations.get()), (4, 2));
        memoised(&Tree::new(), Ending::Freed, || {
            let first = from_tokens("a.rs", file, "\u{a7}0", count).expect("Rust");
            let again = from_tokens("a.rs", file, "\u{a7}1", count).expect("Rust");
            assert!(Rc::ptr_eq(&first, &again));
            assert_eq!(derivations.get(), 3);
            // Other bytes at the path are read anew and kept nowhere.
            let other = from_tokens("a.rs", b"fn g() {}\n", "\u{a7}0", count).expect("Rust");
            assert_eq!((*other, derivations.get()), (4, 4));
            assert!(Rc::ptr_eq(
                &first,
                &from_tokens("a.rs", file, "\u{a7}0", count).expect("Rust")
            ));
            // Another type is a derivation of its own.
            let named = from_tokens("a.rs", file, "\u{a7}0", |tokens| Ok(tokens.to_string()))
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
        assert!(!Rc::ptr_eq(&first, &after));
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
        memoised(&Tree::new(), Ending::Freed, || {
            let (_, tokens) = lexed("a.rs", file, "\u{a7}0").expect("Rust");
            let parsed = read("a.rs", file, "\u{a7}0").expect("Rust");
            assert_eq!(parsed.items.len(), 1);
            assert_eq!(tokens.to_string(), "fn f () { }");
        });
        let kinds: Vec<(String, &str, usize)> = super::readings()
            .into_iter()
            .map(|((path, kind), count)| (path, kind.rsplit("::").next().unwrap_or(kind), count))
            .collect();
        assert_eq!(
            kinds,
            [
                ("a.rs".to_owned(), "File>", 1),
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
