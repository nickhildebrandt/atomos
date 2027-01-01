// SPDX-License-Identifier: Apache-2.0
//
// From jaq-core 3.1.2's `src/load/mod.rs` by Michael Faerber, under the MIT
// licence, whose notice is in this crate's ATTRIBUTION.md; adopted and
// changed for atomos as roadmap M24.46 records.

//! Follows `jaq-core`: `src/load/mod.rs`; no arena and no module files, every
//! `import` and `include` refused.
//!
//! Combined lexing and parsing for multiple modules.
//!
//! Modules are not read from files: every `include` and `import` of a module
//! or a data file is refused with [`Unsupported`].

pub(crate) mod lex;
pub(crate) mod parse;
mod prec_climb;

use lex::Token;
use parse::{Def, Term};

pub(crate) use lex::Lexer;
pub(crate) use parse::Parser;

/// How deep a filter may nest (C-DEPTH-1): blocks -- parentheses,
/// brackets, braces and a string's interpolations -- and the terms within
/// terms the parser reads, each `elif`, path part and operator of a chain
/// but `,` counting one, so that the tree a filter is parsed into is at
/// most twice as deep. jaq bounds no nesting, and its parser, compiler and
/// interpreter recurse once a level, so a filter nested deep enough ends
/// the process by its stack's overflow; jq refuses such a filter as its
/// parser's stack exhausted. 128 levels hold every filter written by hand
/// -- a chain of 128 pipes among them; a list of any length -- and the
/// fuzz target reads a filter at the bound on the fuzz targets' fixed
/// stack of 512 KiB in the instrumented build AFL runs, where 256 nested
/// parentheses overflowed it (the seed stage, 2026-12-29): half of that,
/// as C-DEPTH-1 asks of a reader whose recursion needs more inside its
/// bound (atomos's own bound, roadmap M24.46).
pub(crate) const MOST_DEPTH: usize = 128;

/// A module of definitions, with the file it was read from.
type DefsModule<S, P> = (File<S, P>, Module<Vec<Def<S>>>);

/// Combined lexer and parser for multiple modules.
pub(crate) struct Loader<S, P> {
    /// the prelude, the one module besides the main module: no other is read
    prelude: DefsModule<S, P>,
}

/// Contents `C` and path `P` of a (module) file.
///
/// This is useful for creating precise error messages.
#[derive(Debug, Clone, Default)]
pub(crate) struct File<C, P> {
    /// contents of the file
    pub(crate) code: C,
    /// path of the file
    pub(crate) path: P,
}

atomos_error::error! {
    /// What an `include` or `import` names that cannot be read: reading files is not supported.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Unsupported {
        /// A module, named by `include` or by `import` as a module.
        #[error("module loading not supported")]
        Module,
        /// A data file, named by `import` as a variable.
        #[error("file loading not supported")]
        File,
    }
}

/// Error occurring during loading of a single module.
#[derive(Debug)]
pub(crate) enum Error<S> {
    /// input/output errors, for example when trying to load a module, which is not supported
    Io(Vec<(S, Unsupported)>),
    /// lex   errors, for example when loading a module `($) (`
    Lex(Vec<lex::Error<S>>),
    /// parse errors, for example when loading a module `(+) *`
    Parse(Vec<parse::Error<S>>),
}

/// Module with a body `B`.
///
/// A module only includes, and only the prelude: no module is imported, nor
/// any data file, as nothing is read from files ([`Unsupported`]).
#[derive(Debug, Default)]
pub(crate) struct Module<B> {
    /// included modules
    ///
    /// Suppose that we have [`Modules`] `mods` and the current [`Module`] is `mods[id]`.
    /// Then for every `id_` in `mods[id].1.mods`, we have that
    /// the included module is stored in `mods[id_]` (`id_ < id`).
    pub(crate) mods: Vec<usize>,
    /// everything that comes after metadata and includes/imports
    pub(crate) body: B,
}

/// Tree of modules containing definitions, and a main module.
pub(crate) struct Modules<S, P> {
    /// the modules the main module depends on, the prelude first
    pub(crate) deps: Vec<DefsModule<S, P>>,
    /// the main module, whose body is the main filter
    pub(crate) main: (File<S, P>, Module<Term<S>>),
}

/// Errors occurring during loading of multiple modules.
///
/// For example, suppose that we have
/// a file `l.jq` that yields a lex error,
/// a file `p.jq` that yields a parse error, and
/// a file `i.jq` that includes a module.
/// If we then include all these files in our main program,
/// [`Errors`] will contain each file with a different [`Error`].
pub(crate) type Errors<S, P, E = Error<S>> = Vec<(File<S, P>, E)>;

impl<S: std::ops::Deref<Target = str>, B> parse::Module<S, B> {
    /// The module, which includes the prelude alone: every module and data
    /// file it includes or imports is refused, as nothing is read from
    /// files.
    fn refusing_imports(self) -> Result<Module<B>, Error<S>> {
        let refused: Vec<_> = self
            .deps
            .into_iter()
            .map(|(path, as_, _meta)| match as_ {
                Some(name) if name.starts_with('$') => (path, Unsupported::File),
                _ => (path, Unsupported::Module),
            })
            .collect();
        if refused.is_empty() {
            Ok(Module {
                // the prelude module is included implicitly in every module (except itself)
                mods: Vec::from([0]),
                body: self.body,
            })
        } else {
            Err(Error::Io(refused))
        }
    }
}

impl<'s, P: Default> Loader<&'s str, P> {
    /// Initialise the loader with prelude definitions.
    ///
    /// The prelude is a special module that is implicitly included by all other modules
    /// (including the main module).
    /// That means that all filters defined in the prelude can be called from any module.
    ///
    /// The prelude is normally initialised with filters like `map` or `true`.
    pub(crate) fn new(prelude: impl IntoIterator<Item = Def<&'s str>>) -> Self {
        let defs = [Def::new("!empty", Vec::new(), Term::empty())];

        let prelude = Module {
            body: defs.into_iter().chain(prelude).collect(),
            ..Module::default()
        };

        Self {
            prelude: (File::default(), prelude),
        }
    }
}

impl<'s, P> Loader<&'s str, P> {
    /// Load a set of modules, starting from a given file.
    ///
    /// Every module and data file that the file includes or imports is refused as
    /// [`Unsupported`].
    pub(crate) fn load(
        self,
        file: File<&'s str, P>,
    ) -> Result<Modules<&'s str, P>, Errors<&'s str, P>> {
        match parse_main(file.code).and_then(parse::Module::refusing_imports) {
            Ok(main) => Ok(Modules {
                // the first module is reserved for the prelude
                deps: Vec::from([self.prelude]),
                main: (file, main),
            }),
            Err(error) => Err(Vec::from([(file, error)])),
        }
    }
}

fn parse_main(code: &str) -> Result<parse::Module<&str, Term<&str>>, Error<&str>> {
    let tokens = lex::Lexer::new(code).lex().map_err(Error::Lex)?;
    let convert_error = |(expected, found)| (expected, Token::opt_as_str(found, code));
    parse::Parser::new(&tokens)
        .read(|p| p.module(Parser::term))
        .map_err(|errors| Error::Parse(errors.into_iter().map(convert_error).collect()))
}

/// Lex a string and read the resulting tokens, returning [`None`] if any error occurred.
///
/// For example, `read("[] | .[]", |p| p.term())` yields the term of `[] | .[]`.
pub(crate) fn read<'s, T: Default, F>(s: &'s str, f: F) -> Option<T>
where
    F: for<'t> FnOnce(&mut Parser<'s, 't>) -> parse::Parsed<'s, 't, T>,
{
    Parser::new(&Lexer::new(s).lex().ok()?).read(f).ok()
}

/// Return the span of a string slice `part` relative to a string slice `whole`.
///
/// The caller must ensure that `part` is fully contained inside `whole`.
pub(crate) fn span(whole: &str, part: &str) -> std::ops::Range<usize> {
    let start = part.as_ptr().addr() - whole.as_ptr().addr();
    start..start + part.len()
}
