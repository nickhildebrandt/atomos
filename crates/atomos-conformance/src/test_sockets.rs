// SPDX-License-Identifier: Apache-2.0

//! §5d rule 31, a test's sockets: every Unix socket a test reaches by a
//! path lies below the path of the test kit's directory, whatever the depth
//! of the host's temporary directory and of the checkout.
//!
//! A socket's address holds 107 bytes. A directory a test makes itself --
//! `tempfile`'s, in the system's temporary directory or under
//! `CARGO_TARGET_TMPDIR` -- lies as deep as the host's temporary directory
//! or the checkout, and a socket below it is bound or not as the host
//! decides: seven of the release run's eight reds were such sockets
//! (archreview-r128 R128-2, 2026-12-29). The construction:
//! `atomos_testkit::shallow::directory` hands out a short link of the kit's
//! own to its directory, `/tmp/atomos-XXXXXX`, 18 bytes wherever the
//! directory lies, which the test, the code under test and every program
//! it starts reach a socket below. This rule holds every socket a test
//! reaches by a path to it.
//!
//! [`RULE`]: in the test code of every crate -- a file the compiler
//! compiles only into a test ([`TestCode`]), the test kits' libraries
//! ([`KITS`]), and in any other file an item `#[test]` or a test's `cfg`
//! makes a test's: a function, a module, an `impl`, a trait -- but a
//! crate's `tests/fixtures/` and `tests/golden/`, which are data, a
//! socket's path below a directory the code made itself, within one
//! function: an argument of a Unix socket's call -- `bind`, `bind_addr`,
//! `connect`, `connect_addr`, `from_pathname` or `new` of `UnixListener`,
//! `UnixStream`, `UnixDatagram`, `SocketAddr`, `SocketAddrUnix` or
//! `UnixAddr`; `bind_unix`, `connect_unix` or `sendto_unix` of any path; a
//! method `connect`, `connect_addr`, `send_to` or `send_to_addr` -- that
//! holds `tempfile`'s making of a directory (`tempdir`, `tempdir_in`,
//! `TempDir::new`, `new_in`, `with_prefix`, `with_prefix_in`, a
//! `Builder`'s `tempdir` and `tempdir_in`), the system's temporary
//! directory (`temp_dir`, `TMPDIR` as text), the build's
//! (`CARGO_TARGET_TMPDIR`, as a name or as text, `env!`'s or `var_os`'s),
//! where the test kit's directory lies (a method `place`), or a name the
//! function bound to an expression that holds one of these or another such
//! name, in the order of its statements -- by `let`, an assignment, `if
//! let` and `while let`, a `for` loop's pattern and a `match` arm's: `let
//! socket = made.path().join("s");` after `let made =
//! tempfile::tempdir()?`. A name bound anew to anything else is no longer
//! one. An expression holds what it is made of where a path is made of
//! it: a method called on it, `join` and `with_file_name` of it, `new` and
//! `from` of `Path`, `PathBuf`, `OsStr`, `OsString`, `String` and
//! `CString`, `canonicalize`, `absolute`, `var` and `var_os`, a macro's
//! arguments where they are expressions (`format!`), a closure's body, a
//! closure or function so bound when it is called; not a call of any other
//! function -- `File::open`, a kit's constructor --, a field of a value,
//! nor what `address` answers -- rule 40's way through the directory's
//! descriptor, `/proc/self/fd/N/<name>` --, a descriptor's number
//! (`as_raw_fd`, `as_fd`) or a file's content (`read`, `read_to_string`),
//! which are passed. A function nested in another reads on its own.
//!
//! A product's own directory and socket -- the CI's memory broker's, under
//! the runtime directory it is given -- are no test's, and passed.
//!
//! A file the rule cannot read is a finding (fail closed). What it cannot
//! see, said: a directory a helper of the test's own makes and returns, a
//! field that holds one, a value made of one by a call of any other
//! function, a path handed to the code under test or a kit's wrapper that
//! binds it there (`Bus::at`), a path a program the test starts is given,
//! a method `bind` of a type of its own, a macro whose arguments are no
//! expressions, and a documentation example. Review holds them, as rule 31
//! says.

use std::collections::BTreeSet;

use proc_macro2::{TokenStream, TokenTree};
use syn::parse::Parser as _;
use syn::spanned::Spanned as _;
use syn::visit::{self, Visit};

use crate::syntax::{self, is_rust, within_crate};
use crate::test_code::TestCode;
use crate::{Case, Class, Finding, Reach, Reads, Rule, Set, Tree};

/// The id of the rule (decision 0279).
const ID: &str = "C-SOCKETS-1";

/// The crates.
const PLACES: &[&str] = &["crates/"];

/// The places within a crate that hold data, not code it compiles (§5d
/// rule 32).
const DATA: &[&str] = &["tests/fixtures/", "tests/golden/"];

/// The test kits' libraries: test code, which no image ships, compiled as
/// a library.
const KITS: &[&str] = &[
    "crates/atomos-testkit/src/",
    "crates/atomos-desktop-testkit/src/",
];

/// The functions of a Unix socket's type whose arguments name its place,
/// after one of [`SOCKET_TYPES`].
const REACHING: &[&str] = &[
    "bind",
    "bind_addr",
    "connect",
    "connect_addr",
    "from_pathname",
    "new",
];

/// The types of a Unix socket and its address, by the last name of their
/// path.
const SOCKET_TYPES: &[&str] = &[
    "UnixListener",
    "UnixStream",
    "UnixDatagram",
    "SocketAddr",
    "SocketAddrUnix",
    "UnixAddr",
];

/// The free functions that reach a Unix socket by its path, under any
/// path (`rustix::net`'s).
const REACHING_FREE: &[&str] = &["bind_unix", "connect_unix", "sendto_unix"];

/// The methods of a Unix socket whose arguments name a socket's place.
const REACHING_METHODS: &[&str] = &["connect", "connect_addr", "send_to", "send_to_addr"];

/// `tempfile`'s functions that make a directory, by the last name of their
/// path.
const MAKING: &[&str] = &["tempdir", "tempdir_in", "with_prefix", "with_prefix_in"];

/// `TempDir`'s functions that make one, after `TempDir::`.
const TEMP_DIR_MAKING: &[&str] = &["new", "new_in", "with_prefix", "with_prefix_in"];

/// The functions that name the system's temporary directory.
const TEMPORARY: &str = "temp_dir";

/// The variable that names the build's temporary directory.
const BUILD_TEMPORARY: &str = "CARGO_TARGET_TMPDIR";

/// The methods and functions through which a socket is reached by its
/// directory's descriptor -- `Directory::address`, a descriptor's number
/// for `/proc/self/fd/N` -- or a file's content is read: what they answer
/// is no directory's path, whatever they are handed.
const DESCRIPTOR: &[&str] = &["address", "as_raw_fd", "as_fd", "read_to_string", "read"];

/// The method of the test kit's directory that answers where it lies, as
/// deep as the temporary directory.
const PLACE: &str = "place";

/// The variables that name a temporary directory, read as text.
const TEMPORARY_VARIABLES: &[&str] = &["CARGO_TARGET_TMPDIR", "TMPDIR"];

/// The functions whose answer is a path made of their arguments, under
/// any path.
const PATH_CALLS: &[&str] = &["canonicalize", "absolute", "var", "var_os"];

/// The types whose `new` and `from` make a path of their argument.
const PATH_TYPES: &[&str] = &["Path", "PathBuf", "OsStr", "OsString", "String", "CString"];

/// The functions of [`PATH_TYPES`] that make one.
const PATH_MAKING: &[&str] = &["new", "from"];

/// The methods whose answer is a path made of their arguments as well as
/// of what they are called on.
const PATH_METHODS: &[&str] = &["join", "with_file_name"];

/// Words one of which a file the rule finds anything in holds.
const WORDS: &[&[u8]] = &[b"tempdir", b"TempDir", b"temp_dir", b"TMPDIR", b".place()"];

/// What a finding says.
const FOUND: &str = "a Unix socket reached by a path below a directory the code made itself, \
                     which lies as deep as the host's temporary directory or the checkout and \
                     leaves the socket's address too long where it is deep: make the directory \
                     by atomos_testkit::shallow::directory and reach the socket below its path";

/// A place in a file, and what is wrong there.
type Place = (usize, usize, String);

/// The segments of `path`, as text, the last one last.
fn names(path: &syn::Path) -> Vec<String> {
    path.segments
        .iter()
        .map(|segment| segment.ident.to_string())
        .collect()
}

/// Whether a call of the function `names` makes a directory, or names the
/// system's temporary directory.
fn makes(names: &[String]) -> bool {
    let last = names.last().map_or("", String::as_str);
    let before = names
        .len()
        .checked_sub(2)
        .and_then(|at| names.get(at))
        .map_or("", String::as_str);
    MAKING.contains(&last)
        || last == TEMPORARY
        || (before == "TempDir" && TEMP_DIR_MAKING.contains(&last))
}

/// Whether an expression holds a directory the code made, or a name bound
/// to one: what [`Reader::holds_made`] asks.
struct Made<'a> {
    bound: &'a BTreeSet<String>,
    found: bool,
}

impl<'ast> Visit<'ast> for Made<'_> {
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        // A call of no path -- a closure's result called -- is not followed.
        if let syn::Expr::Path(function) = &*call.func {
            let names = names(&function.path);
            let last = names.last().map_or("", String::as_str);
            let owner = names
                .len()
                .checked_sub(2)
                .and_then(|at| names.get(at))
                .map_or("", String::as_str);
            self.found |= makes(&names);
            // A closure or function a `let` bound to one, called.
            self.visit_expr_path(function);
            if PATH_CALLS.contains(&last)
                || (PATH_TYPES.contains(&owner) && PATH_MAKING.contains(&last))
            {
                for argument in &call.args {
                    self.visit_expr(argument);
                }
            }
        }
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        let method = call.method.to_string();
        if DESCRIPTOR.contains(&method.as_str()) {
            return;
        }
        self.found |= method == "tempdir" || method == "tempdir_in" || method == PLACE;
        self.visit_expr(&call.receiver);
        if PATH_METHODS.contains(&method.as_str()) {
            for argument in &call.args {
                self.visit_expr(argument);
            }
        }
    }

    fn visit_expr_field(&mut self, _field: &'ast syn::ExprField) {
        // A field of a value: not followed (the rule's doc).
    }

    fn visit_expr_path(&mut self, path: &'ast syn::ExprPath) {
        if path.qself.is_none()
            && let Some(name) = path.path.get_ident()
        {
            self.found |= self.bound.contains(&name.to_string());
        }
        visit::visit_expr_path(self, path);
    }

    fn visit_lit_str(&mut self, text: &'ast syn::LitStr) {
        self.found |= TEMPORARY_VARIABLES.contains(&text.value().as_str());
    }

    fn visit_macro(&mut self, invoked: &'ast syn::Macro) {
        self.found |= mentions(invoked.tokens.clone(), BUILD_TEMPORARY);
        if let Ok(expressions) = expressions(invoked.tokens.clone()) {
            for expression in &expressions {
                self.visit_expr(expression);
            }
        }
    }
}

/// Whether `tokens` hold, at any depth, `word` -- a name or text.
fn mentions(tokens: TokenStream, word: &str) -> bool {
    tokens.into_iter().any(|tree| match tree {
        TokenTree::Group(group) => mentions(group.stream(), word),
        TokenTree::Literal(literal) => literal.to_string().contains(word),
        TokenTree::Ident(ident) => ident == word,
        TokenTree::Punct(_) => false,
    })
}

/// A macro's tokens read as expressions separated by commas, where they
/// are.
fn expressions(
    tokens: TokenStream,
) -> Result<syn::punctuated::Punctuated<syn::Expr, syn::Token![,]>, syn::Error> {
    syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated.parse2(tokens)
}

/// The names a pattern binds.
struct Bound {
    names: Vec<String>,
}

impl<'ast> Visit<'ast> for Bound {
    fn visit_pat_ident(&mut self, pattern: &'ast syn::PatIdent) {
        self.names.push(pattern.ident.to_string());
        visit::visit_pat_ident(self, pattern);
    }
}

/// The reader of a Rust file: every socket reached below a directory the
/// code made, function by function.
struct Reader {
    /// Whether the whole file is test code.
    whole: bool,
    /// How many items around the place being read are a test's.
    testing: usize,
    /// The names the function being read bound to a directory it made.
    bound: BTreeSet<String>,
    places: Vec<Place>,
}

impl Reader {
    /// Whether `expression` holds a directory the code made, or a name
    /// bound to one.
    fn holds_made(&self, expression: &syn::Expr) -> bool {
        let mut made = Made {
            bound: &self.bound,
            found: false,
        };
        made.visit_expr(expression);
        made.found
    }

    /// A call of a Unix socket at `at` with `arguments`: a finding where
    /// it reaches a socket below a directory the code made.
    fn reached<'a>(
        &mut self,
        at: proc_macro2::Span,
        mut arguments: impl Iterator<Item = &'a syn::Expr>,
    ) {
        if (self.whole || self.testing > 0) && arguments.any(|argument| self.holds_made(argument)) {
            let (line, column) = syntax::place(at);
            self.places.push((line, column, FOUND.to_owned()));
        }
    }

    /// The names `pattern` binds, bound to a directory the code made where
    /// `made`, and no longer to one where not.
    fn bind(&mut self, pattern: &syn::Pat, made: bool) {
        let mut bound = Bound { names: Vec::new() };
        bound.visit_pat(pattern);
        for name in bound.names {
            if made {
                self.bound.insert(name);
            } else {
                self.bound.remove(&name);
            }
        }
    }

    /// A function's body, read with names of its own, `attributes` its.
    fn function(&mut self, attributes: &[syn::Attribute], body: &syn::Block) {
        let outer = std::mem::take(&mut self.bound);
        self.marked(attributes, |reader| reader.visit_block(body));
        self.bound = outer;
    }

    /// `visit` run with `attributes` read: a test's marks what it visits.
    fn marked(&mut self, attributes: &[syn::Attribute], visit: impl FnOnce(&mut Self)) {
        let test = usize::from(syntax::is_test(attributes));
        self.testing += test;
        visit(self);
        self.testing -= test;
    }
}

impl<'ast> Visit<'ast> for Reader {
    fn visit_item_fn(&mut self, function: &'ast syn::ItemFn) {
        self.function(&function.attrs, &function.block);
    }

    fn visit_impl_item_fn(&mut self, function: &'ast syn::ImplItemFn) {
        self.function(&function.attrs, &function.block);
    }

    fn visit_trait_item_fn(&mut self, function: &'ast syn::TraitItemFn) {
        if let Some(body) = &function.default {
            self.function(&function.attrs, body);
        }
    }

    fn visit_item_mod(&mut self, module: &'ast syn::ItemMod) {
        self.marked(&module.attrs, |reader| {
            visit::visit_item_mod(reader, module);
        });
    }

    fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
        self.marked(&item.attrs, |reader| {
            visit::visit_item_impl(reader, item);
        });
    }

    fn visit_item_trait(&mut self, item: &'ast syn::ItemTrait) {
        self.marked(&item.attrs, |reader| {
            visit::visit_item_trait(reader, item);
        });
    }

    fn visit_local(&mut self, local: &'ast syn::Local) {
        let made = local.init.as_ref().is_some_and(|init| {
            self.visit_expr(&init.expr);
            if let Some((_, otherwise)) = &init.diverge {
                self.visit_expr(otherwise);
            }
            self.holds_made(&init.expr)
        });
        self.bind(&local.pat, made);
    }

    fn visit_expr_assign(&mut self, assigned: &'ast syn::ExprAssign) {
        self.visit_expr(&assigned.right);
        self.visit_expr(&assigned.left);
        if let syn::Expr::Path(name) = &*assigned.left
            && let Some(name) = name.path.get_ident()
        {
            if self.holds_made(&assigned.right) {
                self.bound.insert(name.to_string());
            } else {
                self.bound.remove(&name.to_string());
            }
        }
    }

    fn visit_expr_let(&mut self, tested: &'ast syn::ExprLet) {
        self.visit_expr(&tested.expr);
        let made = self.holds_made(&tested.expr);
        self.bind(&tested.pat, made);
    }

    fn visit_expr_for_loop(&mut self, looped: &'ast syn::ExprForLoop) {
        self.visit_expr(&looped.expr);
        let made = self.holds_made(&looped.expr);
        self.bind(&looped.pat, made);
        self.visit_block(&looped.body);
    }

    fn visit_expr_match(&mut self, matched: &'ast syn::ExprMatch) {
        self.visit_expr(&matched.expr);
        let made = self.holds_made(&matched.expr);
        for arm in &matched.arms {
            self.bind(&arm.pat, made);
            self.visit_arm(arm);
        }
    }

    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let syn::Expr::Path(function) = &*call.func {
            let names = names(&function.path);
            let last = names.last().map_or("", String::as_str);
            let owner = names
                .len()
                .checked_sub(2)
                .and_then(|at| names.get(at))
                .map_or("", String::as_str);
            if (SOCKET_TYPES.contains(&owner) && REACHING.contains(&last))
                || REACHING_FREE.contains(&last)
            {
                self.reached(function.path.span(), call.args.iter());
            }
        }
        visit::visit_expr_call(self, call);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        if REACHING_METHODS.contains(&call.method.to_string().as_str()) {
            self.reached(call.method.span(), call.args.iter());
        }
        visit::visit_expr_method_call(self, call);
    }

    fn visit_macro(&mut self, invoked: &'ast syn::Macro) {
        if let Ok(expressions) = expressions(invoked.tokens.clone()) {
            for expression in &expressions {
                self.visit_expr(expression);
            }
        }
    }
}

/// Every socket reached below a directory the code made in the crates'
/// test code.
fn check(tree: &Tree) -> Vec<Finding> {
    let code = TestCode::of(tree);
    let mut findings = Vec::new();
    for (path, bytes) in tree.under(PLACES) {
        let within = within_crate(path);
        if !is_rust(path)
            || DATA.iter().any(|data| within.starts_with(data))
            || !WORDS.iter().any(|word| syntax::holds(bytes, word))
        {
            continue;
        }
        let file = match syntax::read(path, bytes, ID) {
            Ok(file) => file,
            Err(unread) => {
                findings.push(unread);
                continue;
            }
        };
        let whole = code.is_test_code(path) || KITS.iter().any(|kit| path.starts_with(kit));
        if !whole && !syntax::holds(bytes, b"test") {
            continue;
        }
        let mut reader = Reader {
            whole,
            testing: 0,
            bound: BTreeSet::new(),
            places: Vec::new(),
        };
        reader.visit_file(&file);
        findings.extend(
            reader
                .places
                .into_iter()
                .map(|(line, column, message)| Finding {
                    path: path.to_owned(),
                    line,
                    column,
                    rule: ID,
                    message,
                }),
        );
    }
    findings
}

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    paragraph: "\u{a7}5d rule 31",
    holds: "a Unix socket a test reaches by a path lies below the path of \
            atomos_testkit::shallow::directory, never below a directory the code made itself",
    // A construction (decision 0279): the kit's directory is reached by its
    // link in /tmp, 18 bytes, wherever it lies, and no socket of a test is
    // reached by a path past it.
    class: Class::Construction(&[crate::Construction::Item(
        "atomos_testkit::shallow::directory",
    )]),
    spellings: &[
        crate::Spelling {
            text: "new",
            unreached: Some(
                "a function of tempfile, a crate the tests depend on, read in the syntax tree before any type resolves: a test may make its own directory, so no owners row refuses it",
            ),
        },
        crate::Spelling {
            text: "place",
            unreached: Some(crate::classes::OWN_ITEM),
        },
        crate::Spelling {
            text: "temp_dir",
            unreached: Some(crate::classes::SYNTAX),
        },
        crate::Spelling {
            text: "tempdir",
            unreached: Some(
                "a function of tempfile, a crate the tests depend on, read in the syntax tree before any type resolves: a test may make its own directory, so no owners row refuses it",
            ),
        },
        crate::Spelling {
            text: "test",
            unreached: Some(crate::classes::SYNTAX),
        },
        crate::Spelling {
            text: "var_os",
            unreached: Some(crate::classes::SYNTAX),
        },
    ],
    set: Set::Lint,
    reach: Reach::File {
        kinds: &["rs"],
        context: &[],
    },
    places: PLACES,
    reads: Reads::Rust,
    check,
    breakers: &[
        Case {
            name: "a listener bound below tempfile's directory, through two names",
            files: &[(
                "crates/atomos-alpha/tests/served.rs",
                "#[test]\nfn served() {\n    let made = tempfile::tempdir().expect(\"made\");\n    \
                 let socket = made.path().join(\"s\");\n    \
                 let _listening = std::os::unix::net::UnixListener::bind(&socket).expect(\"bound\");\n}",
            )],
            links: &[],
        },
        Case {
            name: "a connection below the build's temporary directory, in a test module",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "#[cfg(test)]\nmod tests {\n    #[test]\n    fn reached() {\n        \
                 let _ = UnixStream::connect(Path::new(env!(\"CARGO_TARGET_TMPDIR\")).join(\"s\"));\n    }\n}",
            )],
            links: &[],
        },
        Case {
            name: "a Builder's directory, a datagram sent to it in an assertion and a method's \
                   connect",
            files: &[(
                "crates/atomos-alpha/tests/sent.rs",
                "impl Card {\n    fn sent(&self) {\n        \
                 let (made, _) = (tempfile::Builder::new().prefix(\"a\").tempdir().expect(\"made\"), 1);\n        \
                 assert!(self.socket.send_to(b\"x\", made.path().join(\"c\")).is_ok());\n        \
                 let _ = self.socket.connect(&made);\n    }\n}",
            )],
            links: &[],
        },
        Case {
            name: "the system's temporary directory and TempDir's new, in a trait's default method",
            files: &[(
                "crates/atomos-alpha/tests/served.rs",
                "trait Served {\n    fn served(&self) {\n        \
                 let _ = UnixDatagram::bind(std::env::temp_dir().join(\"d\"));\n        \
                 let kept = tempfile::TempDir::new().expect(\"made\");\n        \
                 let _ = SocketAddr::from_pathname(kept.path().join(\"s\"));\n    }\n}",
            )],
            links: &[],
        },
        Case {
            name: "a file that does not parse",
            files: &[("crates/atomos-alpha/tests/served.rs", "fn tempdir( {")],
            links: &[],
        },
        Case {
            name: "names bound by the build's variable, an assignment, if let, for and match, \
                   the kit's place and a closure called",
            files: &[(
                "crates/atomos-alpha/tests/bound.rs",
                "#[test]\nfn bound() {\n    \
                 let place = PathBuf::from(std::env::var_os(\"CARGO_TARGET_TMPDIR\").expect(\"set\"));\n    \
                 let _ = UnixListener::bind(place.join(\"a\"));\n    \
                 let mut socket = PathBuf::new();\n    \
                 socket = tempfile::tempdir().expect(\"made\").keep();\n    \
                 let _ = UnixStream::connect(&socket);\n    \
                 if let Some(made) = tempfile::tempdir().ok() {\n        \
                 let _ = UnixDatagram::bind(made.path());\n    }\n    \
                 for made in [tempfile::tempdir().expect(\"made\")] {\n        \
                 let _ = UnixStream::connect(made.path());\n    }\n    \
                 match tempfile::tempdir() {\n        \
                 Ok(made) => { let _ = UnixListener::bind(made.path()); }\n        \
                 Err(_) => {}\n    }\n    \
                 let _ = UnixStream::connect(kit.place().join(\"s\"));\n    \
                 let at = |name: &str| std::env::temp_dir().join(name);\n    \
                 let _ = UnixListener::bind(at(\"s\"));\n}",
            )],
            links: &[],
        },
        Case {
            name: "a socket below tempfile's directory in the test kit's library",
            files: &[(
                "crates/atomos-testkit/src/served.rs",
                "pub fn served() { let made = tempfile::tempdir().expect(\"made\"); let _ = UnixListener::bind(made.path().join(\"s\")); }",
            )],
            links: &[],
        },
    ],
    passers: &[Case {
        name: "the kit's directory, a descriptor's address and number, a name bound anew, files \
               below a directory of the test's own, a call that binds no socket, a file's \
               content, a field, another function's value, and a product's own socket",
        files: &[
            (
                "crates/atomos-alpha/tests/served.rs",
                "#[test]\nfn served() {\n    \
                 let made = atomos_testkit::shallow::directory(\"served\").expect(\"made\");\n    \
                 let _listening = UnixListener::bind(made.path().join(\"s\")).expect(\"bound\");\n    \
                 let deep = tempfile::tempdir().expect(\"made\");\n    \
                 let directory = Directory::open(deep.path()).expect(\"open\");\n    \
                 let _ = UnixStream::connect(directory.address(&deep.path().join(\"s\")).expect(\"an address\"));\n    \
                 std::fs::write(deep.path().join(\"file\"), b\"\").expect(\"written\");\n    \
                 let deep = atomos_testkit::shallow::directory(\"again\").expect(\"made\");\n    \
                 let _ = UnixStream::connect(deep.path().join(\"s\"));\n}\n\
                 fn helper(made: &Path) { let _ = UnixStream::connect(made.join(\"s\")); }\n\
                 fn nested() {\n    let made = tempfile::tempdir().expect(\"made\");\n    \
                 fn inner(made: &Path) { let _ = UnixStream::connect(made); }\n    \
                 let _ = TcpListener::bind(\"127.0.0.1:0\");\n}",
            ),
            (
                "crates/atomos-alpha/tests/fixtures/rust/served.rs",
                "fn served() { let made = tempfile::tempdir(); UnixListener::bind(made.path()); }",
            ),
            (
                "crates/atomos-alpha/tests/translated.rs",
                "#[test]\nfn translated() {\n    \
                 let german = tempfile::tempdir().expect(\"made\");\n    \
                 translation::bind(\"alpha\", german.path());\n    \
                 let mut made = tempfile::tempdir().expect(\"made\").keep();\n    \
                 made = PathBuf::from(\"/run/alpha\");\n    \
                 let _ = UnixStream::connect(&made);\n    \
                 let _ = std::fs::File::open(Path::new(env!(\"CARGO_TARGET_TMPDIR\")).join(\"x\"));\n    \
                 let held = std::fs::File::open(german.path()).expect(\"opened\");\n    \
                 let through = format!(\"/proc/self/fd/{}/s\", held.as_raw_fd());\n    \
                 let _ = UnixListener::bind(&through);\n    \
                 let told = PathBuf::from(std::fs::read_to_string(german.path().join(\"told\")).expect(\"read\"));\n    \
                 let _ = UnixStream::connect(&told);\n    \
                 let line = (german.path().to_owned(), through.clone());\n    \
                 let _ = UnixStream::connect(&line.1);\n    \
                 let held = Held::started(&[german.path()]);\n    \
                 let _ = UnixStream::connect(held.streams());\n}",
            ),
            (
                "crates/atomos-alpha/src/plain.rs",
                "fn plain() { let _ = UnixListener::bind(\"/run/atomos-alpha/s\"); }",
            ),
            (
                "crates/atomos-alpha/src/broker.rs",
                "pub fn listening(run: &Path) {\n    \
                 let made = tempfile::Builder::new().tempdir_in(run).expect(\"made\");\n    \
                 let _ = UnixListener::bind(made.path().join(\"broker\"));\n}",
            ),
        ],
        links: &[],
    }],
};

#[cfg(test)]
mod tests {
    use super::RULE;

    #[test]
    fn what_it_finds_says_where_and_why() {
        let found = (RULE.check)(&RULE.breakers[0].tree());
        assert_eq!(
            found.iter().map(ToString::to_string).collect::<Vec<_>>(),
            [
                "crates/atomos-alpha/tests/served.rs:5:22: a Unix socket reached by a path below \
                 a directory the code made itself, which lies as deep as the host's temporary \
                 directory or the checkout and leaves the socket's address too long where it is \
                 deep: make the directory by atomos_testkit::shallow::directory and reach the \
                 socket below its path (C-SOCKETS-1, \u{a7}5d rule 31)"
            ]
        );
    }

    #[test]
    fn each_socket_of_a_breaker_is_found_at_its_place() {
        let at = |index: usize| {
            (RULE.check)(&RULE.breakers[index].tree())
                .iter()
                .map(|finding| (finding.line, finding.column))
                .collect::<Vec<_>>()
        };
        assert_eq!(at(1), [(5, 17)]);
        assert_eq!(at(2), [(4, 29), (5, 29)]);
        assert_eq!(at(3), [(3, 17), (5, 17)]);
        assert_eq!(
            at(5),
            [
                (4, 13),
                (7, 13),
                (9, 17),
                (12, 17),
                (15, 31),
                (18, 13),
                (20, 13)
            ]
        );
        assert_eq!(at(6), [(1, 74)]);
    }

    #[test]
    fn a_file_it_cannot_read_is_said() {
        let found = (RULE.check)(&RULE.breakers[4].tree());
        assert_eq!(found.len(), 1);
        assert!(
            found[0].message.starts_with("is no Rust the rule can read"),
            "{}",
            found[0]
        );
    }
}
