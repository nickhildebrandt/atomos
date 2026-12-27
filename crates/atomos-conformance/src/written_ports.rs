// SPDX-License-Identifier: Apache-2.0

//! §5d rule 37 written ports: a test binds no port written in its code on
//! the network its binary shares, but in a network of its own.
//!
//! Every test of a binary runs in one network, the one the gate's runner
//! makes for the binary (`ci/test-programs.py`), together with the
//! programs its tests start. A port the test writes -- a protocol's,
//! multicast DNS's 5353 and SSDP's 1900, or any other number -- is a port
//! another test of the binary, or a program one of them starts, may hold
//! at the same moment: a test of atomos-testd's reflector bound one so and
//! failed with `EADDRINUSE` (2026-12-26). A test takes the port the kernel
//! gives (port 0, read back), and where a protocol fixes the port, it runs
//! in a network of its own (`atomos_testkit::network_namespace::isolated`).
//! A port drawn by `atomos_testkit::listening::candidate` is refused by
//! Clippy where `ci/owners.tsv` does not grant it (§7a rule 17); this rule
//! holds the ports written.
//!
//! [`RULE`]: in the test code of every crate -- a file the compiler
//! compiles only into a test ([`TestCode`]), and in any other file an item
//! `#[test]` or a test's `cfg` makes a test's: a function, a module, an
//! `impl`, a trait, a constant or a static -- a socket bound at a port
//! written in the code. A bind is a call of `bind` by a path through
//! `UdpSocket`, `TcpListener`, `Socket` or `net`, or by `bind` alone with
//! two arguments, its address the last; or a method `bind` of one
//! argument; in code or in a macro's arguments where they are expressions.
//! Its address is made with a written port where it is `SocketAddrV4::new`,
//! `SocketAddrV6::new` or `SocketAddr::new` of one, a pair `(address,
//! port)`, `SocketAddr::V4`, `V6` or `from` of such an address,
//! `"address:port"` as text, a name a `let` in scope gave such an address,
//! typed or not, or a constant or static of the file's own that holds one
//! -- through references, parentheses, `into`, `clone`, `to_owned`,
//! `parse`, `unwrap` and `expect`. A port is written where it is a whole
//! number but 0, a constant's path (a name of capitals: `PORT`,
//! `ssdp::PORT`) but one of the file's own that holds 0, or a constant's
//! `port()` (`SSDP_GROUP.port()`). A name a `let`, a closure's parameter
//! or any other pattern binds anew hides the one before it, as far as its
//! block reaches.
//!
//! The rule passes such a bind in a network of the test's own: within the
//! arguments of a call of `isolated`, in a function of the file passed to
//! it by name or called within its arguments -- and in the file's
//! functions these call, by their names --, in a test target whose `main`
//! makes one (`network_namespace::run` or `run_holding`, in its root file
//! and the directory of its name), and in the files [`RUN_AGAIN`] names,
//! each of which must still run its binary again by `unshare` with `--net`.
//! A file the rule cannot read is a finding (fail closed).
//!
//! What it cannot see, said: a port written into a variable first (`let
//! port = 5353;`), an address made by text formatted (`format!`), by a
//! function or given as a parameter, a constant of another file, a helper
//! reached from `isolated` by a method, and a port handed to the code under
//! test, which binds it -- the reflector's settings: review holds them, as
//! rule 37 says.

use std::collections::{BTreeMap, BTreeSet};

use syn::parse::Parser as _;
use syn::spanned::Spanned as _;
use syn::visit::{self, Visit};

use crate::syntax::{self, is_rust, within_crate};
use crate::test_code::TestCode;
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Rule, Set, Tree};

/// The id of the rule (decision 0279).
const ID: &str = "C-PORTS-1";

/// The crates.
const PLACES: &[&str] = &["crates/"];

/// The places within a crate that hold data, not code it compiles (§5d
/// rule 32).
const DATA: &[&str] = &["tests/fixtures/", "tests/golden/"];

/// What a finding says.
const FOUND: &str = "a socket bound at a port written in a test, which another test of the \
                     binary or a program in its network may hold at once; take the port the \
                     kernel gives (port 0, read back), or run the test in a network of its own \
                     (atomos_testkit::network_namespace::isolated) where a protocol fixes the port";

/// What a finding of a file [`RUN_AGAIN`] names says, where it no longer
/// runs its binary again.
const STALE: &str = "is passed as a file that runs its binary again in a network of its own by \
                     unshare with --net, and runs none: take it off the rule's list";

/// What names a test target whose `main` makes a network of its own.
const OWN_NETWORK: &[u8] = b"network_namespace::run";

/// The files whose tests run their binary again by hand, by `unshare` with
/// `--net`, in a network of their own where they keep capabilities that
/// `isolated` gives up, and bind a written port there: atomos-dhcp's
/// oracle, at DHCP's client port. Passed until `isolated` takes what such a
/// test keeps (roadmap M0.450).
const RUN_AGAIN: &[&str] = &["crates/atomos-dhcp/tests/oracle.rs"];

/// What a file [`RUN_AGAIN`] names still holds.
const RUNS_AGAIN: [&[u8]; 2] = [b"\"unshare\"", b"\"--net\""];

/// The types and the module whose `bind` binds a socket, as the path
/// before `bind` names them: `net` is a module's
/// (`atomos_syscall::net::bind`).
const BINDERS: &[&str] = &["UdpSocket", "TcpListener", "Socket", "net"];

/// The types of a socket's address that `new` makes of an address and a
/// port.
const ADDRESSES: &[&str] = &["SocketAddrV4", "SocketAddrV6", "SocketAddr"];

/// The methods through which an address stays what it is.
const KEEPING: &[&str] = &["into", "clone", "to_owned", "parse", "unwrap", "expect"];

/// The segments of `path`, as text, the last one last.
fn segments(path: &syn::Path) -> Vec<String> {
    path.segments
        .iter()
        .map(|segment| segment.ident.to_string())
        .collect()
}

/// The last segment of `path`, as text.
fn last(path: &syn::Path) -> Option<String> {
    path.segments
        .last()
        .map(|segment| segment.ident.to_string())
}

/// Whether `name` is a constant's: capitals, digits and underscores, a
/// capital among them.
fn is_constant(name: &str) -> bool {
    name.chars().any(|character| character.is_ascii_uppercase())
        && name.chars().all(|character| {
            character.is_ascii_uppercase() || character.is_ascii_digit() || character == '_'
        })
}

/// Whether `number` is 0, in any of its spellings.
fn is_zero(number: &syn::LitInt) -> bool {
    number.base10_digits().trim_start_matches('0').is_empty()
}

/// `expression` without what does not change the address it is:
/// references, parentheses, and the methods [`KEEPING`] names.
fn bare(expression: &syn::Expr) -> &syn::Expr {
    match expression {
        syn::Expr::Reference(reference) => bare(&reference.expr),
        syn::Expr::Paren(parenthesised) => bare(&parenthesised.expr),
        syn::Expr::MethodCall(call)
            if KEEPING.iter().any(|method| call.method == method)
                && (call.args.is_empty() || call.method == "expect") =>
        {
            bare(&call.receiver)
        }
        other => other,
    }
}

/// Whether `text` is an address with a port but 0: `host:port`, a host of
/// IPv6 in brackets.
fn says_a_written_port(text: &str) -> bool {
    text.rsplit_once(':').is_some_and(|(host, port)| {
        !host.is_empty()
            && (!host.contains(':') || (host.starts_with('[') && host.ends_with(']')))
            && port.parse::<u16>().is_ok_and(|port| port != 0)
    })
}

/// What a file says of itself before its binds are read: its constants
/// that hold 0 and those that hold an address made with a written port,
/// its functions' calls, and what it hands `isolated`.
#[derive(Default)]
struct Known {
    /// The names of its constants that hold 0.
    zeros: BTreeSet<String>,
    /// The names of its constants and statics that hold an address made
    /// with a written port.
    addresses: BTreeSet<String>,
    /// The functions each function calls, by their last segments.
    calls: BTreeMap<String, BTreeSet<String>>,
    /// The functions handed to `isolated` or called within its arguments,
    /// and then those that any of them calls.
    isolated: BTreeSet<String>,
    /// The functions being read, the innermost last.
    reading: Vec<String>,
    /// How many calls of `isolated` are open.
    within: usize,
}

impl Known {
    /// What `file` says of itself.
    fn of(file: &syn::File) -> Self {
        let mut known = Self::default();
        known.visit_file(file);
        let mut addresses = Addresses {
            known: &known,
            found: BTreeSet::new(),
        };
        addresses.visit_file(file);
        known.addresses = addresses.found;
        let mut open: Vec<String> = known.isolated.iter().cloned().collect();
        while let Some(caller) = open.pop() {
            for callee in known.calls.get(&caller).into_iter().flatten() {
                if known.isolated.insert(callee.clone()) {
                    open.push(callee.clone());
                }
            }
        }
        known
    }

    /// Whether `path` is a constant's but one of the file's that holds 0.
    fn names_a_constant(&self, path: &syn::Path) -> bool {
        last(path).is_some_and(|name| is_constant(&name) && !self.zeros.contains(&name))
    }

    /// Whether `expression` is a port written in the code: a whole number
    /// but 0, a constant's path but one of the file's that holds 0, or a
    /// constant's `port()`.
    fn is_written_port(&self, expression: &syn::Expr) -> bool {
        match bare(expression) {
            syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Int(number),
                ..
            }) => !is_zero(number),
            syn::Expr::Path(path) => self.names_a_constant(&path.path),
            syn::Expr::MethodCall(call) => {
                call.method == "port"
                    && call.args.is_empty()
                    && matches!(bare(&call.receiver), syn::Expr::Path(path)
                        if self.names_a_constant(&path.path))
            }
            syn::Expr::Cast(cast) => self.is_written_port(&cast.expr),
            _ => false,
        }
    }

    /// Whether `expression` is an address made with a written port: by its
    /// constructor, a pair, text, a name in `scopes` -- the innermost last
    /// -- a `let` gave one, or a constant of the file's that holds one.
    fn is_written_address(
        &self,
        expression: &syn::Expr,
        scopes: &[BTreeMap<String, bool>],
    ) -> bool {
        match bare(expression) {
            syn::Expr::Call(call) => {
                let syn::Expr::Path(function) = &*call.func else {
                    return false;
                };
                let names = segments(&function.path);
                if matches!(names.as_slice(), [.., before, last]
                    if last == "new" && ADDRESSES.contains(&before.as_str()))
                {
                    return call
                        .args
                        .iter()
                        .nth(1)
                        .is_some_and(|port| self.is_written_port(port));
                }
                names
                    .last()
                    .is_some_and(|last| ["V4", "V6", "from"].contains(&last.as_str()))
                    && call.args.len() == 1
                    && call
                        .args
                        .first()
                        .is_some_and(|inner| self.is_written_address(inner, scopes))
            }
            syn::Expr::Tuple(pair) => {
                pair.elems.len() == 2
                    && pair
                        .elems
                        .iter()
                        .nth(1)
                        .is_some_and(|port| self.is_written_port(port))
            }
            syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(text),
                ..
            }) => says_a_written_port(&text.value()),
            syn::Expr::Path(path) => {
                let given = path.path.get_ident().and_then(|name| {
                    scopes
                        .iter()
                        .rev()
                        .find_map(|scope| scope.get(&name.to_string()).copied())
                });
                given.unwrap_or_else(|| {
                    last(&path.path).is_some_and(|name| self.addresses.contains(&name))
                })
            }
            _ => false,
        }
    }

    /// A constant named `name` that holds `value`: one of the file's
    /// zeros where it holds 0.
    fn constant(&mut self, name: &syn::Ident, value: &syn::Expr) {
        if matches!(value, syn::Expr::Lit(syn::ExprLit { lit: syn::Lit::Int(number), .. })
            if is_zero(number))
        {
            self.zeros.insert(name.to_string());
        }
    }

    /// `visit` run as the function `name`'s.
    fn in_function(&mut self, name: &syn::Ident, visit: impl FnOnce(&mut Self)) {
        self.reading.push(name.to_string());
        visit(self);
        self.reading.pop();
    }
}

impl<'ast> Visit<'ast> for Known {
    fn visit_item_const(&mut self, item: &'ast syn::ItemConst) {
        self.constant(&item.ident, &item.expr);
        visit::visit_item_const(self, item);
    }

    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        self.in_function(&item.sig.ident, |known| visit::visit_item_fn(known, item));
    }

    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        self.in_function(&item.sig.ident, |known| {
            visit::visit_impl_item_fn(known, item);
        });
    }

    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        let called = match &*call.func {
            syn::Expr::Path(function) => last(&function.path),
            _ => None,
        };
        if let (Some(caller), Some(callee)) = (self.reading.last(), &called) {
            self.calls
                .entry(caller.clone())
                .or_default()
                .insert(callee.clone());
        }
        if self.within > 0 {
            self.isolated.extend(called.clone());
        }
        let isolated = called.as_deref() == Some("isolated");
        if isolated {
            for handed in &call.args {
                if let syn::Expr::Path(function) = handed {
                    self.isolated.extend(last(&function.path));
                }
            }
        }
        self.within += usize::from(isolated);
        visit::visit_expr_call(self, call);
        self.within -= usize::from(isolated);
    }

    fn visit_macro(&mut self, invoked: &'ast syn::Macro) {
        arguments(self, invoked);
    }
}

/// The file's constants and statics that hold an address made with a
/// written port, by their names, read once its zeros are known.
struct Addresses<'k> {
    /// What the file says of itself so far.
    known: &'k Known,
    /// Their names.
    found: BTreeSet<String>,
}

impl Addresses<'_> {
    /// A constant or a static named `name` that holds `value`.
    fn constant(&mut self, name: &syn::Ident, value: &syn::Expr) {
        if self.known.is_written_address(value, &[]) {
            self.found.insert(name.to_string());
        }
    }
}

impl<'ast> Visit<'ast> for Addresses<'_> {
    fn visit_item_const(&mut self, item: &'ast syn::ItemConst) {
        self.constant(&item.ident, &item.expr);
        visit::visit_item_const(self, item);
    }

    fn visit_item_static(&mut self, item: &'ast syn::ItemStatic) {
        self.constant(&item.ident, &item.expr);
        visit::visit_item_static(self, item);
    }
}

/// A macro's arguments visited by `visitor`, where they are expressions:
/// an assertion's.
fn arguments(visitor: &mut impl for<'any> Visit<'any>, invoked: &syn::Macro) {
    let parser = syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated;
    if let Ok(expressions) = parser.parse2(invoked.tokens.clone()) {
        for expression in &expressions {
            visitor.visit_expr(expression);
        }
    }
}

/// The binds of a file at written ports, by their places: in a test's
/// code, outside a network of its own.
struct Reader<'k> {
    /// What the file says of itself.
    known: &'k Known,
    /// Whether the whole file is test code.
    whole: bool,
    /// How many items a test's attribute marks are open.
    testing: usize,
    /// How many calls of `isolated`, and functions run within it, are
    /// open.
    isolated: usize,
    /// The names bound in each open scope -- whether a `let` gave each an
    /// address made with a written port -- the innermost last.
    scopes: Vec<BTreeMap<String, bool>>,
    /// What was found.
    places: Vec<(usize, usize)>,
}

impl Reader<'_> {
    /// `address`, the address a socket is bound at by the call at `span`,
    /// found where it is made with a written port in a test's code outside
    /// a network of its own.
    fn bound(&mut self, address: Option<&syn::Expr>, span: proc_macro2::Span) {
        if (self.whole || self.testing > 0)
            && self.isolated == 0
            && address.is_some_and(|address| self.known.is_written_address(address, &self.scopes))
        {
            self.places.push(syntax::place(span));
        }
    }

    /// `visit` run in a scope of its own.
    fn scoped(&mut self, visit: impl FnOnce(&mut Self)) {
        self.scopes.push(BTreeMap::new());
        visit(self);
        self.scopes.pop();
    }

    /// `visit` run in a scope of its own with `attributes` read -- a
    /// test's marks what it visits -- and, for a function named `function`
    /// that runs within `isolated`, in its network.
    fn marked(
        &mut self,
        attributes: &[syn::Attribute],
        function: Option<&syn::Ident>,
        visit: impl FnOnce(&mut Self),
    ) {
        let test = usize::from(syntax::is_test(attributes));
        let isolated = usize::from(
            function.is_some_and(|name| self.known.isolated.contains(&name.to_string())),
        );
        self.testing += test;
        self.isolated += isolated;
        self.scoped(visit);
        self.testing -= test;
        self.isolated -= isolated;
    }
}

impl<'ast> Visit<'ast> for Reader<'_> {
    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        self.marked(&item.attrs, Some(&item.sig.ident), |reader| {
            visit::visit_item_fn(reader, item);
        });
    }

    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        self.marked(&item.attrs, Some(&item.sig.ident), |reader| {
            visit::visit_impl_item_fn(reader, item);
        });
    }

    fn visit_trait_item_fn(&mut self, item: &'ast syn::TraitItemFn) {
        self.marked(&item.attrs, None, |reader| {
            visit::visit_trait_item_fn(reader, item);
        });
    }

    fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
        self.marked(&item.attrs, None, |reader| {
            visit::visit_item_mod(reader, item);
        });
    }

    fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
        self.marked(&item.attrs, None, |reader| {
            visit::visit_item_impl(reader, item);
        });
    }

    fn visit_item_trait(&mut self, item: &'ast syn::ItemTrait) {
        self.marked(&item.attrs, None, |reader| {
            visit::visit_item_trait(reader, item);
        });
    }

    fn visit_item_const(&mut self, item: &'ast syn::ItemConst) {
        self.marked(&item.attrs, None, |reader| {
            visit::visit_item_const(reader, item);
        });
    }

    fn visit_item_static(&mut self, item: &'ast syn::ItemStatic) {
        self.marked(&item.attrs, None, |reader| {
            visit::visit_item_static(reader, item);
        });
    }

    fn visit_block(&mut self, block: &'ast syn::Block) {
        self.scoped(|reader| visit::visit_block(reader, block));
    }

    fn visit_expr_closure(&mut self, closure: &'ast syn::ExprClosure) {
        self.scoped(|reader| visit::visit_expr_closure(reader, closure));
    }

    fn visit_pat_ident(&mut self, bound: &'ast syn::PatIdent) {
        if let Some(scope) = self.scopes.last_mut() {
            scope.insert(bound.ident.to_string(), false);
        }
        visit::visit_pat_ident(self, bound);
    }

    fn visit_local(&mut self, local: &'ast syn::Local) {
        let written = local
            .init
            .as_ref()
            .is_some_and(|init| self.known.is_written_address(&init.expr, &self.scopes));
        visit::visit_local(self, local);
        let pattern = match &local.pat {
            syn::Pat::Type(typed) => &*typed.pat,
            other => other,
        };
        if let (syn::Pat::Ident(name), Some(scope)) = (pattern, self.scopes.last_mut()) {
            scope.insert(name.ident.to_string(), written);
        }
    }

    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        let names = match &*call.func {
            syn::Expr::Path(function) => segments(&function.path),
            _ => Vec::new(),
        };
        let binds = match names.as_slice() {
            [only] => only == "bind" && call.args.len() == 2,
            [.., binder, last] => last == "bind" && BINDERS.contains(&binder.as_str()),
            [] => false,
        };
        if binds {
            self.bound(call.args.last(), call.span());
        }
        let isolated = usize::from(names.last().is_some_and(|last| last == "isolated"));
        self.isolated += isolated;
        visit::visit_expr_call(self, call);
        self.isolated -= isolated;
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        if call.method == "bind" && call.args.len() == 1 {
            self.bound(call.args.first(), call.span());
        }
        visit::visit_expr_method_call(self, call);
    }

    fn visit_macro(&mut self, invoked: &'ast syn::Macro) {
        arguments(self, invoked);
    }
}

/// Every bind at a written port in the crates' tests outside a network of
/// the test's own, and every file [`RUN_AGAIN`] names that no longer runs
/// its binary again.
fn check(tree: &Tree) -> Vec<Finding> {
    let code = TestCode::of(tree);
    let own: Vec<String> = syntax::targets_naming(tree, PLACES, OWN_NETWORK)
        .into_iter()
        .flat_map(|target| [target.root.to_owned(), target.directory])
        .collect();
    let mut findings = Vec::new();
    for (path, bytes) in tree.under(PLACES) {
        let within = within_crate(path);
        if RUN_AGAIN.contains(&path) {
            if !RUNS_AGAIN.iter().all(|word| syntax::holds(bytes, word)) {
                findings.push(Finding {
                    path: path.to_owned(),
                    line: 0,
                    column: 0,
                    rule: ID,
                    message: STALE.to_owned(),
                });
            }
            continue;
        }
        if !is_rust(path)
            || DATA.iter().any(|data| within.starts_with(data))
            || own.iter().any(|place| path.starts_with(place.as_str()))
            || !syntax::holds(bytes, b"bind")
        {
            continue;
        }
        let whole = code.is_test_code(path);
        if !whole && !syntax::holds(bytes, b"test") {
            continue;
        }
        let file = match syntax::read(path, bytes, ID) {
            Ok(file) => file,
            Err(unread) => {
                findings.push(unread);
                continue;
            }
        };
        let known = Known::of(&file);
        let mut reader = Reader {
            known: &known,
            whole,
            testing: 0,
            isolated: 0,
            scopes: Vec::new(),
            places: Vec::new(),
        };
        reader.visit_file(&file);
        findings.extend(reader.places.into_iter().map(|(line, column)| Finding {
            path: path.to_owned(),
            line,
            column,
            rule: ID,
            message: FOUND.to_owned(),
        }));
    }
    findings
}

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "a test binds no port written in its code on the network its binary shares, but in a \
            network of its own",
    verifies: &[],
    // A construction (decision 0279): the kernel's port, or `isolated` where
    // a protocol fixes it, are the ways, and no test binds a written port on
    // the binary's network.
    class: Class::Construction,
    set: Set::Lint,
    // A file is judged by what its target's root holds -- a network of the
    // test's own -- and a file the list names by whether it still runs its
    // test again: a finding rests on another file.
    reach: Reach::Tree,
    places: PLACES,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "written ports bound in a test target: by a pair, a let, the system call, text, \
                   a typed let, text parsed, socket2's call, bind alone, a constant address, \
                   parentheses and expect",
            files: &[(
                "crates/atomos-alpha/tests/wire.rs",
                "#[test]\n\
                 fn hears() {\n    \
                 let device = UdpSocket::bind((DEVICE, 5353)).unwrap();\n    \
                 let group = SocketAddrV4::new(MACHINE, SSDP_GROUP.port());\n    \
                 let listening = UdpSocket::bind(group).unwrap();\n    \
                 atomos_syscall::net::bind(&held, &SocketAddrV4::new(Ipv4Addr::LOCALHOST, ssdp::PORT));\n    \
                 let listener = std::net::TcpListener::bind(\"127.0.0.1:8080\");\n    \
                 let typed: SocketAddr = (LOCALHOST, 5353).into();\n    \
                 TcpListener::bind((typed).clone());\n    \
                 UdpSocket::bind(\"[::1]:5353\".parse::<SocketAddr>().unwrap());\n    \
                 socket2::Socket::bind(&socket, &SocketAddr::from((MACHINE, 1900)));\n    \
                 bind(&fd, &SocketAddrV6::new(Ipv6Addr::LOCALHOST, 5353, 0, 0));\n    \
                 UdpSocket::bind(GROUP);\n    \
                 TcpListener::bind(\"127.0.0.1:53\".parse().expect(\"an address\"));\n\
                 }\n\
                 const GROUP: SocketAddrV4 = SocketAddrV4::new(MACHINE, 5353);",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-alpha/tests/wire.rs",
                    line: 3,
                    says: "a socket bound at a port written in a test, which another test of the binary or a program in its network may hold at once; take the port the kernel gives (port 0, read back), or run the test in a network of its own (atomos_testkit::network_namespace::isolated) where a protocol fixes the port",
                },
                Expected {
                    path: "crates/atomos-alpha/tests/wire.rs",
                    line: 5,
                    says: "a socket bound at a port written in a test, which another test of the binary or a program in its network may hold at once; take the port the kernel gives (port 0, read back), or run the test in a network of its own (atomos_testkit::network_namespace::isolated) where a protocol fixes the port",
                },
                Expected {
                    path: "crates/atomos-alpha/tests/wire.rs",
                    line: 6,
                    says: "a socket bound at a port written in a test, which another test of the binary or a program in its network may hold at once; take the port the kernel gives (port 0, read back), or run the test in a network of its own (atomos_testkit::network_namespace::isolated) where a protocol fixes the port",
                },
                Expected {
                    path: "crates/atomos-alpha/tests/wire.rs",
                    line: 7,
                    says: "a socket bound at a port written in a test, which another test of the binary or a program in its network may hold at once; take the port the kernel gives (port 0, read back), or run the test in a network of its own (atomos_testkit::network_namespace::isolated) where a protocol fixes the port",
                },
                Expected {
                    path: "crates/atomos-alpha/tests/wire.rs",
                    line: 9,
                    says: "a socket bound at a port written in a test, which another test of the binary or a program in its network may hold at once; take the port the kernel gives (port 0, read back), or run the test in a network of its own (atomos_testkit::network_namespace::isolated) where a protocol fixes the port",
                },
                Expected {
                    path: "crates/atomos-alpha/tests/wire.rs",
                    line: 10,
                    says: "a socket bound at a port written in a test, which another test of the binary or a program in its network may hold at once; take the port the kernel gives (port 0, read back), or run the test in a network of its own (atomos_testkit::network_namespace::isolated) where a protocol fixes the port",
                },
                Expected {
                    path: "crates/atomos-alpha/tests/wire.rs",
                    line: 11,
                    says: "a socket bound at a port written in a test, which another test of the binary or a program in its network may hold at once; take the port the kernel gives (port 0, read back), or run the test in a network of its own (atomos_testkit::network_namespace::isolated) where a protocol fixes the port",
                },
                Expected {
                    path: "crates/atomos-alpha/tests/wire.rs",
                    line: 12,
                    says: "a socket bound at a port written in a test, which another test of the binary or a program in its network may hold at once; take the port the kernel gives (port 0, read back), or run the test in a network of its own (atomos_testkit::network_namespace::isolated) where a protocol fixes the port",
                },
                Expected {
                    path: "crates/atomos-alpha/tests/wire.rs",
                    line: 13,
                    says: "a socket bound at a port written in a test, which another test of the binary or a program in its network may hold at once; take the port the kernel gives (port 0, read back), or run the test in a network of its own (atomos_testkit::network_namespace::isolated) where a protocol fixes the port",
                },
                Expected {
                    path: "crates/atomos-alpha/tests/wire.rs",
                    line: 14,
                    says: "a socket bound at a port written in a test, which another test of the binary or a program in its network may hold at once; take the port the kernel gives (port 0, read back), or run the test in a network of its own (atomos_testkit::network_namespace::isolated) where a protocol fixes the port",
                },
            ]),
        },
        Breaker {
            name: "written ports in a product's file's test items: a module, a static, a trait's \
                   method, through a method, an address's variant, a reference and a cast, in an \
                   assertion",
            files: &[(
                "crates/atomos-alpha/src/serving.rs",
                "fn serve() {}\n\
                 #[cfg(test)]\n\
                 mod tests {\n    \
                 fn bound() {\n        \
                 socket.bind(&SocketAddr::V6(SocketAddrV6::new(MACHINE, 1900, 0, 0)).to_owned());\n        \
                 assert!(TcpListener::bind((LOCALHOST, PORT as u16)).is_ok());\n    \
                 }\n\
                 }\n\
                 #[cfg(test)]\n\
                 static HELD: LazyLock<UdpSocket> = LazyLock::new(|| UdpSocket::bind((\"127.0.0.1\", 5353)).unwrap());\n\
                 #[cfg(test)]\n\
                 trait Bound {\n    \
                 fn bound() { UdpSocket::bind(&SocketAddr::V4(SocketAddrV4::new(MACHINE, 1900)).into()); }\n\
                 }",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-alpha/src/serving.rs",
                    line: 5,
                    says: "a socket bound at a port written in a test, which another test of the binary or a program in its network may hold at once; take the port the kernel gives (port 0, read back), or run the test in a network of its own (atomos_testkit::network_namespace::isolated) where a protocol fixes the port",
                },
                Expected {
                    path: "crates/atomos-alpha/src/serving.rs",
                    line: 6,
                    says: "a socket bound at a port written in a test, which another test of the binary or a program in its network may hold at once; take the port the kernel gives (port 0, read back), or run the test in a network of its own (atomos_testkit::network_namespace::isolated) where a protocol fixes the port",
                },
                Expected {
                    path: "crates/atomos-alpha/src/serving.rs",
                    line: 10,
                    says: "a socket bound at a port written in a test, which another test of the binary or a program in its network may hold at once; take the port the kernel gives (port 0, read back), or run the test in a network of its own (atomos_testkit::network_namespace::isolated) where a protocol fixes the port",
                },
                Expected {
                    path: "crates/atomos-alpha/src/serving.rs",
                    line: 13,
                    says: "a socket bound at a port written in a test, which another test of the binary or a program in its network may hold at once; take the port the kernel gives (port 0, read back), or run the test in a network of its own (atomos_testkit::network_namespace::isolated) where a protocol fixes the port",
                },
            ]),
        },
        Breaker {
            name: "a file of tests that does not parse",
            files: &[("crates/atomos-alpha/tests/wire.rs", "fn f( { bind }")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/tests/wire.rs",
                line: 0,
                says: "is no Rust the rule can read (line 1, column 5",
            }]),
        },
        Breaker {
            name: "a file passed as one that runs its binary again, which no longer does",
            files: &[(
                "crates/atomos-dhcp/tests/oracle.rs",
                "fn namespaced() { isolated(inside); }",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-dhcp/tests/oracle.rs",
                line: 0,
                says: "is passed as a file that runs its binary again in a network of its own by unshare with --net, and runs none",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "the kernel's port, a variable's, a zero, names hidden by a later let, a pattern or \
               a block's end, ports in a network of the test's own, a product's bind, Wayland's \
               bind of a global, and binds in data",
        files: &[
            (
                "crates/atomos-alpha/tests/wire.rs",
                "#[test]\n\
                 fn hears() {\n    \
                 let any = UdpSocket::bind((DEVICE, 0)).unwrap();\n    \
                 let port = any.local_addr().unwrap().port();\n    \
                 let again = TcpListener::bind((DEVICE, port));\n    \
                 let text = TcpListener::bind(\"127.0.0.1:0\");\n    \
                 let six = TcpListener::bind(\"::1\");\n    \
                 let group = SocketAddrV4::new(MACHINE, SSDP_GROUP.port());\n    \
                 let group: SocketAddrV4 = SocketAddrV4::new(MACHINE, 0);\n    \
                 let listening = UdpSocket::bind(group).unwrap();\n    \
                 let (left, right) = (group, group);\n    \
                 let declared;\n    \
                 let address = \"224.0.0.251:5353\";\n    \
                 sender.send_to(b\"seen\", address);\n    \
                 addresses.iter().map(|address| UdpSocket::bind(address));\n    \
                 {\n        \
                 let inner = SocketAddrV4::new(MACHINE, 5353);\n        \
                 sender.send_to(b\"seen\", inner);\n    \
                 }\n    \
                 UdpSocket::bind(inner);\n    \
                 isolated(|| {\n        \
                 let group = SocketAddrV4::new(MACHINE, MDNS_GROUP.port());\n        \
                 UdpSocket::bind(group).unwrap();\n        \
                 hears_alone();\n    \
                 });\n    \
                 isolated(Timeout::Start, inside);\n    \
                 registry.bind::<WlCompositor, _, _>(name, 6, &handle, ());\n    \
                 world.bind(SEAT_VERSION);\n    \
                 socket.bind(&kernel);\n    \
                 (make)();\n    \
                 UdpSocket::bind((pick)());\n    \
                 UdpSocket::bind(addresses[0]);\n    \
                 TcpListener::bind(address());\n    \
                 TcpListener::bind((DEVICE, pick()));\n    \
                 TcpListener::bind((DEVICE, ANY));\n\
                 }\n\
                 const ANY: u16 = 0;\n\
                 const SEAT_VERSION: u32 = 7;\n\
                 fn hears_alone() { UdpSocket::bind((DEVICE, 1900)); deeper(); }\n\
                 fn deeper() { UdpSocket::bind((DEVICE, 5353)); }\n\
                 fn inside() { UdpSocket::bind((MACHINE, 5353)); }\n\
                 struct Wire;\n\
                 impl Wire {\n    \
                 fn new() -> Self { isolated(Self::bound); Self }\n    \
                 fn bound() { UdpSocket::bind((MACHINE, 5353)); }\n\
                 }",
            ),
            (
                "crates/atomos-alpha/src/serving.rs",
                "fn serve() { UdpSocket::bind((Ipv4Addr::UNSPECIFIED, PORT)); }\n\
                 static NAME: &str = \"serving\";\n\
                 #[cfg(test)]\n\
                 mod tests {\n    \
                 fn bound() { UdpSocket::bind((MACHINE, 0)); }\n\
                 }",
            ),
            (
                "crates/atomos-alpha/src/plain.rs",
                "fn serve() { UdpSocket::bind((Ipv4Addr::UNSPECIFIED, PORT)); }",
            ),
            (
                "crates/atomos-alpha/tests/resolving.rs",
                "fn main() -> ExitCode { atomos_testkit::network_namespace::run(&[], TESTS) }\n\
                 fn asks() { TcpListener::bind((RESOLVER, 53)); }",
            ),
            (
                "crates/atomos-alpha/tests/resolving/parts.rs",
                "fn asks() { TcpListener::bind((RESOLVER, 53)); }",
            ),
            (
                "crates/atomos-dhcp/tests/oracle.rs",
                "fn namespaced() { command(\"unshare\").args([\"--net\"]); }\n\
                 fn wire() { net::bind(&sending, &SocketAddrV4::new(UNSPECIFIED, CLIENT_PORT)); }",
            ),
            (
                "crates/atomos-alpha/tests/fixtures/wire.rs",
                "fn f() { UdpSocket::bind((DEVICE, 5353)); }",
            ),
            (
                "crates/atomos-alpha/tests/notes.md",
                "UdpSocket::bind((DEVICE, 5353))",
            ),
        ],
        links: &[],
    }]),
};

#[cfg(test)]
mod tests {
    use super::RULE;

    #[test]
    fn what_it_finds_says_where_and_why() {
        let found = (RULE.check)(&RULE.breakers.all()[0].tree());
        assert_eq!(
            found.first().map(ToString::to_string).as_deref(),
            Some(
                "crates/atomos-alpha/tests/wire.rs:3:18: a socket bound at a port written in a \
                 test, which another test of the binary or a program in its network may hold at \
                 once; take the port the kernel gives (port 0, read back), or run the test in a \
                 network of its own (atomos_testkit::network_namespace::isolated) where a \
                 protocol fixes the port (C-PORTS-1)"
            )
        );
        let stale = (RULE.check)(&RULE.breakers.all()[3].tree());
        assert_eq!(
            stale.first().map(ToString::to_string).as_deref(),
            Some(
                "crates/atomos-dhcp/tests/oracle.rs:0:0: is passed as a file that runs its \
                 binary again in a network of its own by unshare with --net, and runs none: take \
                 it off the rule's list (C-PORTS-1)"
            )
        );
    }

    #[test]
    fn each_bind_of_a_breaker_is_found_at_its_place() {
        let at = |index: usize| {
            (RULE.check)(&RULE.breakers.all()[index].tree())
                .iter()
                .map(|finding| (finding.line, finding.column))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            at(0),
            [
                (3, 18),
                (5, 21),
                (6, 5),
                (7, 20),
                (9, 5),
                (10, 5),
                (11, 5),
                (12, 5),
                (13, 5),
                (14, 5)
            ]
        );
        assert_eq!(at(1), [(5, 9), (6, 17), (10, 53), (13, 18)]);
        // A file it cannot read is found as a whole.
        assert_eq!(at(2), [(0, 0)]);
        assert_eq!(at(3), [(0, 0)]);
    }
}
