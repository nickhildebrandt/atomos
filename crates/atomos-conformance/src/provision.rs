// SPDX-License-Identifier: Apache-2.0

//! §5's "Shipping": an image carries a program with every program whose
//! interface it asks. A program that calls a service of atomos's own --
//! by its name on a bus, or by the Varlink interface of its socket -- does
//! its work only where the service is there too, so no image may carry the
//! one without the other: the Console carried without the host service that
//! starts its shells opened a tab saying its shell failed to start (roadmap
//! M22.411).
//!
//! What a program asks is read from its code, not declared: every name
//! within atomos's namespace or a standard's -- the two kinds of name
//! `atomos-namespace` makes (decision 0319): `de.ts13.atomos.Power`, and
//! one freedesktop.org, GTK, GNOME or another [`Standard`] defines, such as
//! the portal's `org.freedesktop.portal.Desktop` -- that the production code
//! of its crate and of every crate of the workspace it links spells: in a
//! string literal, plain, raw, byte or C, in code or in a macro's tokens,
//! and in the namespace's macros, `name!`, `reverse_domain!` and
//! `varlink_socket!`, whose parts the rule joins as they do. What a program
//! serves is declared with its crate, in `[package.metadata.atomos]`: its
//! `identifier`, the name an app and an activated service own on the
//! session bus, and `serves`, every other name it owns or listens as, or
//! whose interface it serves, each written whole and held to its own code
//! -- a name declared served that the program's code does not spell is a
//! finding. A name asked is the name served that it is or lies beneath
//! (`de.ts13.atomos.SettingsDaemon.Power` is the settings daemon's), the
//! longest such -- but a standard's namespace by itself, served, is that
//! one name and spelled as it alone (BlueZ's `org.bluez`), never every
//! name of the standard.
//!
//! The rule holds, for every program an image carries (no `carried =
//! false`), that every name it asks which another program serves is served
//! by a program an image carries; and, for every program the atomos Desktop
//! root takes -- the closure of the carried apps and the programs declared
//! `desktop`, along `needs`, as the table derives it -- that the server is
//! one the root takes too, so that an image that lays the one lays the
//! other: the asker's `needs` names it. Where a program does without a
//! service no image carries yet, its `waits` names that program with the
//! roadmap row whose work lays it (`waits = { atomos-power = "M12.50" }`),
//! and only while it is so: an entry naming a program an image carries, or
//! a program it does not ask, is a finding, and so is one whose row the
//! roadmap does not hold or holds built -- at 90 % or more, the share at
//! which `ci/pauses.tsv`'s debts count their row as built -- so that the
//! entry ends when the service is laid and never stands without the work
//! that lays it. An app the Desktop root takes by its `set`, one a person
//! chooses, never waits: it is carried with the programs whose names it
//! asks or by no image (the owner, D-20261227-1526-22: an app whose service
//! is missing enters the image only when it works). Two programs declaring
//! one name served is a finding too. Each finding names both programs.
//!
//! A program only a test image's preview carries declares `preview`, the
//! decision that makes the preview and the roadmap row that ends it
//! (`preview = { decision = "0338", until = "M21.27" }`): a release ships
//! it, and no ordinary image carries it. So a program an ordinary image
//! carries that asks it `waits` for it as for one no image carries, and
//! one that `needs` it is a finding -- the need would lay it in every such
//! image; and so is a preview the atomos Desktop root takes, by `desktop`,
//! as an app, or along `needs`. Its decision is one `docs/decisions/`
//! records, and its row is held as a `waits` entry's is.
//!
//! A name of another namespace that atomos takes on to serve ([`ADOPTED`],
//! `org.freedesktop.FileManager1`, which Files is to serve) is held as a
//! name of atomos's own is, written whole in `serves`; and one no program
//! declares served is a finding wherever a program an image carries asks
//! it, for none would answer: GTK's file launcher asked that interface for
//! "show a file in its folder", and nothing showed.
//!
//! What it cannot see, said: a name made at run time (`format!` of its
//! parts) or handed in from outside (a command line's socket); any other
//! name of a standard's that no program of atomos's declares served -- the bus's own
//! `org.freedesktop.DBus`, systemd's and logind's, served by the software
//! atomos adopts rather than by a program of the table, and an interface
//! every app serves for itself, `org.freedesktop.Application`, which has no
//! one server; a name read through the table of programs, which names
//! every program, or through `atomos-namespace`, which lists the GNOME
//! names it lets be made, neither of which is read ([`LISTS`]); a name a
//! message of the journal's catalogue says to a person, in its subject,
//! explanation or remedy, which asks nothing -- `atomos-journal`'s
//! `messages!` in the files of its `src/message/` alone, a macro of that
//! name in another crate or file being read ([`CATALOGUE`]); a name in
//! an attribute, in a data file the code includes (`include_str!`) or in
//! an object path (`/de/ts13/atomos/...`); a name a toolkit asks on the
//! program's behalf (GTK's own call of a portal); and a name a program
//! serves without declaring it, whose askers are then not seen. A test
//! module of its own file under `src/` (`#[cfg(test)] mod tests;`), a
//! test's item within a macro's body and a test's expression are read as
//! production code: what they spell is asked, never passed.

use std::collections::{BTreeMap, BTreeSet};

use atomos_namespace::{REVERSE_DOMAIN, Standard, is_within};
use atomos_roadmap::{PATH as ROADMAP, done, is_id};
use proc_macro2::{TokenStream, TokenTree};
use syn::visit::Visit;

use crate::lists::BUILT_SHARE;
use crate::syntax::{self, is_production, is_rust, is_test};
use crate::workspace::{self, Member, Workspace};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-SHIPPING-1";

/// The namespaces whose names the rule reads: atomos's own (decision 0319)
/// and every standard's whose names atomos serves, owns or asks for --
/// every name `atomos-namespace` makes is within one of them.
fn namespaces() -> impl Iterator<Item = &'static str> {
    std::iter::once(REVERSE_DOMAIN).chain(Standard::EVERY.into_iter().map(Standard::namespace))
}

/// Whether `name` is a name of `namespace`'s as `atomos-namespace` makes
/// one: a name within it, or a standard's namespace by itself, which the
/// standard's service may own on a bus (BlueZ's `org.bluez`) -- atomos's
/// own never is one.
fn is_named_within(name: &str, namespace: &str) -> bool {
    is_within(name, namespace) || (namespace != REVERSE_DOMAIN && name == namespace)
}

/// Whether `served`, a name a program declares it serves, answers for
/// `name`: `name` is `served` or lies beneath it -- unless `served` is a
/// standard's namespace by itself, which names the one service that owns
/// it on a bus (BlueZ's `org.bluez`), never every name of the standard.
fn answers(served: &str, name: &str) -> bool {
    let namespace = Standard::EVERY
        .into_iter()
        .any(|standard| standard.namespace() == served);
    name == served
        || (!namespace
            && name
                .strip_prefix(served)
                .is_some_and(|rest| rest.starts_with('.')))
}

/// Whether `name` is one a program may declare it serves, as
/// `atomos-namespace` makes a name: within atomos's namespace, or a
/// standard's name and, where the standard lists its names, one of them.
fn is_servable(name: &str) -> bool {
    is_within(name, REVERSE_DOMAIN)
        || Standard::EVERY.into_iter().any(|standard| {
            is_named_within(name, standard.namespace())
                && standard.names().is_none_or(|names| names.contains(&name))
        })
}

/// The names of other namespaces that atomos takes on to serve, each with
/// its own and the names beneath it: the freedesktop.org file manager
/// interface, which Files is to serve (the coordinator's ruling
/// D-20261229-2306-3) and the apps ask to show an item in its folder.
const ADOPTED: [&str; 1] = ["org.freedesktop.FileManager1"];

/// The adopted name `name` is, or lies beneath, where it is one.
fn adopted_of(name: &str) -> Option<&'static str> {
    ADOPTED.into_iter().find(|adopted| {
        name.strip_prefix(adopted)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
    })
}

/// The crates that name what they list and ask none: atomos's one table
/// of programs, which names every program's identifier, and atomos's
/// namespace, which lists the names of GNOME's a program may make. A crate
/// that links one to know a program's place or name, or to make a name,
/// asks nothing by that: the name it makes it spells itself.
const LISTS: [&str; 2] = ["atomos-programs", "atomos-namespace"];

/// The macro of the journal's catalogue (`atomos-journal`'s `messages!`,
/// in the files of its [`CATALOGUE_FILES`]): its messages' texts are said
/// to a person reading the journal, and a name in them -- the portal's,
/// the notification daemon's own -- is told, never asked, so none of its
/// tokens is read there. A macro of that name in another crate, or in
/// another file of the journal's, is read as any other.
const CATALOGUE: &str = "messages";

/// The crate whose catalogue [`CATALOGUE`] declares.
const JOURNAL: &str = "atomos-journal";

/// The directory of [`JOURNAL`]'s, from its root, whose files declare its
/// catalogue.
const CATALOGUE_FILES: &str = "src/message/";

/// The decisions, a record each, whose numbers a `preview` names.
const DECISIONS: &str = "docs/decisions/";

/// What the rule reads: the workspace's manifests and sources, the roadmap
/// whose rows `waits` and `preview` name, and the decisions `preview`
/// names.
const PLACES: &[&str] = &["Cargo.toml", "crates/", ROADMAP, DECISIONS];

/// The namespace's macros that make a name of their literal parts, each
/// with how many leading parts are no part of the name: `varlink_socket!`'s
/// first is its program's directory.
const MACROS: [(&str, usize); 3] = [("name", 0), ("reverse_domain", 0), ("varlink_socket", 1)];

/// A program of the workspace, as its crate declares it.
struct Program<'w> {
    /// Its crate.
    member: &'w Member,
    /// Whether an image carries it.
    carried: bool,
    /// Whether the Desktop root takes it whatever app is chosen, or as an
    /// app: `desktop`, or the role `app`.
    root: bool,
    /// Whether it is an app the Desktop root takes by its `set`, one a
    /// person chooses: the role `app` without `desktop`.
    chosen: bool,
    /// The programs it needs, by name.
    needs: Vec<String>,
    /// The names it serves, whole: its identifier and those `serves`
    /// declares.
    serves: Vec<String>,
    /// Those `serves` declares.
    declared: Vec<String>,
    /// The programs it does without, each with the roadmap row that lays
    /// it.
    waits: Vec<(String, String)>,
    /// Where only a test image's preview carries it: the decision that
    /// makes the preview and the roadmap row that ends it.
    preview: Option<(String, String)>,
    /// What of its declaration could not be read, said.
    unread: Vec<String>,
}

/// The program `member` declares, where it declares one: a crate whose
/// `[package.metadata.atomos]` names a `role` (a program of the build host
/// names `host` and no role).
fn program(member: &Member) -> Option<Program<'_>> {
    let facts = member.metadata()?;
    facts.get("role")?;
    let mut unread = Vec::new();
    let carried = match facts.get("carried") {
        None => true,
        Some(toml::Value::Boolean(carried)) => *carried,
        Some(_) => {
            unread.push("`carried`, which is true or false".to_owned());
            true
        }
    };
    let mut serves: Vec<String> = Vec::new();
    let mut declared: Vec<String> = Vec::new();
    match facts.get("identifier") {
        None => {}
        Some(toml::Value::String(identifier)) => {
            if is_within(identifier, REVERSE_DOMAIN) {
                serves.push(identifier.clone());
            }
        }
        Some(_) => unread.push("`identifier`, which is a string".to_owned()),
    }
    match facts.get("serves") {
        None => {}
        Some(toml::Value::Array(names)) => {
            for name in names {
                match name.as_str() {
                    Some(name) if is_servable(name) => declared.push(name.to_owned()),
                    _ => unread.push(format!(
                        "`serves` {name}, which is a name within atomos's namespace or a \
                         standard's, written whole"
                    )),
                }
            }
        }
        Some(_) => unread.push("`serves`, which is strings".to_owned()),
    }
    serves.extend(declared.iter().cloned());
    let mut waits = Vec::new();
    match facts.get("waits") {
        None => {}
        Some(toml::Value::Table(entries)) => {
            for (waited, row) in entries {
                match row.as_str() {
                    Some(row) => waits.push((waited.clone(), row.to_owned())),
                    None => unread.push(format!(
                        "`waits` {waited} = {row}, which is a roadmap row's id"
                    )),
                }
            }
        }
        Some(_) => unread.push("`waits`, which is a table of programs' rows".to_owned()),
    }
    let preview = facts.get("preview").and_then(|fact| {
        let read = fact
            .as_table()
            .filter(|entries| entries.len() == 2)
            .and_then(|entries| {
                let word = |key: &str| entries.get(key).and_then(toml::Value::as_str);
                Some((word("decision")?.to_owned(), word("until")?.to_owned()))
            });
        if read.is_none() {
            unread.push(
                "`preview`, which is a table of the `decision` that makes the preview and the \
                 roadmap row it lasts `until`"
                    .to_owned(),
            );
        }
        read
    });
    let desktop = facts
        .get("desktop")
        .and_then(toml::Value::as_bool)
        .unwrap_or_default();
    let app = facts.get("role").and_then(toml::Value::as_str) == Some("app");
    let needs = facts
        .get("needs")
        .and_then(toml::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(toml::Value::as_str)
        .map(str::to_owned)
        .collect();
    Some(Program {
        member,
        carried,
        root: desktop || app,
        chosen: app && !desktop,
        needs,
        serves,
        declared,
        waits,
        preview,
        unread,
    })
}

impl Program<'_> {
    /// Whether an ordinary image carries it: one carried, and not only by a
    /// test image's preview.
    const fn ordinary(&self) -> bool {
        self.carried && self.preview.is_none()
    }
}

/// A name a source spells, and where.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Spelled {
    /// The name, whole.
    name: String,
    /// The file.
    path: String,
    /// Its line.
    line: usize,
}

/// The names within the namespaces a file's production code spells.
struct Spelling<'p> {
    /// The file.
    path: &'p str,
    /// Whether the file is one of the journal's catalogue, whose
    /// [`CATALOGUE`] macro is not read ([`is_catalogue`]).
    catalogue: bool,
    /// What it found.
    found: Vec<Spelled>,
}

impl Spelling<'_> {
    /// The visit of an item `attributes` mark: nothing within a test's.
    fn item(&mut self, attributes: &[syn::Attribute], visit: impl FnOnce(&mut Self)) {
        if !is_test(attributes) {
            visit(self);
        }
    }

    /// `text`, a literal's value on `line`: each name within one of the
    /// namespaces it holds.
    fn literal(&mut self, text: &str, line: usize) {
        for namespace in namespaces() {
            for (at, _) in text.match_indices(namespace) {
                let rest = &text[at..];
                let end = rest
                    .find(|character: char| {
                        !(character.is_ascii_alphanumeric() || "._".contains(character))
                    })
                    .unwrap_or(rest.len());
                let name = rest[..end].trim_end_matches('.');
                if is_named_within(name, namespace) {
                    self.note(name.to_owned(), line);
                }
            }
        }
    }

    /// Notes `name` as spelled on `line`.
    fn note(&mut self, name: String, line: usize) {
        self.found.push(Spelled {
            name,
            path: self.path.to_owned(),
            line,
        });
    }

    /// `tokens`, a macro's: each literal's names, and each of the
    /// namespace's macros' name, at any depth -- its attributes aside, a
    /// doc comment's text among them, as outside a macro.
    fn tokens(&mut self, tokens: TokenStream) {
        let trees: Vec<TokenTree> = tokens.into_iter().collect();
        let mut attribute = false;
        for (index, token) in trees.iter().enumerate() {
            let bracketed = matches!(
                token,
                TokenTree::Group(group) if group.delimiter() == proc_macro2::Delimiter::Bracket
            );
            if std::mem::take(&mut attribute) && bracketed {
                continue;
            }
            match token {
                TokenTree::Punct(mark) if mark.as_char() == '#' => {
                    attribute = true;
                }
                TokenTree::Punct(mark) if mark.as_char() == '!' => {
                    attribute = index > 0 && syntax::is_punct_of(trees.get(index - 1), '#');
                }
                TokenTree::Group(group) => self.tokens(group.stream()),
                TokenTree::Literal(literal) => {
                    if let Some(text) = literal_text(literal) {
                        self.literal(&text, syntax::place(literal.span()).0);
                    }
                }
                TokenTree::Ident(word) => {
                    if syntax::is_punct_of(trees.get(index + 1), '!')
                        && let Some(TokenTree::Group(arguments)) = trees.get(index + 2)
                    {
                        self.made(&syntax::unraw(word), arguments.stream(), word.span());
                    }
                }
                TokenTree::Punct(_) => {}
            }
        }
    }

    /// The name the namespace's macro `word` makes of `arguments`, noted,
    /// where `word` is one of them and its arguments are literals alone.
    fn made(&mut self, word: &str, arguments: TokenStream, span: proc_macro2::Span) {
        let Some((_, skipped)) = MACROS.iter().find(|(name, _)| *name == word) else {
            return;
        };
        let mut parts = Vec::new();
        for argument in arguments {
            match argument {
                TokenTree::Literal(literal) => match literal_text(&literal) {
                    Some(text) => parts.push(text),
                    None => return,
                },
                TokenTree::Punct(comma) if comma.as_char() == ',' => {}
                _ => return,
            }
        }
        let name = format!(
            "{REVERSE_DOMAIN}.{}",
            parts.get(*skipped..).unwrap_or_default().join(".")
        );
        if is_within(&name, REVERSE_DOMAIN) {
            self.note(name, syntax::place(span).0);
        }
    }
}

/// The text of `literal`, where it is a string literal of any kind.
fn literal_text(literal: &proc_macro2::Literal) -> Option<String> {
    match syn::Lit::new(literal.clone()) {
        syn::Lit::Str(text) => Some(text.value()),
        syn::Lit::ByteStr(bytes) => String::from_utf8(bytes.value()).ok(),
        syn::Lit::CStr(text) => text.value().into_string().ok(),
        _ => None,
    }
}

impl<'ast> Visit<'ast> for Spelling<'_> {
    // A doc comment names nothing the code asks for.
    fn visit_attribute(&mut self, _: &'ast syn::Attribute) {}

    fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
        self.item(&item.attrs, |spelling| {
            syn::visit::visit_item_mod(spelling, item);
        });
    }

    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        self.item(&item.attrs, |spelling| {
            syn::visit::visit_item_fn(spelling, item);
        });
    }

    fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
        self.item(&item.attrs, |spelling| {
            syn::visit::visit_item_impl(spelling, item);
        });
    }

    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        self.item(&item.attrs, |spelling| {
            syn::visit::visit_impl_item_fn(spelling, item);
        });
    }

    fn visit_item_const(&mut self, item: &'ast syn::ItemConst) {
        self.item(&item.attrs, |spelling| {
            syn::visit::visit_item_const(spelling, item);
        });
    }

    fn visit_item_static(&mut self, item: &'ast syn::ItemStatic) {
        self.item(&item.attrs, |spelling| {
            syn::visit::visit_item_static(spelling, item);
        });
    }

    fn visit_item_macro(&mut self, item: &'ast syn::ItemMacro) {
        self.item(&item.attrs, |spelling| {
            syn::visit::visit_item_macro(spelling, item);
        });
    }

    fn visit_impl_item_const(&mut self, item: &'ast syn::ImplItemConst) {
        self.item(&item.attrs, |spelling| {
            syn::visit::visit_impl_item_const(spelling, item);
        });
    }

    fn visit_impl_item_macro(&mut self, item: &'ast syn::ImplItemMacro) {
        self.item(&item.attrs, |spelling| {
            syn::visit::visit_impl_item_macro(spelling, item);
        });
    }

    fn visit_item_trait(&mut self, item: &'ast syn::ItemTrait) {
        self.item(&item.attrs, |spelling| {
            syn::visit::visit_item_trait(spelling, item);
        });
    }

    fn visit_trait_item_fn(&mut self, item: &'ast syn::TraitItemFn) {
        self.item(&item.attrs, |spelling| {
            syn::visit::visit_trait_item_fn(spelling, item);
        });
    }

    fn visit_trait_item_const(&mut self, item: &'ast syn::TraitItemConst) {
        self.item(&item.attrs, |spelling| {
            syn::visit::visit_trait_item_const(spelling, item);
        });
    }

    fn visit_local(&mut self, local: &'ast syn::Local) {
        self.item(&local.attrs, |spelling| {
            syn::visit::visit_local(spelling, local);
        });
    }

    fn visit_lit_str(&mut self, literal: &'ast syn::LitStr) {
        self.literal(&literal.value(), syntax::place(literal.span()).0);
    }

    fn visit_lit_byte_str(&mut self, literal: &'ast syn::LitByteStr) {
        if let Ok(text) = String::from_utf8(literal.value()) {
            self.literal(&text, syntax::place(literal.span()).0);
        }
    }

    fn visit_lit_cstr(&mut self, literal: &'ast syn::LitCStr) {
        if let Ok(text) = literal.value().into_string() {
            self.literal(&text, syntax::place(literal.span()).0);
        }
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        let word = mac
            .path
            .segments
            .last()
            .map_or_default(|last| syntax::unraw(&last.ident));
        if self.catalogue && word == CATALOGUE {
            return;
        }
        self.made(&word, mac.tokens.clone(), mac.bang_token.span);
        self.tokens(mac.tokens.clone());
    }
}

/// Whether `path`, a file of `member`'s, is one of the journal's catalogue:
/// `member` is [`JOURNAL`] and the file lies in its [`CATALOGUE_FILES`].
fn is_catalogue(member: &Member, path: &str) -> bool {
    member.name == JOURNAL
        && path
            .strip_prefix(member.directory.as_str())
            .and_then(|within| within.strip_prefix('/'))
            .is_some_and(|within| within.starts_with(CATALOGUE_FILES))
}

/// The names each member's production code spells, by its directory, and
/// the findings of the sources that could not be read.
fn spelled_by_crate(
    tree: &Tree,
    workspace: &Workspace,
    findings: &mut Vec<Finding>,
) -> BTreeMap<String, Vec<Spelled>> {
    let mut spelled: BTreeMap<String, Vec<Spelled>> = BTreeMap::new();
    for (path, bytes) in tree.under(&["crates/"]) {
        let Some(member) = workspace.holding(path) else {
            continue;
        };
        if !is_rust(path) || !is_production(path) {
            continue;
        }
        let file = match syntax::read(path, bytes, ID) {
            Ok(file) => file,
            Err(unread) => {
                findings.push(unread);
                continue;
            }
        };
        let mut spelling = Spelling {
            path,
            catalogue: is_catalogue(member, path),
            found: Vec::new(),
        };
        spelling.visit_file(&file);
        spelled
            .entry(member.directory.clone())
            .or_default()
            .extend(spelling.found);
    }
    spelled
}

/// The members `member`'s build links, itself first, each once: its
/// normal dependencies within the workspace, and theirs -- the [`LISTS`]
/// aside.
fn reached<'w>(workspace: &'w Workspace, member: &'w Member) -> Vec<&'w Member> {
    let mut reached: Vec<&Member> = Vec::new();
    let mut open = vec![member];
    while let Some(next) = open.pop() {
        if LISTS.contains(&next.name.as_str())
            || reached.iter().any(|known| known.name == next.name)
        {
            continue;
        }
        reached.push(next);
        open.extend(
            workspace
                .edges(next)
                .into_iter()
                .filter(|(kind, _)| *kind == "normal")
                .map(|(_, linked)| linked),
        );
    }
    reached
}

/// The program that serves `name`, among `programs`: the one whose served
/// name answers for it, the longest such.
fn server<'p, 'w>(programs: &'p [Program<'w>], name: &str) -> Option<(&'p Program<'w>, &'p str)> {
    programs
        .iter()
        .flat_map(|program| {
            program
                .serves
                .iter()
                .map(move |served| (program, served.as_str()))
        })
        .filter(|(_, served)| answers(served, name))
        .max_by_key(|(_, served)| served.len())
}

/// The programs the atomos Desktop root takes, by name: the closure of the
/// carried programs it takes as roots along `needs`, as the table derives
/// it (`atomos_programs::desktop`).
fn taken<'p>(programs: &'p [Program<'_>]) -> BTreeSet<&'p str> {
    let mut reached = BTreeSet::new();
    let mut open: Vec<&str> = programs
        .iter()
        .filter(|program| program.carried && program.root)
        .map(|program| program.member.name.as_str())
        .collect();
    while let Some(next) = open.pop() {
        if reached.insert(next) {
            open.extend(
                programs
                    .iter()
                    .filter(|program| program.member.name == next)
                    .flat_map(|program| program.needs.iter().map(String::as_str)),
            );
        }
    }
    reached
}

/// The finding of `program`'s manifest that says `message`.
fn finding(program: &Program<'_>, message: String) -> Finding {
    Finding {
        path: program.member.path(),
        line: 0,
        column: 0,
        rule: ID,
        message,
    }
}

/// Every name two programs declare served: a finding of each but the first.
fn served_twice(programs: &[Program<'_>]) -> Vec<Finding> {
    let mut first: BTreeMap<&str, &str> = BTreeMap::new();
    let mut findings = Vec::new();
    for program in programs {
        for served in &program.serves {
            let name = program.member.name.as_str();
            if let Some(other) = first.insert(served, name) {
                findings.push(finding(
                    program,
                    format!(
                        "{name} declares that it serves {served}, which {other} \
                         serves too: a name has one server"
                    ),
                ));
            }
        }
    }
    findings
}

/// Every name atomos takes on that `program`'s code `asked` and no program
/// of `programs` serves, a finding each, where it is first spelled.
fn unserved(program: &Program<'_>, programs: &[Program<'_>], asked: &[&Spelled]) -> Vec<Finding> {
    let name = program.member.name.as_str();
    let mut first: BTreeMap<&str, &Spelled> = BTreeMap::new();
    for spelled in asked {
        if let Some(adopted) = adopted_of(&spelled.name)
            && server(programs, &spelled.name).is_none()
        {
            first.entry(adopted).or_insert(spelled);
        }
    }
    first
        .iter()
        .map(|(adopted, spelled)| {
            finding(
                program,
                format!(
                    "{name}, which an image carries, asks {} ({}:{}), which no program of \
                     atomos's serves: {adopted} is asked only once the program that serves it \
                     declares it in `serves`",
                    spelled.name, spelled.path, spelled.line
                ),
            )
        })
        .collect()
}

/// What is wrong where `program`, which an image carries, asks `spelled`,
/// a name `server` -- named `server_name` -- serves: an image that lays the
/// one without the other, unless `program` waits for it; or none.
fn unlaid(
    program: &Program<'_>,
    taken: &BTreeSet<&str>,
    server_name: &str,
    server: &Program<'_>,
    spelled: &Spelled,
) -> Option<String> {
    let name = program.member.name.as_str();
    let asked = format!("{} ({}:{})", spelled.name, spelled.path, spelled.line);
    let waited = program
        .waits
        .iter()
        .any(|(waited, _)| waited == server_name);
    if let Some((decision, row)) = &server.preview
        && !waited
    {
        Some(format!(
            "{name}, which an image carries, asks {asked}, which {server_name} serves, and only \
             a test image's preview carries {server_name} (decision {decision}): name in \
             {name}'s `waits` the roadmap row that ends the preview, {row}"
        ))
    } else if !server.carried && !waited {
        let otherwise = if program.chosen {
            format!("or carry no {name} (`carried = false`) until an image carries it")
        } else {
            "or name in its `waits` the roadmap row that lays it".to_owned()
        };
        Some(format!(
            "{name}, which an image carries, asks {asked}, which {server_name} serves, and no \
             image carries {server_name}: take it into every image that carries {name} by \
             `needs`, {otherwise}"
        ))
    } else if server.ordinary() && taken.contains(name) && !taken.contains(server_name) {
        Some(format!(
            "{name}, which the atomos Desktop root takes, asks {asked}, which {server_name} \
             serves, and the root does not take {server_name}: name it in {name}'s `needs`"
        ))
    } else {
        None
    }
}

/// What the rule finds of `program`, among `programs`: its declarations
/// that are not so, and every service it asks that an image laying it
/// would not lay.
fn judged(
    program: &Program<'_>,
    programs: &[Program<'_>],
    taken: &BTreeSet<&str>,
    asked: &[&Spelled],
    rows: Option<&BTreeMap<String, Option<String>>>,
) -> Vec<Finding> {
    let name = program.member.name.as_str();
    let mut findings: Vec<Finding> = program
        .unread
        .iter()
        .map(|unread| {
            finding(
                program,
                format!("{name} declares {unread}, in [package.metadata.atomos]"),
            )
        })
        .collect();
    for served in &program.declared {
        let spelt = asked.iter().any(|spelled| answers(served, &spelled.name));
        if !spelt {
            findings.push(finding(
                program,
                format!(
                    "{name} declares that it serves {served}, which no code it \
                     builds spells: `serves` names what the program owns or listens as"
                ),
            ));
        }
    }
    let mut servers: BTreeMap<&str, (&Program<'_>, &Spelled)> = BTreeMap::new();
    for spelled in asked {
        if let Some((server, _)) = server(programs, &spelled.name)
            && server.member.name != name
        {
            servers
                .entry(server.member.name.as_str())
                .or_insert((server, spelled));
        }
    }
    if program.carried {
        findings.extend(unserved(program, programs, asked));
        findings.extend(
            servers
                .iter()
                .filter_map(|(server_name, (server, spelled))| {
                    unlaid(program, taken, server_name, server, spelled)
                        .map(|message| finding(program, message))
                }),
        );
    }
    for (waited, row) in &program.waits {
        if program.carried && program.chosen {
            findings.push(finding(
                program,
                format!(
                    "{name}, an app the atomos Desktop root takes by its `set`, waits for \
                     {waited}: an app is carried with the programs whose names it asks or by no \
                     image (D-20261227-1526-22): take {waited} along by `needs`, or carry no \
                     {name} (`carried = false`) until an image carries {waited}"
                ),
            ));
            continue;
        }
        let message = match programs.iter().find(|other| other.member.name == *waited) {
            None => Some(format!("{name} waits for {waited}, no program of atomos's")),
            Some(_) if !program.carried => Some(format!(
                "{name} waits for {waited}, and no image carries {name} either: `waits` is a \
                 carried program's"
            )),
            Some(other) if other.ordinary() => Some(format!(
                "{name} waits for {waited}, which an image carries: `needs` takes it along"
            )),
            Some(_) if !servers.contains_key(waited.as_str()) => Some(format!(
                "{name} waits for {waited}, whose names no code {name} builds spells"
            )),
            Some(_) => None,
        };
        findings.extend(message.map(|message| finding(program, message)));
        let until = format!("{name} waits for {waited} until {row}");
        findings.extend(row_wrong(&until, waited, row, rows).map(|wrong| finding(program, wrong)));
    }
    findings
}

/// What the rule finds of `program`, among `programs`, of a test image's
/// preview: a need of a program only a preview carries, by a program an
/// ordinary image carries; and, of a preview, the Desktop root taking it,
/// a decision `decisions` holds no record of, and a row not one the work
/// still ends it by.
fn previewed(
    program: &Program<'_>,
    programs: &[Program<'_>],
    taken: &BTreeSet<&str>,
    decisions: &BTreeSet<String>,
    rows: Option<&BTreeMap<String, Option<String>>>,
) -> Vec<Finding> {
    let name = program.member.name.as_str();
    let mut findings = Vec::new();
    if program.ordinary() {
        for needed in &program.needs {
            let preview = programs
                .iter()
                .find(|other| other.member.name == *needed)
                .and_then(|other| other.preview.as_ref());
            if let Some((decision, row)) = preview {
                findings.push(finding(
                    program,
                    format!(
                        "{name} needs {needed}, which only a test image's preview carries \
                         (decision {decision}): the need would lay it in every image that \
                         carries {name} -- name it in {name}'s `waits` with {row}, never in its \
                         `needs`"
                    ),
                ));
            }
        }
    }
    let Some((decision, row)) = &program.preview else {
        return findings;
    };
    if taken.contains(name) {
        findings.push(finding(
            program,
            format!(
                "{name} is carried by a test image's preview alone (decision {decision}), and the \
                 atomos Desktop root takes it: no ordinary image's set holds a preview"
            ),
        ));
    }
    if !decisions.contains(decision) {
        findings.push(finding(
            program,
            format!(
                "{name} is carried by a test image's preview by decision {decision}, which \
                 {DECISIONS} holds no record of"
            ),
        ));
    }
    let until = format!("{name} is carried by a test image's preview until {row}");
    findings.extend(row_wrong(&until, name, row, rows).map(|wrong| finding(program, wrong)));
    findings
}

/// The numbers of the decisions `tree` records, each a file
/// `docs/decisions/<number>-<title>.md`.
fn decisions(tree: &Tree) -> BTreeSet<String> {
    tree.under(&[DECISIONS])
        .filter_map(|(path, _)| {
            let file = path.strip_prefix(DECISIONS)?;
            let (number, _) = file.split_once('-')?;
            (!file.contains('/') && syntax::has_extension(file, "md")).then(|| number.to_owned())
        })
        .collect()
}

/// What is wrong with `row`, the roadmap row an entry of `waits` -- said
/// `until`, its program waiting for `waited` -- names, among the roadmap's
/// `rows`: no row's id, no row the roadmap holds, a row with no share
/// done, or a row built.
fn row_wrong(
    until: &str,
    waited: &str,
    row: &str,
    rows: Option<&BTreeMap<String, Option<String>>>,
) -> Option<String> {
    if !is_id(row) {
        return Some(format!(
            "{until}, which is no roadmap row, written M<milestone>.<item>"
        ));
    }
    let Some(rows) = rows else {
        return Some(format!(
            "{until}, and {ROADMAP}, which holds the row, is not there"
        ));
    };
    let Some(done) = rows.get(row) else {
        return Some(format!(
            "{until}, which the roadmap does not hold: name the row whose work lays {waited}"
        ));
    };
    let Some(done) = done else {
        return Some(format!(
            "{until}, which has no Done column: give the row its Days, Done and Source columns"
        ));
    };
    match done.parse::<u32>() {
        Err(_) => Some(format!(
            "{until}, whose Done column says no share: {done}: give the row its share, a whole \
             number of per cent"
        )),
        Ok(share) if share >= BUILT_SHARE => Some(format!(
            "{until}, which is built ({share} %): take {waited} along by `needs`, or name the \
             row whose work still lays it"
        )),
        Ok(_) => None,
    }
}

/// Every program an image carries that asks a service no image carries,
/// unless it waits for it, and every program the Desktop root takes that
/// asks a service the root does not take; every need of a program only a
/// test image's preview carries, and every such preview the root takes;
/// and every declaration of what a program serves, waits for or is a
/// preview by that is not so.
fn check(tree: &Tree) -> Vec<Finding> {
    let workspace = workspace::read(tree);
    let mut findings = Vec::new();
    let spelled = spelled_by_crate(tree, &workspace, &mut findings);
    let programs: Vec<Program<'_>> = workspace.members.iter().filter_map(program).collect();
    let taken = taken(&programs);
    let rows = tree
        .file(ROADMAP)
        .map(|text| done(&String::from_utf8_lossy(text)));
    let decisions = decisions(tree);
    findings.extend(served_twice(&programs));
    for program in &programs {
        let asked: Vec<&Spelled> = reached(&workspace, program.member)
            .into_iter()
            .flat_map(|member| spelled.get(&member.directory).into_iter().flatten())
            .collect();
        findings.extend(judged(program, &programs, &taken, &asked, rows.as_ref()));
        findings.extend(previewed(
            program,
            &programs,
            &taken,
            &decisions,
            rows.as_ref(),
        ));
    }
    findings.sort();
    findings.dedup();
    findings
}

/// The root manifest of the cases' workspace: an app, the model it links,
/// the host service it asks, a session's service, and a library of tests.
const ROOT: (&str, &str) = (
    "Cargo.toml",
    "[workspace]\nmembers = [\"crates/atomos-alpha\", \"crates/atomos-alpha-model\", \
     \"crates/atomos-alpha-host\", \"crates/atomos-beta\", \"crates/atomos-gamma\"]\n",
);

/// The app: carried, linking its model, which spells its host's name.
const APP: (&str, &str) = (
    "crates/atomos-alpha/Cargo.toml",
    "[package]\nname = \"atomos-alpha\"\n\n[package.metadata.atomos]\n\
     identifier = \"de.ts13.atomos.Alpha\"\nrole = \"app\"\n\n[dependencies]\n\
     atomos-alpha-model = { path = \"../atomos-alpha-model\" }\n",
);

/// The app, needing its host, so that an image that lays it lays the host.
const APP_NEEDING: (&str, &str) = (
    "crates/atomos-alpha/Cargo.toml",
    "[package]\nname = \"atomos-alpha\"\n\n[package.metadata.atomos]\n\
     identifier = \"de.ts13.atomos.Alpha\"\nneeds = [\"atomos-alpha-host\"]\nrole = \"app\"\n\n\
     [dependencies]\natomos-alpha-model = { path = \"../atomos-alpha-model\" }\n",
);

/// The app's code, which spells its own name.
const APP_CODE: (&str, &str) = (
    "crates/atomos-alpha/src/main.rs",
    "const ID: &str = \"de.ts13.atomos.Alpha\";\nfn main() {}\n",
);

/// The model, no program, which spells the host's name by the namespace's
/// macro.
const MODEL: (&str, &str) = (
    "crates/atomos-alpha-model/Cargo.toml",
    "[package]\nname = \"atomos-alpha-model\"\n",
);

/// The model's code.
const MODEL_CODE: (&str, &str) = (
    "crates/atomos-alpha-model/src/lib.rs",
    "pub const NAME: ReverseDomainName = atomos_namespace::name!(\"AlphaHost\");\n\
     pub const INTERFACE: &str = atomos_namespace::reverse_domain!(\"AlphaHost\", \"Open\");\n",
);

/// The host, which no image carries.
const HOST: (&str, &str) = (
    "crates/atomos-alpha-host/Cargo.toml",
    "[package]\nname = \"atomos-alpha-host\"\n\n[package.metadata.atomos]\ncarried = false\n\
     identifier = \"de.ts13.atomos.AlphaHost\"\nrole = \"service\"\n\n[dependencies]\n\
     atomos-alpha-model = { path = \"../atomos-alpha-model\" }\n",
);

/// The host's code.
const HOST_CODE: (&str, &str) = ("crates/atomos-alpha-host/src/main.rs", "fn main() {}\n");

/// The host, carried.
const HOST_CARRIED: (&str, &str) = (
    "crates/atomos-alpha-host/Cargo.toml",
    "[package]\nname = \"atomos-alpha-host\"\n\n[package.metadata.atomos]\n\
     identifier = \"de.ts13.atomos.AlphaHost\"\nrole = \"service\"\n\n[dependencies]\n\
     atomos-alpha-model = { path = \"../atomos-alpha-model\" }\n",
);

/// A session's service no image carries, serving a Varlink interface by a
/// socket, and a name beneath one of the app's.
const SERVICE: (&str, &str) = (
    "crates/atomos-beta/Cargo.toml",
    "[package]\nname = \"atomos-beta\"\n\n[package.metadata.atomos]\ncarried = false\n\
     role = \"service\"\n\
     serves = [\"de.ts13.atomos.Beta\", \"de.ts13.atomos.Alpha.Beta\"]\n",
);

/// The service's code, spelling what it serves.
const SERVICE_CODE: (&str, &str) = (
    "crates/atomos-beta/src/main.rs",
    "const SOCKET: &str = atomos_namespace::varlink_socket!(\"atomos-beta\", \"Beta\");\n\
     const OTHER: &str = \"de.ts13.atomos.Alpha.Beta\";\nfn main() {}\n",
);

/// A carried program that asks the service by its socket and by the name
/// beneath the app's, in literals and in a macro's tokens.
const CLIENT: (&str, &str) = (
    "crates/atomos-gamma/Cargo.toml",
    "[package]\nname = \"atomos-gamma\"\n\n[package.metadata.atomos]\nrole = \"service\"\n",
);

/// The client's code.
const CLIENT_CODE: (&str, &str) = (
    "crates/atomos-gamma/src/main.rs",
    "fn main() { connect(\"/run/atomos-beta/de.ts13.atomos.Beta\"); \
     call!(b\"de.ts13.atomos.Alpha.Beta.Get\"); }\n",
);

/// The client, waiting for the service.
const CLIENT_WAITING: (&str, &str) = (
    "crates/atomos-gamma/Cargo.toml",
    "[package]\nname = \"atomos-gamma\"\n\n[package.metadata.atomos]\nrole = \"service\"\n\
     waits = { atomos-beta = \"M22.72\" }\n",
);

/// The client's code asking nothing in its product: the names in its tests,
/// its doc comments and a file of its tests.
const CLIENT_TESTS_ONLY: (&str, &str) = (
    "crates/atomos-gamma/src/main.rs",
    "/// Not \"de.ts13.atomos.Beta\", which no image carries.\nfn main() {}\n\
     #[cfg(test)]\nmod tests {\n    const B: &str = \"de.ts13.atomos.Beta\";\n}\n\
     #[test]\nfn asks() { let _ = \"de.ts13.atomos.Alpha.Beta\"; }\n",
);

/// The client's code asking a name atomos takes on, and one beneath it,
/// and spelling a name that only begins as one does.
const ADOPTING_CODE: (&str, &str) = (
    "crates/atomos-gamma/src/main.rs",
    "fn main() { call(\"org.freedesktop.FileManager1\", \"ShowItems\"); \
     call!(b\"org.freedesktop.FileManager1.ShowItems\"); \
     let _ = \"org.freedesktop.FileManager10\"; }\n",
);

/// A carried program serving the name atomos takes on.
const ADOPTED_SERVER: (&str, &str) = (
    "crates/atomos-beta/Cargo.toml",
    "[package]\nname = \"atomos-beta\"\n\n[package.metadata.atomos]\nrole = \"app\"\n\
     serves = [\"org.freedesktop.FileManager1\"]\n",
);

/// The server's code, spelling the name it serves.
const ADOPTED_SERVER_CODE: (&str, &str) = (
    "crates/atomos-beta/src/main.rs",
    "const NAME: &str = \"org.freedesktop.FileManager1\";\nfn main() {}\n",
);

/// The roadmap of the cases: a row not built, one built, and one with no
/// share done.
const ROWS: (&str, &str) = (
    ROADMAP,
    "| ID | Item | Days | Done | Source |\n|---|---|---|---|---|\n\
     | M22.72 | The settings daemon in every image | 5 | 0 | owner |\n\
     | M22.12 | The top bar | 5 | 95 | owner |\n\
     | M22.13 | The calendar | 2 | ? | owner |\n",
);

/// The service, carried by a test image's preview alone until a row not
/// built.
const PREVIEW: (&str, &str) = (
    "crates/atomos-beta/Cargo.toml",
    "[package]\nname = \"atomos-beta\"\n\n[package.metadata.atomos]\n\
     preview = { decision = \"0338\", until = \"M22.72\" }\nrole = \"service\"\n\
     serves = [\"de.ts13.atomos.Beta\", \"de.ts13.atomos.Alpha.Beta\"]\n",
);

/// The record of the decision that makes the preview.
const RECORD: (&str, &str) = (
    "docs/decisions/0338-the-preview.md",
    "# 0338. The preview\n",
);

/// A portal of the session's, a standard's names its own -- the portal's
/// bus name and a request's interface, beneath which its answer's signal
/// lies -- which no image carries.
const PORTAL: (&str, &str) = (
    "crates/atomos-beta/Cargo.toml",
    "[package]\nname = \"atomos-beta\"\n\n[package.metadata.atomos]\ncarried = false\n\
     role = \"service\"\n\
     serves = [\"org.freedesktop.portal.Desktop\", \"org.freedesktop.portal.Request\"]\n",
);

/// The portal, carried.
const PORTAL_CARRIED: (&str, &str) = (
    "crates/atomos-beta/Cargo.toml",
    "[package]\nname = \"atomos-beta\"\n\n[package.metadata.atomos]\nrole = \"service\"\n\
     serves = [\"org.freedesktop.portal.Desktop\", \"org.freedesktop.portal.Request\"]\n",
);

/// The portal's code, spelling what it serves.
const PORTAL_CODE: (&str, &str) = (
    "crates/atomos-beta/src/main.rs",
    "const NAME: &str = \"org.freedesktop.portal.Desktop\";\n\
     const REQUEST: &str = \"org.freedesktop.portal.Request\";\nfn main() {}\n",
);

/// A service an image carries declaring it serves freedesktop.org's
/// namespace by itself, whose code (`PORTAL_CODE`) spells only names
/// beneath it.
const BARE: (&str, &str) = (
    "crates/atomos-beta/Cargo.toml",
    "[package]\nname = \"atomos-beta\"\n\n[package.metadata.atomos]\nrole = \"service\"\n\
     serves = [\"org.freedesktop\"]\n",
);

/// An app a person chooses, by its set, asking the portal by its bus name,
/// a request's answer beneath the portal's interface, an interface no
/// program of atomos's serves and the bus's own name, which the software
/// atomos adopts serves.
const CHOSEN_APP_CODE: (&str, &str) = (
    "crates/atomos-alpha/src/main.rs",
    "const PORTAL: &str = \"org.freedesktop.portal.Desktop\";\n\
     const ANSWER: &str = \"org.freedesktop.portal.Request.Response\";\n\
     const CAMERA: &str = \"org.freedesktop.portal.Camera\";\n\
     const DRIVER: &str = \"org.freedesktop.DBus\";\nfn main() {}\n",
);

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "every program an image carries is carried with every program that serves a name \
            within atomos's namespace or a standard's its code asks, or -- unless it is an app a \
            person chooses -- waits for it until a roadmap row not yet built while no image \
            carries it, a program only a test image's preview carries is waited for and never \
            needed, and no ordinary image's set holds it; a name atomos takes on is asked only \
            where a program serves it; and every name a program declares it serves is one its \
            code spells",
    verifies: &[],
    // Positive (decision 0279): what each program's code asks matched to
    // what the programs serve and carry, and the declarations of serving
    // and waiting matched to the code, both ways.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::Tree,
    places: PLACES,
    reads: Reads::Rust,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a carried app whose model spells the name of a host no image carries",
            files: &[ROOT, APP, APP_CODE, MODEL, MODEL_CODE, HOST, HOST_CODE],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/Cargo.toml",
                line: 0,
                says: "atomos-alpha, which an image carries, asks de.ts13.atomos.AlphaHost (crates/atomos-alpha-model/src/lib.rs:1), which atomos-alpha-host serves, and no image",
            }]),
        },
        Breaker {
            name: "a carried program asking a service no image carries by its socket and by a \
                   name beneath another program's, in a byte string in a macro's tokens",
            files: &[ROOT, SERVICE, SERVICE_CODE, CLIENT, CLIENT_CODE],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-gamma/Cargo.toml",
                line: 0,
                says: "atomos-gamma, which an image carries, asks de.ts13.atomos.Beta (crates/atomos-gamma/src/main.rs:1), which atomos-beta serves, and no image carries atomos-beta:",
            }]),
        },
        Breaker {
            name: "a program waiting for a service an image carries",
            files: &[
                ROOT,
                APP_NEEDING,
                APP_CODE,
                MODEL,
                MODEL_CODE,
                HOST_CARRIED,
                HOST_CODE,
                (
                    "crates/atomos-gamma/Cargo.toml",
                    "[package]\nname = \"atomos-gamma\"\n\n[package.metadata.atomos]\n\
                     role = \"service\"\nwaits = { atomos-alpha-host = \"M22.72\" }\n\n\
                     [dependencies]\natomos-alpha-model = { path = \"../atomos-alpha-model\" }\n",
                ),
                ("crates/atomos-gamma/src/main.rs", "fn main() {}\n"),
                ROWS,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-gamma/Cargo.toml",
                line: 0,
                says: "atomos-gamma waits for atomos-alpha-host, which an image carries: `needs` takes it along",
            }]),
        },
        Breaker {
            name: "a program waiting for a service its product does not ask",
            files: &[
                ROOT,
                SERVICE,
                SERVICE_CODE,
                CLIENT_WAITING,
                CLIENT_TESTS_ONLY,
                ROWS,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-gamma/Cargo.toml",
                line: 0,
                says: "atomos-gamma waits for atomos-beta, whose names no code atomos-gamma builds spells",
            }]),
        },
        Breaker {
            name: "a program waiting for no program of atomos's",
            files: &[
                ROOT,
                (
                    "crates/atomos-gamma/Cargo.toml",
                    "[package]\nname = \"atomos-gamma\"\n\n[package.metadata.atomos]\n\
                     role = \"service\"\nwaits = { atomos-delta = \"M22.72\" }\n",
                ),
                ("crates/atomos-gamma/src/main.rs", "fn main() {}\n"),
                ROWS,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-gamma/Cargo.toml",
                line: 0,
                says: "atomos-gamma waits for atomos-delta, no program of atomos's",
            }]),
        },
        Breaker {
            name: "a program no image carries waiting for another",
            files: &[
                ROOT,
                SERVICE,
                SERVICE_CODE,
                (
                    "crates/atomos-gamma/Cargo.toml",
                    "[package]\nname = \"atomos-gamma\"\n\n[package.metadata.atomos]\n\
                     carried = false\nrole = \"service\"\nwaits = { atomos-beta = \"M22.72\" }\n",
                ),
                CLIENT_CODE,
                ROWS,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-gamma/Cargo.toml",
                line: 0,
                says: "atomos-gamma waits for atomos-beta, and no image carries atomos-gamma either: `waits` is a carried program's",
            }]),
        },
        Breaker {
            name: "a name declared served that the program's code does not spell",
            files: &[
                ROOT,
                (
                    "crates/atomos-beta/Cargo.toml",
                    "[package]\nname = \"atomos-beta\"\n\n[package.metadata.atomos]\n\
                     role = \"service\"\n\
                     serves = [\"de.ts13.atomos.Beta\", \"de.ts13.atomos.Epsilon\"]\n",
                ),
                SERVICE_CODE,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-beta/Cargo.toml",
                line: 0,
                says: "atomos-beta declares that it serves de.ts13.atomos.Epsilon, which no code it builds spells: `serves` names what the program owns or listens as",
            }]),
        },
        Breaker {
            name: "a declaration of a form the rule cannot read",
            files: &[
                ROOT,
                (
                    "crates/atomos-beta/Cargo.toml",
                    "[package]\nname = \"atomos-beta\"\n\n[package.metadata.atomos]\n\
                     carried = \"no\"\nidentifier = 1\nrole = \"service\"\n\
                     serves = [\"Beta\", 2]\nwaits = { atomos-alpha = 3 }\n",
                ),
                SERVICE_CODE,
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-beta/Cargo.toml",
                    line: 0,
                    says: "atomos-beta declares `carried`, which is true or false, in [package.metadata.atomos]",
                },
                Expected {
                    path: "crates/atomos-beta/Cargo.toml",
                    line: 0,
                    says: "atomos-beta declares `identifier`, which is a string, in [package.metadata.atomos]",
                },
                Expected {
                    path: "crates/atomos-beta/Cargo.toml",
                    line: 0,
                    says: "atomos-beta declares `serves` \"Beta\", which is a name within atomos's namespace or a standard's, written whole, in [package.metadata.atomos]",
                },
                Expected {
                    path: "crates/atomos-beta/Cargo.toml",
                    line: 0,
                    says: "atomos-beta declares `serves` 2, which is a name within atomos's namespace or a standard's, written whole, in [package.metadata.atomos]",
                },
                Expected {
                    path: "crates/atomos-beta/Cargo.toml",
                    line: 0,
                    says: "atomos-beta declares `waits` atomos-alpha = 3, which is a roadmap row's id, in [package.metadata.atomos]",
                },
            ]),
        },
        Breaker {
            name: "a declaration whose lists are no lists",
            files: &[
                ROOT,
                (
                    "crates/atomos-beta/Cargo.toml",
                    "[package]\nname = \"atomos-beta\"\n\n[package.metadata.atomos]\n\
                     role = \"service\"\nserves = \"Beta\"\nwaits = \"atomos-alpha\"\n",
                ),
                SERVICE_CODE,
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-beta/Cargo.toml",
                    line: 0,
                    says: "atomos-beta declares `serves`, which is strings, in [package.metadata.atomos]",
                },
                Expected {
                    path: "crates/atomos-beta/Cargo.toml",
                    line: 0,
                    says: "atomos-beta declares `waits`, which is a table of programs' rows, in [package.metadata.atomos]",
                },
            ]),
        },
        Breaker {
            name: "a program's source that does not parse",
            files: &[
                ROOT,
                CLIENT,
                ("crates/atomos-gamma/src/main.rs", "fn main( {"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-gamma/src/main.rs",
                line: 0,
                says: "is no Rust the rule can read (line 1, column 10: cannot parse string into token stream; the compiler refuses it too)",
            }]),
        },
        Breaker {
            name: "a carried app whose host an image carries but the app does not need",
            files: &[
                ROOT,
                APP,
                APP_CODE,
                MODEL,
                MODEL_CODE,
                HOST_CARRIED,
                HOST_CODE,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/Cargo.toml",
                line: 0,
                says: "atomos-alpha, which the atomos Desktop root takes, asks de.ts13.atomos.AlphaHost (crates/atomos-alpha-model/src/lib.rs:1), which atomos-alpha-host serves, and",
            }]),
        },
        Breaker {
            name: "two programs declaring one name served",
            files: &[
                ROOT,
                SERVICE,
                SERVICE_CODE,
                (
                    "crates/atomos-gamma/Cargo.toml",
                    "[package]\nname = \"atomos-gamma\"\n\n[package.metadata.atomos]\n\
                     carried = false\nrole = \"service\"\nserves = [\"de.ts13.atomos.Beta\"]\n",
                ),
                CLIENT_CODE,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-gamma/Cargo.toml",
                line: 0,
                says: "atomos-gamma declares that it serves de.ts13.atomos.Beta, which atomos-beta serves too: a name has one server",
            }]),
        },
        Breaker {
            name: "a carried program asking, in plain byte and C strings, a name beneath a \
                   carried app's that a service no image carries serves",
            files: &[
                ROOT,
                APP,
                APP_CODE,
                SERVICE,
                SERVICE_CODE,
                CLIENT,
                (
                    "crates/atomos-gamma/src/main.rs",
                    "fn main() {\n    let _ = b\"de.ts13.atomos.Alpha.Beta.Get\";\n    \
                     let _ = c\"de.ts13.atomos.Alpha.Beta.Set\";\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-gamma/Cargo.toml",
                line: 0,
                says: "atomos-gamma, which an image carries, asks de.ts13.atomos.Alpha.Beta.Get (crates/atomos-gamma/src/main.rs:2), which atomos-beta serves, and no image carries",
            }]),
        },
        Breaker {
            name: "a carried program the Desktop root takes by `desktop` whose host an image \
                   carries but it does not need",
            files: &[
                ROOT,
                (
                    "crates/atomos-alpha/Cargo.toml",
                    "[package]\nname = \"atomos-alpha\"\n\n[package.metadata.atomos]\n\
                     desktop = true\nrole = \"service\"\n\n[dependencies]\n\
                     atomos-alpha-model = { path = \"../atomos-alpha-model\" }\n",
                ),
                ("crates/atomos-alpha/src/main.rs", "fn main() {}\n"),
                MODEL,
                MODEL_CODE,
                HOST_CARRIED,
                HOST_CODE,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/Cargo.toml",
                line: 0,
                says: "atomos-alpha, which the atomos Desktop root takes, asks de.ts13.atomos.AlphaHost (crates/atomos-alpha-model/src/lib.rs:1), which atomos-alpha-host serves, and",
            }]),
        },
        Breaker {
            name: "a program waiting until what is no roadmap row's id",
            files: &[
                ROOT,
                SERVICE,
                SERVICE_CODE,
                (
                    "crates/atomos-gamma/Cargo.toml",
                    "[package]\nname = \"atomos-gamma\"\n\n[package.metadata.atomos]\n\
                     role = \"service\"\nwaits = { atomos-beta = \"soon\" }\n",
                ),
                CLIENT_CODE,
                ROWS,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-gamma/Cargo.toml",
                line: 0,
                says: "atomos-gamma waits for atomos-beta until soon, which is no roadmap row, written M<milestone>.<item>",
            }]),
        },
        Breaker {
            name: "a program waiting until a row the roadmap does not hold",
            files: &[
                ROOT,
                SERVICE,
                SERVICE_CODE,
                (
                    "crates/atomos-gamma/Cargo.toml",
                    "[package]\nname = \"atomos-gamma\"\n\n[package.metadata.atomos]\n\
                     role = \"service\"\nwaits = { atomos-beta = \"M22.99\" }\n",
                ),
                CLIENT_CODE,
                ROWS,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-gamma/Cargo.toml",
                line: 0,
                says: "atomos-gamma waits for atomos-beta until M22.99, which the roadmap does not hold: name the row whose work lays atomos-beta",
            }]),
        },
        Breaker {
            name: "a program waiting until a row built",
            files: &[
                ROOT,
                SERVICE,
                SERVICE_CODE,
                (
                    "crates/atomos-gamma/Cargo.toml",
                    "[package]\nname = \"atomos-gamma\"\n\n[package.metadata.atomos]\n\
                     role = \"service\"\nwaits = { atomos-beta = \"M22.12\" }\n",
                ),
                CLIENT_CODE,
                ROWS,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-gamma/Cargo.toml",
                line: 0,
                says: "atomos-gamma waits for atomos-beta until M22.12, which is built (95 %): take atomos-beta along by `needs`, or name the row whose work still lays it",
            }]),
        },
        Breaker {
            name: "a program waiting until a row with no share done",
            files: &[
                ROOT,
                SERVICE,
                SERVICE_CODE,
                (
                    "crates/atomos-gamma/Cargo.toml",
                    "[package]\nname = \"atomos-gamma\"\n\n[package.metadata.atomos]\n\
                     role = \"service\"\nwaits = { atomos-beta = \"M22.13\" }\n",
                ),
                CLIENT_CODE,
                ROWS,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-gamma/Cargo.toml",
                line: 0,
                says: "atomos-gamma waits for atomos-beta until M22.13, whose Done column says no share: ?: give the row its share, a whole number of per cent",
            }]),
        },
        Breaker {
            name: "a program waiting until a row of a tree without its roadmap",
            files: &[ROOT, SERVICE, SERVICE_CODE, CLIENT_WAITING, CLIENT_CODE],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-gamma/Cargo.toml",
                line: 0,
                says: "atomos-gamma waits for atomos-beta until M22.72, and docs/planning/roadmap.md, which holds the row, is not there",
            }]),
        },
        Breaker {
            name: "a carried program needing a service only a test image's preview carries, and \
                   asking it without waiting for it",
            files: &[
                ROOT,
                PREVIEW,
                SERVICE_CODE,
                (
                    "crates/atomos-gamma/Cargo.toml",
                    "[package]\nname = \"atomos-gamma\"\n\n[package.metadata.atomos]\n\
                     needs = [\"atomos-beta\"]\nrole = \"service\"\n",
                ),
                CLIENT_CODE,
                ROWS,
                RECORD,
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-gamma/Cargo.toml",
                    line: 0,
                    says: "atomos-gamma needs atomos-beta, which only a test image's preview carries (decision 0338): the need would lay it in every image that carries atomos-gamma --",
                },
                Expected {
                    path: "crates/atomos-gamma/Cargo.toml",
                    line: 0,
                    says: "atomos-gamma, which an image carries, asks de.ts13.atomos.Beta (crates/atomos-gamma/src/main.rs:1), which atomos-beta serves, and only a test image's preview",
                },
            ]),
        },
        Breaker {
            name: "a service only a test image's preview carries that the Desktop root takes, by \
                   a decision no record holds, until a row built",
            files: &[
                ROOT,
                (
                    "crates/atomos-beta/Cargo.toml",
                    "[package]\nname = \"atomos-beta\"\n\n[package.metadata.atomos]\n\
                     desktop = true\npreview = { decision = \"0001\", until = \"M22.12\" }\n\
                     role = \"service\"\n\
                     serves = [\"de.ts13.atomos.Beta\", \"de.ts13.atomos.Alpha.Beta\"]\n",
                ),
                SERVICE_CODE,
                ROWS,
                RECORD,
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-beta/Cargo.toml",
                    line: 0,
                    says: "atomos-beta is carried by a test image's preview alone (decision 0001), and the atomos Desktop root takes it: no ordinary image's set holds a preview",
                },
                Expected {
                    path: "crates/atomos-beta/Cargo.toml",
                    line: 0,
                    says: "atomos-beta is carried by a test image's preview by decision 0001, which docs/decisions/ holds no record of",
                },
                Expected {
                    path: "crates/atomos-beta/Cargo.toml",
                    line: 0,
                    says: "atomos-beta is carried by a test image's preview until M22.12, which is built (95 %): take atomos-beta along by `needs`, or name the row whose work still lays",
                },
            ]),
        },
        Breaker {
            name: "a preview of a form the rule cannot read",
            files: &[
                ROOT,
                (
                    "crates/atomos-beta/Cargo.toml",
                    "[package]\nname = \"atomos-beta\"\n\n[package.metadata.atomos]\n\
                     preview = \"M22.72\"\nrole = \"service\"\n\
                     serves = [\"de.ts13.atomos.Beta\"]\n",
                ),
                SERVICE_CODE,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-beta/Cargo.toml",
                line: 0,
                says: "atomos-beta declares `preview`, which is a table of the `decision` that makes the preview and the roadmap row it lasts `until`, in [package.metadata.atomos]",
            }]),
        },
        Breaker {
            name: "a carried app a person chooses asking a portal's name, a standard's, that a \
                   service no image carries serves",
            files: &[
                ROOT,
                (
                    "crates/atomos-alpha/Cargo.toml",
                    "[package]\nname = \"atomos-alpha\"\n\n[package.metadata.atomos]\n\
                     identifier = \"de.ts13.atomos.Alpha\"\nrole = \"app\"\nset = \"utilities\"\n",
                ),
                CHOSEN_APP_CODE,
                PORTAL,
                PORTAL_CODE,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/Cargo.toml",
                line: 0,
                says: "atomos-alpha, which an image carries, asks org.freedesktop.portal.Desktop (crates/atomos-alpha/src/main.rs:1), which atomos-beta serves, and no image carries atomos-beta: take it into every image that carries atomos-alpha by `needs`, or carry no atomos-alpha (`carried = false`) until an image carries it",
            }]),
        },
        Breaker {
            name: "an app a person chooses waiting for the service it asks, which no image \
                   carries, until a row not built",
            files: &[
                ROOT,
                (
                    "crates/atomos-alpha/Cargo.toml",
                    "[package]\nname = \"atomos-alpha\"\n\n[package.metadata.atomos]\n\
                     identifier = \"de.ts13.atomos.Alpha\"\nrole = \"app\"\nset = \"utilities\"\n\
                     waits = { atomos-beta = \"M22.72\" }\n",
                ),
                CHOSEN_APP_CODE,
                PORTAL,
                PORTAL_CODE,
                ROWS,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/Cargo.toml",
                line: 0,
                says: "atomos-alpha, an app the atomos Desktop root takes by its `set`, waits for atomos-beta: an app is carried with the programs whose names it asks or by no image (D-20261227-1526-22): take atomos-beta along by `needs`, or carry no atomos-alpha (`carried = false`) until an image carries atomos-beta",
            }]),
        },
        Breaker {
            name: "a standard's namespace by itself declared served by a program whose code \
                   spells only names beneath it",
            files: &[ROOT, BARE, PORTAL_CODE],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-beta/Cargo.toml",
                line: 0,
                says: "atomos-beta declares that it serves org.freedesktop, which no code it builds spells: `serves` names what the program owns or listens as",
            }]),
        },
        Breaker {
            name: "a carried program asking, in a string and in a macro's byte string, a name \
                   atomos takes on that no program serves",
            files: &[ROOT, CLIENT, ADOPTING_CODE],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-gamma/Cargo.toml",
                line: 0,
                says: "atomos-gamma, which an image carries, asks org.freedesktop.FileManager1 (crates/atomos-gamma/src/main.rs:1), which no program of atomos's serves:",
            }]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "a carried program asking a name atomos takes on, which a carried program \
                   declares served, and a name that only begins as it does",
            files: &[
                ROOT,
                ADOPTED_SERVER,
                ADOPTED_SERVER_CODE,
                CLIENT,
                ADOPTING_CODE,
            ],
            links: &[],
        },
        Case {
            name: "a carried program linking the table, which names every program, and the \
                   namespace, which lists GNOME's names",
            files: &[
                (
                    "Cargo.toml",
                    "[workspace]\nmembers = [\"crates/atomos-programs\", \"crates/atomos-gamma\", \
                     \"crates/atomos-beta\", \"crates/atomos-xtask\", \"crates/atomos-namespace\", \
                     \"crates/atomos-alpha\"]\n",
                ),
                (
                    "crates/atomos-namespace/Cargo.toml",
                    "[package]\nname = \"atomos-namespace\"\n",
                ),
                (
                    "crates/atomos-namespace/src/lib.rs",
                    "const GNOME: [&str; 1] = [\"org.gnome.SessionManager\"];\n",
                ),
                (
                    "crates/atomos-alpha/Cargo.toml",
                    "[package]\nname = \"atomos-alpha\"\n\n[package.metadata.atomos]\n\
                     carried = false\nrole = \"service\"\n\
                     serves = [\"org.gnome.SessionManager\"]\n",
                ),
                (
                    "crates/atomos-alpha/src/main.rs",
                    "const NAME: &str = \"org.gnome.SessionManager\";\nfn main() {}\n",
                ),
                (
                    "crates/atomos-programs/Cargo.toml",
                    "[package]\nname = \"atomos-programs\"\n",
                ),
                (
                    "crates/atomos-programs/src/table.rs",
                    "pub const BETA: &str = \"de.ts13.atomos.Beta\";\n",
                ),
                SERVICE,
                SERVICE_CODE,
                (
                    "crates/atomos-gamma/Cargo.toml",
                    "[package]\nname = \"atomos-gamma\"\n\n[package.metadata.atomos]\n\
                     identifier = \"org.example.Gamma\"\nrole = \"app\"\n\n[dependencies]\n\
                     atomos-namespace = { path = \"../atomos-namespace\" }\n\
                     atomos-programs = { path = \"../atomos-programs\" }\n",
                ),
                ("crates/atomos-gamma/src/main.rs", "fn main() {}\n"),
                (
                    "crates/atomos-xtask/Cargo.toml",
                    "[package]\nname = \"atomos-xtask\"\n\n[package.metadata.atomos]\n\
                     host = \"tool\"\n",
                ),
                (
                    "crates/atomos-xtask/src/main.rs",
                    "fn main() { let _ = \"de.ts13.atomos.Beta\"; }\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "the app with the host it asks carried and needed, and a program the Desktop \
                   root takes by `desktop` needing the same host",
            files: &[
                ROOT,
                APP_NEEDING,
                APP_CODE,
                MODEL,
                MODEL_CODE,
                HOST_CARRIED,
                HOST_CODE,
                (
                    "crates/atomos-gamma/Cargo.toml",
                    "[package]\nname = \"atomos-gamma\"\n\n[package.metadata.atomos]\n\
                     desktop = true\nneeds = [\"atomos-alpha-host\"]\nrole = \"service\"\n\n\
                     [dependencies]\natomos-alpha-model = { path = \"../atomos-alpha-model\" }\n",
                ),
                ("crates/atomos-gamma/src/main.rs", "fn main() {}\n"),
            ],
            links: &[],
        },
        Case {
            name: "a carried program waiting for the service it asks, which only a test image's \
                   preview carries",
            files: &[
                ROOT,
                PREVIEW,
                SERVICE_CODE,
                CLIENT_WAITING,
                CLIENT_CODE,
                ROWS,
                RECORD,
            ],
            links: &[],
        },
        Case {
            name: "a carried program waiting for the service it asks, which no image carries",
            files: &[
                ROOT,
                SERVICE,
                SERVICE_CODE,
                CLIENT_WAITING,
                CLIENT_CODE,
                ROWS,
            ],
            links: &[],
        },
        Case {
            name: "names in a program's tests and doc comments, and programs no image carries \
                   asking one another",
            files: &[
                ROOT,
                SERVICE,
                SERVICE_CODE,
                CLIENT,
                CLIENT_TESTS_ONLY,
                (
                    "crates/atomos-gamma/src/other.rs",
                    "const A: &[u8] = b\"\\xff\";\nconst B: &CStr = c\"plain\";\n\
                     const C: &CStr = c\"\\xff\";\n\
                     fn f() { concat!(\"de.ts13.\", 1); atomos_namespace::name!(PREFIX); \
                     atomos_namespace::reverse_domain!(\"a\", 1); \
                     x!(c\"de.ts13.atomos.\", b\"\\xff\", 2); }\n\
                     struct S;\n#[cfg(test)]\nimpl S { const B: &str = \"de.ts13.atomos.Beta\"; }\n\
                     impl S { #[test] fn t() { let _ = \"de.ts13.atomos.Beta\"; } }\n\
                     #[cfg(test)]\nconst T: &str = \"de.ts13.atomos.Beta\";\n\
                     #[cfg(test)]\nstatic U: &str = \"de.ts13.atomos.Beta\";\n\
                     impl S { #[cfg(test)] const V: &str = \"de.ts13.atomos.Beta\"; }\n\
                     #[cfg(test)]\nthread_local! { static W: &str = \"de.ts13.atomos.Beta\"; }\n\
                     trait R { #[cfg(test)] fn r() { let _ = \"de.ts13.atomos.Beta\"; } }\n\
                     #[cfg(test)]\ntrait P { fn p() { let _ = \"de.ts13.atomos.Beta\"; } }\n\
                     trait O { #[cfg(test)] const O: &str = \"de.ts13.atomos.Beta\"; }\n\
                     impl S { #[cfg(test)] m!(\"de.ts13.atomos.Beta\"); }\n\
                     fn g() { #[cfg(test)] let _ = \"de.ts13.atomos.Beta\"; }\n\
                     m! { /// Not de.ts13.atomos.Beta.\n \
                     #![doc = \"de.ts13.atomos.Beta\"] fn h() {} }\n\
                     static X: &str = \"de.ts13.atomos.Gamma\";\n\
                     impl S { const Y: &str = \"de.ts13.atomos.Gamma\"; }\n\
                     thread_local! { static Z: &str = \"de.ts13.atomos.Gamma\"; }\n\
                     trait Q { fn q() { let _ = \"de.ts13.atomos.Gamma\"; } }\n",
                ),
                (
                    "crates/atomos-gamma/tests/asking.rs",
                    "const B: &str = \"de.ts13.atomos.Beta\";\n",
                ),
                (
                    "crates/atomos-alpha-host/Cargo.toml",
                    "[package]\nname = \"atomos-alpha-host\"\n\n[package.metadata.atomos]\n\
                     carried = false\nrole = \"service\"\n",
                ),
                (
                    "crates/atomos-alpha-host/src/main.rs",
                    "const B: &str = \"de.ts13.atomos.Beta\";\nfn main() {}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "an app a person chooses carried with the portal it asks, and names of a \
                   standard's no program of atomos's declares served",
            files: &[
                ROOT,
                (
                    "crates/atomos-alpha/Cargo.toml",
                    "[package]\nname = \"atomos-alpha\"\n\n[package.metadata.atomos]\n\
                     identifier = \"de.ts13.atomos.Alpha\"\nneeds = [\"atomos-beta\"]\n\
                     role = \"app\"\nset = \"utilities\"\n",
                ),
                CHOSEN_APP_CODE,
                PORTAL_CARRIED,
                PORTAL_CODE,
            ],
            links: &[],
        },
        Case {
            name: "an app the Desktop root takes by `desktop`, whatever app is chosen, waiting \
                   for a service no image carries until a row not built",
            files: &[
                ROOT,
                (
                    "crates/atomos-gamma/Cargo.toml",
                    "[package]\nname = \"atomos-gamma\"\n\n[package.metadata.atomos]\n\
                     desktop = true\nrole = \"app\"\nwaits = { atomos-beta = \"M22.72\" }\n",
                ),
                CLIENT_CODE,
                SERVICE,
                SERVICE_CODE,
                ROWS,
            ],
            links: &[],
        },
        Case {
            name: "an app a person chooses carried, asking names beneath a standard's namespace \
                   that a program no image carries serves by itself",
            files: &[
                ROOT,
                (
                    "crates/atomos-alpha/Cargo.toml",
                    "[package]\nname = \"atomos-alpha\"\n\n[package.metadata.atomos]\n\
                     identifier = \"de.ts13.atomos.Alpha\"\nrole = \"app\"\nset = \"utilities\"\n",
                ),
                CHOSEN_APP_CODE,
                (
                    "crates/atomos-beta/Cargo.toml",
                    "[package]\nname = \"atomos-beta\"\n\n[package.metadata.atomos]\n\
                     carried = false\nrole = \"service\"\nserves = [\"org.freedesktop\"]\n",
                ),
                (
                    "crates/atomos-beta/src/main.rs",
                    "const NAME: &str = \"org.freedesktop\";\nfn main() {}\n",
                ),
            ],
            links: &[],
        },
    ]),
};

#[cfg(test)]
mod tests {
    use super::{RULE, Rule};

    /// What `rule` says of its breaker `case`, a line each, in order.
    fn said(rule: &Rule, case: usize) -> Vec<String> {
        (rule.check)(&rule.breakers.all()[case].tree())
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    /// Verifies: REQ-CI-786. Technique: partition -- a name asked through a
    /// library the program links, by a socket's path, beneath another
    /// program's name, in a byte string within a macro's tokens. Oracle:
    /// specification (§5's "Shipping"). Each finding names the program
    /// that asks, the name and where it is spelled, and the program that
    /// serves it.
    #[test]
    fn a_carried_program_asking_a_service_no_image_carries_is_refused_naming_both() {
        assert_eq!(
            said(&RULE, 0),
            [
                "crates/atomos-alpha/Cargo.toml:0:0: atomos-alpha, which an image carries, asks \
                 de.ts13.atomos.AlphaHost (crates/atomos-alpha-model/src/lib.rs:1), which \
                 atomos-alpha-host serves, and no image carries atomos-alpha-host: take it into \
                 every image that carries atomos-alpha by `needs`, or carry no atomos-alpha \
                 (`carried = false`) until an image carries it (C-SHIPPING-1)"
            ]
        );
        assert_eq!(
            said(&RULE, 1),
            [
                "crates/atomos-gamma/Cargo.toml:0:0: atomos-gamma, which an image carries, asks \
                 de.ts13.atomos.Beta (crates/atomos-gamma/src/main.rs:1), which atomos-beta \
                 serves, and no image carries atomos-beta: take it into every image that \
                 carries atomos-gamma by `needs`, or name in its `waits` the roadmap row that \
                 lays it (C-SHIPPING-1)"
            ]
        );
    }

    /// Verifies: REQ-CI-786. Technique: partition -- each way a declaration
    /// is not so. Oracle: specification (§5's "Shipping"): `waits` names a
    /// program no image carries that the carried program asks, and `serves`
    /// what the program's code spells.
    #[test]
    fn a_declaration_that_is_not_so_is_refused_naming_its_program() {
        let messages = |case: usize| -> Vec<String> {
            (RULE.check)(&RULE.breakers.all()[case].tree())
                .into_iter()
                .map(|finding| finding.message)
                .collect()
        };
        assert_eq!(
            messages(2),
            [
                "atomos-gamma waits for atomos-alpha-host, which an image carries: `needs` takes \
                 it along"
            ]
        );
        assert_eq!(
            messages(3),
            [
                "atomos-gamma waits for atomos-beta, whose names no code atomos-gamma builds \
                 spells"
            ]
        );
        assert_eq!(
            messages(4),
            ["atomos-gamma waits for atomos-delta, no program of atomos's"]
        );
        assert_eq!(
            messages(5),
            [
                "atomos-gamma waits for atomos-beta, and no image carries atomos-gamma either: \
                 `waits` is a carried program's"
            ]
        );
        assert_eq!(
            messages(6),
            [
                "atomos-beta declares that it serves de.ts13.atomos.Epsilon, which no code it \
                 builds spells: `serves` names what the program owns or listens as"
            ]
        );
        assert_eq!(
            messages(7),
            [
                "atomos-beta declares `carried`, which is true or false, in \
                 [package.metadata.atomos]",
                "atomos-beta declares `identifier`, which is a string, in \
                 [package.metadata.atomos]",
                "atomos-beta declares `serves` \"Beta\", which is a name within atomos's \
                 namespace or a standard's, written whole, in [package.metadata.atomos]",
                "atomos-beta declares `serves` 2, which is a name within atomos's namespace or \
                 a standard's, written whole, in [package.metadata.atomos]",
                "atomos-beta declares `waits` atomos-alpha = 3, which is a roadmap row's id, in \
                 [package.metadata.atomos]",
            ]
        );
        assert_eq!(
            messages(10),
            [
                "atomos-alpha, which the atomos Desktop root takes, asks de.ts13.atomos.AlphaHost \
                 (crates/atomos-alpha-model/src/lib.rs:1), which atomos-alpha-host serves, and the \
                 root does not take atomos-alpha-host: name it in atomos-alpha's `needs`"
            ]
        );
        assert_eq!(
            messages(11),
            [
                "atomos-gamma declares that it serves de.ts13.atomos.Beta, which atomos-beta \
                 serves too: a name has one server"
            ]
        );
        assert_eq!(
            messages(8),
            [
                "atomos-beta declares `serves`, which is strings, in [package.metadata.atomos]",
                "atomos-beta declares `waits`, which is a table of programs' rows, in \
                 [package.metadata.atomos]",
            ]
        );
    }

    /// Verifies: REQ-CI-786. Technique: boundary -- a name beneath two
    /// programs' served names, and a root taken by `desktop` rather than as
    /// an app. Oracle: specification (§5's "Shipping"): the longest served
    /// name the asked one lies beneath names its server; the Desktop root
    /// takes the programs declared `desktop` as it takes the apps.
    #[test]
    fn the_longest_served_name_serves_and_a_desktop_program_is_held_as_an_app() {
        let messages = |case: usize| -> Vec<String> {
            (RULE.check)(&RULE.breakers.all()[case].tree())
                .into_iter()
                .map(|finding| finding.message)
                .collect()
        };
        assert_eq!(
            messages(12),
            [
                "atomos-gamma, which an image carries, asks de.ts13.atomos.Alpha.Beta.Get \
                 (crates/atomos-gamma/src/main.rs:2), which atomos-beta serves, and no image \
                 carries atomos-beta: take it into every image that carries atomos-gamma by \
                 `needs`, or name in its `waits` the roadmap row that lays it"
            ]
        );
        assert_eq!(
            messages(13),
            [
                "atomos-alpha, which the atomos Desktop root takes, asks de.ts13.atomos.AlphaHost \
                 (crates/atomos-alpha-model/src/lib.rs:1), which atomos-alpha-host serves, and the \
                 root does not take atomos-alpha-host: name it in atomos-alpha's `needs`"
            ]
        );
    }

    /// Verifies: REQ-CI-786. Technique: partition -- each way the row an
    /// entry of `waits` names is not one the work still lays it by. Oracle:
    /// specification (§5's "Shipping"): an entry names a roadmap row the
    /// roadmap holds and does not hold built.
    #[test]
    fn a_wait_until_a_row_missing_built_or_unread_is_refused_naming_the_row() {
        let messages = |case: usize| -> Vec<String> {
            (RULE.check)(&RULE.breakers.all()[case].tree())
                .into_iter()
                .map(|finding| finding.message)
                .collect()
        };
        assert_eq!(
            messages(14),
            [
                "atomos-gamma waits for atomos-beta until soon, which is no roadmap row, written \
                 M<milestone>.<item>"
            ]
        );
        assert_eq!(
            messages(15),
            [
                "atomos-gamma waits for atomos-beta until M22.99, which the roadmap does not \
                 hold: name the row whose work lays atomos-beta"
            ]
        );
        assert_eq!(
            messages(16),
            [
                "atomos-gamma waits for atomos-beta until M22.12, which is built (95 %): take \
                 atomos-beta along by `needs`, or name the row whose work still lays it"
            ]
        );
        assert_eq!(
            messages(17),
            [
                "atomos-gamma waits for atomos-beta until M22.13, whose Done column says no \
                 share: ?: give the row its share, a whole number of per cent"
            ]
        );
        assert_eq!(
            messages(18),
            [
                "atomos-gamma waits for atomos-beta until M22.72, and docs/planning/roadmap.md, \
                 which holds the row, is not there"
            ]
        );
        // A row the roadmap holds in a table with no Done column, as the
        // roadmap's reader gives it.
        let rows = std::collections::BTreeMap::from([("M22.14".to_owned(), None)]);
        assert_eq!(
            super::row_wrong(
                "atomos-gamma waits for atomos-beta until M22.14",
                "atomos-beta",
                "M22.14",
                Some(&rows)
            )
            .as_deref(),
            Some(
                "atomos-gamma waits for atomos-beta until M22.14, which has no Done column: give \
                 the row its Days, Done and Source columns"
            )
        );
    }

    /// Verifies: REQ-CI-786. Technique: partition -- a need of a preview,
    /// an ask of it unwaited, a preview the Desktop root takes, its
    /// decision unrecorded, its row built, and its declaration unread.
    /// Oracle: specification (§5's "Shipping", the coordinator's ruling of
    /// 2026-12-28 on decision 0338's preview): a program only a test
    /// image's preview carries is waited for, never needed, and no ordinary
    /// image's set holds it.
    #[test]
    fn a_preview_needed_or_taken_by_the_desktop_root_is_refused_naming_both() {
        let messages = |case: usize| -> Vec<String> {
            (RULE.check)(&RULE.breakers.all()[case].tree())
                .into_iter()
                .map(|finding| finding.message)
                .collect()
        };
        assert_eq!(
            messages(19),
            [
                "atomos-gamma needs atomos-beta, which only a test image's preview carries \
                 (decision 0338): the need would lay it in every image that carries \
                 atomos-gamma -- name it in atomos-gamma's `waits` with M22.72, never in its \
                 `needs`",
                "atomos-gamma, which an image carries, asks de.ts13.atomos.Beta \
                 (crates/atomos-gamma/src/main.rs:1), which atomos-beta serves, and only a test \
                 image's preview carries atomos-beta (decision 0338): name in atomos-gamma's \
                 `waits` the roadmap row that ends the preview, M22.72",
            ]
        );
        assert_eq!(
            messages(20),
            [
                "atomos-beta is carried by a test image's preview alone (decision 0001), and the \
                 atomos Desktop root takes it: no ordinary image's set holds a preview",
                "atomos-beta is carried by a test image's preview by decision 0001, which \
                 docs/decisions/ holds no record of",
                "atomos-beta is carried by a test image's preview until M22.12, which is built \
                 (95 %): take atomos-beta along by `needs`, or name the row whose work still \
                 lays it",
            ]
        );
        assert_eq!(
            messages(21),
            [
                "atomos-beta declares `preview`, which is a table of the `decision` that makes \
                 the preview and the roadmap row it lasts `until`, in [package.metadata.atomos]"
            ]
        );
    }

    /// Verifies: REQ-CI-786. Technique: partition -- each kind of item and
    /// literal production code spells a name in, beside each kind of test
    /// item and attribute. Oracle: specification (§5's "Shipping"): what
    /// production code spells is asked, what a test or an attribute
    /// spells is not.
    #[test]
    fn every_kind_of_production_item_and_literal_is_read_and_no_test_or_attribute() {
        let source = "static A: &str = \"de.ts13.atomos.A\";\n\
             impl S { const B: &str = \"de.ts13.atomos.B\"; }\n\
             trait C { fn c() { let _ = \"de.ts13.atomos.C\"; } }\n\
             trait D { const D: &str = \"de.ts13.atomos.D\"; }\n\
             thread_local! { static E: &str = \"de.ts13.atomos.E\"; }\n\
             impl S { m!(\"de.ts13.atomos.F\"); }\n\
             const G: &[u8] = b\"de.ts13.atomos.G\";\n\
             const H: &CStr = c\"de.ts13.atomos.H\";\n\
             const I: &str = atomos_namespace::varlink_socket!(\"atomos-i\", \"I\", \"Open\");\n\
             m! { /// de.ts13.atomos.Doc\n #[doc = \"de.ts13.atomos.Doc\"] fn j() {} }\n\
             #[doc = \"de.ts13.atomos.Doc\"]\n\
             fn k() { #[cfg(test)] let _ = \"de.ts13.atomos.Test\"; }\n\
             #[cfg(test)]\ntrait L { fn l() { let _ = \"de.ts13.atomos.Test\"; } }\n\
             trait M { #[cfg(test)] const M: &str = \"de.ts13.atomos.Test\"; }\n\
             impl S { #[cfg(test)] m!(\"de.ts13.atomos.Test\"); }\n";
        let file = syn::parse_file(source).expect("the source parses");
        let mut spelling = super::Spelling {
            path: "src/lib.rs",
            catalogue: false,
            found: Vec::new(),
        };
        syn::visit::Visit::visit_file(&mut spelling, &file);
        let found: Vec<(String, usize)> = spelling
            .found
            .into_iter()
            .map(|spelled| (spelled.name, spelled.line))
            .collect();
        assert_eq!(
            found,
            [
                ("A", 1),
                ("B", 2),
                ("C", 3),
                ("D", 4),
                ("E", 5),
                ("F", 6),
                ("G", 7),
                ("H", 8),
                ("I.Open", 9),
            ]
            .map(|(name, line)| (format!("de.ts13.atomos.{name}"), line))
        );
    }

    /// Verifies: REQ-CI-786. Technique: partition -- a name in a message of
    /// the journal's catalogue, beside one the same file asks. Oracle:
    /// specification (§5's "Shipping"): a text the journal says to a
    /// person names a service and asks nothing of it.
    #[test]
    fn a_name_the_journal_s_catalogue_says_to_a_person_is_not_asked() {
        let source = "messages! {\n\
             /// de.ts13.atomos.Doc\n\
             PORTAL_ENDED = Message {\n\
             name: \"portal-ended\",\n\
             explanation: \"org.freedesktop.portal.Desktop is held by another program\",\n\
             remedy: \"see de.ts13.atomos.Portal\",\n\
             finding: None,\n\
             };\n\
             }\n\
             const ASKED: &str = \"org.freedesktop.Notifications\";\n";
        let file = syn::parse_file(source).expect("the source parses");
        let mut spelling = super::Spelling {
            path: "crates/atomos-journal/src/message/portal.rs",
            catalogue: true,
            found: Vec::new(),
        };
        syn::visit::Visit::visit_file(&mut spelling, &file);
        let found: Vec<(String, usize)> = spelling
            .found
            .into_iter()
            .map(|spelled| (spelled.name, spelled.line))
            .collect();
        assert_eq!(found, [("org.freedesktop.Notifications".to_owned(), 10)]);
    }

    /// Verifies: REQ-CI-786. Technique: partition -- a macro named as the
    /// journal's catalogue's, spelling a portal's name a service no image
    /// carries serves: in atomos-journal's catalogue, in another file of
    /// atomos-journal's, and in another crate's file at the catalogue's
    /// path. Oracle: specification (§5's "Shipping"): only atomos-journal's
    /// own catalogue is said to a person; a macro of its name elsewhere is
    /// read, and what it spells is asked.
    #[test]
    fn a_macro_named_as_the_catalogue_s_in_another_crate_is_read_and_found() {
        const MESSAGES: &str = "messages! {\n\
             PORTAL_ENDED = Message {\n\
             explanation: \"org.freedesktop.portal.Desktop is held by another program\",\n\
             };\n\
             }\n";
        const NAMED: crate::Case = crate::Case {
            name: "a carried service whose own macro named as the journal's catalogue's spells \
                   a name a service no image carries serves",
            files: &[
                (
                    "Cargo.toml",
                    "[workspace]\nmembers = [\"crates/atomos-alpha\", \"crates/atomos-beta\", \
                     \"crates/atomos-journal\"]\n",
                ),
                (
                    "crates/atomos-alpha/Cargo.toml",
                    "[package]\nname = \"atomos-alpha\"\n\n[package.metadata.atomos]\n\
                     role = \"service\"\n",
                ),
                ("crates/atomos-alpha/src/main.rs", "fn main() {}\n"),
                ("crates/atomos-alpha/src/message/portal.rs", MESSAGES),
                super::PORTAL,
                super::PORTAL_CODE,
                (
                    "crates/atomos-journal/Cargo.toml",
                    "[package]\nname = \"atomos-journal\"\n",
                ),
                ("crates/atomos-journal/src/lib.rs", MESSAGES),
                ("crates/atomos-journal/src/message/portal.rs", MESSAGES),
            ],
            links: &[],
        };
        let tree = NAMED.tree();
        let mut unread = Vec::new();
        let mut spelled =
            super::spelled_by_crate(&tree, &crate::workspace::read(&tree), &mut unread);
        let read: Vec<(String, usize, String)> = ["crates/atomos-alpha", "crates/atomos-journal"]
            .into_iter()
            .flat_map(|directory| spelled.remove(directory).unwrap_or_default())
            .map(|spelled| (spelled.path, spelled.line, spelled.name))
            .collect();
        assert_eq!(
            unread.iter().map(ToString::to_string).collect::<Vec<_>>(),
            Vec::<String>::new()
        );
        assert_eq!(
            read,
            [
                ("crates/atomos-alpha/src/message/portal.rs", 3),
                ("crates/atomos-journal/src/lib.rs", 3),
            ]
            .map(|(path, line)| {
                (
                    path.to_owned(),
                    line,
                    "org.freedesktop.portal.Desktop".to_owned(),
                )
            })
        );
        assert_eq!(
            (RULE.check)(&tree)
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            [
                "crates/atomos-alpha/Cargo.toml:0:0: atomos-alpha, which an image carries, asks \
                 org.freedesktop.portal.Desktop (crates/atomos-alpha/src/message/portal.rs:3), \
                 which atomos-beta serves, and no image carries atomos-beta: take it into every \
                 image that carries atomos-alpha by `needs`, or name in its `waits` the roadmap \
                 row that lays it (C-SHIPPING-1)"
            ]
        );
    }

    /// Verifies: REQ-CI-786. Technique: partition -- an app a person
    /// chooses asking a standard's name served by a program no image
    /// carries, beside names of the standard no program declares; and the
    /// same app waiting for that program until a row not built. Oracle:
    /// specification (§5's "Shipping"; the owner, D-20261227-1526-22):
    /// an app is carried with the programs whose names it asks or by no
    /// image, and never waits.
    #[test]
    fn an_app_a_person_chooses_is_carried_with_its_portal_or_by_no_image() {
        assert_eq!(
            said(&RULE, 22),
            [
                "crates/atomos-alpha/Cargo.toml:0:0: atomos-alpha, which an image carries, asks \
                 org.freedesktop.portal.Desktop (crates/atomos-alpha/src/main.rs:1), which \
                 atomos-beta serves, and no image carries atomos-beta: take it into every image \
                 that carries atomos-alpha by `needs`, or carry no atomos-alpha (`carried = \
                 false`) until an image carries it (C-SHIPPING-1)"
            ]
        );
        assert_eq!(
            said(&RULE, 23),
            [
                "crates/atomos-alpha/Cargo.toml:0:0: atomos-alpha, an app the atomos Desktop \
                 root takes by its `set`, waits for atomos-beta: an app is carried with the \
                 programs whose names it asks or by no image (D-20261227-1526-22): take \
                 atomos-beta along by `needs`, or carry no atomos-alpha (`carried = false`) \
                 until an image carries atomos-beta (C-SHIPPING-1)"
            ]
        );
    }

    /// Verifies: REQ-CI-786. Technique: partition -- the name, and one
    /// beneath it, in a string and in a macro's byte string. Oracle:
    /// specification (§5's "Shipping"): a name atomos takes on is asked only
    /// where a program serves it, said once, at the first place that asks
    /// it.
    #[test]
    fn a_carried_program_asking_a_name_atomos_takes_on_that_none_serves_is_refused() {
        assert_eq!(
            said(&RULE, 25),
            [
                "crates/atomos-gamma/Cargo.toml:0:0: atomos-gamma, which an image carries, asks \
                 org.freedesktop.FileManager1 (crates/atomos-gamma/src/main.rs:1), which no \
                 program of atomos's serves: org.freedesktop.FileManager1 is asked only once the \
                 program that serves it declares it in `serves` (C-SHIPPING-1)"
            ]
        );
    }

    /// Verifies: REQ-CI-786. Technique: boundary -- a standard's namespace
    /// by itself declared served, against code that spells only names
    /// beneath it, and against an app asking names beneath it. Oracle:
    /// specification (§5's "Shipping"): a standard's namespace by
    /// itself is one service's name (BlueZ's `org.bluez`), spelled and
    /// served only as itself, never every name of the standard.
    #[test]
    fn a_standard_s_namespace_served_is_that_name_alone() {
        assert_eq!(
            said(&RULE, 24),
            [
                "crates/atomos-beta/Cargo.toml:0:0: atomos-beta declares that it serves \
                 org.freedesktop, which no code it builds spells: `serves` names what the \
                 program owns or listens as (C-SHIPPING-1)"
            ]
        );
        assert!(
            RULE.passers
                .all()
                .last()
                .is_some_and(|case| (RULE.check)(&case.tree()).is_empty()),
            "an app asking beneath org.freedesktop is not refused for the program serving it alone"
        );
        for (served, name, answers) in [
            ("org.bluez", "org.bluez", true),
            ("org.bluez", "org.bluez.Adapter1", false),
            ("org.freedesktop", "org.freedesktop.portal.Camera", false),
            ("org.gtk.Notifications", "org.gtk.Notifications", true),
            ("org.gtk.Notifications", "org.gtk.Notifications.Get", true),
            ("org.gtk.Notifications", "org.gtk.NotificationsX", false),
            ("de.ts13.atomos.Alpha", "de.ts13.atomos.Alpha.Beta", true),
        ] {
            assert_eq!(super::answers(served, name), answers, "{served} {name}");
        }
    }

    /// Verifies: REQ-CI-786. Technique: partition -- a name within atomos's
    /// namespace, within a standard's whose names are any, within one whose
    /// names are listed and listed or not, a standard's namespace alone and
    /// atomos's, and a name written without its namespace. Oracle:
    /// specification (`atomos-namespace`, decision 0319): what a program
    /// declares served is a name `ReverseDomainName` makes.
    #[test]
    fn a_name_served_is_one_within_atomos_s_namespace_or_a_standard_s() {
        for (name, servable) in [
            ("de.ts13.atomos.Clocks.Alarms", true),
            ("org.freedesktop.portal.Desktop", true),
            ("org.gtk.Notifications", true),
            ("org.gnome.SessionManager", true),
            ("org.gnome.Shell.Extensions", false),
            ("org.bluez", true),
            ("org.gnome", false),
            ("de.ts13.atomos", false),
            ("Clocks.Alarms", false),
            ("org.example.Gamma", false),
        ] {
            assert_eq!(super::is_servable(name), servable, "{name}");
        }
    }

    /// Verifies: REQ-CI-786. Technique: partition -- a literal holding
    /// names of each kind of namespace, one inside a path, one ending in a
    /// dot, one of no namespace, a standard's namespace alone and atomos's.
    /// Oracle: specification (§5's "Shipping"): every name of atomos's
    /// namespace or a standard's a literal holds, as `atomos-namespace`
    /// makes one, is read whole, and nothing else.
    #[test]
    fn a_literal_s_names_of_every_namespace_are_read_whole() {
        let mut spelling = super::Spelling {
            path: "src/lib.rs",
            catalogue: false,
            found: Vec::new(),
        };
        spelling.literal(
            "/run/atomos-beta/de.ts13.atomos.Beta org.freedesktop.portal.Request.Response \
             org.gnome.SessionManager. org.example.Gamma org.freedesktop io.systemd.Metrics \
             de.ts13.atomos",
            7,
        );
        let found: Vec<&str> = spelling
            .found
            .iter()
            .map(|spelled| spelled.name.as_str())
            .collect();
        assert_eq!(
            found,
            [
                "de.ts13.atomos.Beta",
                "org.freedesktop.portal.Request.Response",
                "org.freedesktop",
                "org.gnome.SessionManager",
                "io.systemd.Metrics",
            ]
        );
        assert!(spelling.found.iter().all(|spelled| spelled.line == 7));
    }
}
