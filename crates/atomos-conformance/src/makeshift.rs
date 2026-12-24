// SPDX-License-Identifier: Apache-2.0

//! §3, nothing makeshift is landed: the closed list of what an image still
//! ships against the owner's hard rule only shrinks (2026-12-23).
//!
//! The list is the enum `Makeshift` of `atomos_config::makeshift`, each
//! member with its places and its kinds in the match of its `record`; and
//! beside it the unit builder's `Outside`, the one way a `+` is still
//! written, whose cases only go. Against the base the change starts from,
//! a member, a place or a kind the base does not have is a finding, and
//! so is a case of `Outside` the base does not have: a makeshift is never
//! landed, and whoever sees no proper way asks the owner before anything
//! is built. A base without the list is the list's own introduction, and
//! a tree without `Outside` is the case its carrier lands.
//!
//! Each member ships for a short time only (the owner, D-20261223-0809-8
//! and D-20261223-0824: "not months and really not several weeks"): its
//! `until` is a day no later than the list's `LATEST`, and the day after
//! it the lint set fails ([`held`]); [`NOTICE_DAYS`] before, the driver
//! says so ([`ending`]). A day later than the base's,
//! or a `LATEST` later than the base's, is a finding but by the owner's
//! grant, as the lists' rule C-LISTS-2 takes it: the list cites a question
//! in its `GRANTED` -- `pub const GRANTED: &[&str] = &["Q-<n>"];` -- that is
//! settled on the base, never by the change itself, that names the list's
//! path, and that the base's list does not cite: a grant given for what it
//! comes with. Each member's carriers are rows of the roadmap's
//! milestones, read in the same tree: a carrier that names no row removes
//! nothing.
//!
//! A rule over a change (`RULE`, one of [`crate::CHANGE_RULES`]): each
//! commit of the change against the tree before it, the owner's grants
//! read in the change's base ([`grown`]), and what the change's last list
//! says of its days and carriers on the day of the run ([`held`]).

use std::collections::{BTreeMap, BTreeSet};

use crate::lists::records::{is_question, questions};
use crate::lists::{NOTICE_DAYS, QUESTIONS};
use crate::records::ids::ROADMAP;
use crate::{Change, ChangeRule, Class, Compared, Day, Finding, Pair, Tree};

/// The paragraph.
pub const PARAGRAPH: &str = "\u{a7}3 makeshifts";

/// What the rule holds, as the lint job says it.
pub const HOLDS: &str = "the makeshifts' list and the unit builder's `+` only shrink against the \
                         base; each member ships until its day, no later than the list's bound, \
                         carried by rows of the roadmap";

/// The list, as the repository holds it.
pub const LIST: &str = "crates/atomos-config/src/makeshift.rs";

/// The unit builder's commands, whose `Outside` is the `+`.
pub const OUTSIDE: &str = "crates/atomos-modules/src/systemd/commands.rs";

/// The places the rule reads, in the base and in the change: the list,
/// `Outside`, the roadmap whose rows the carriers name, and the owner's
/// questions whose settled answers are his grants.
pub const PLACES: &[&str] = &[LIST, OUTSIDE, ROADMAP, QUESTIONS];

/// A member of the list, as its source says it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Member {
    /// Its line in the file, from one.
    pub line: usize,
    /// Its places.
    pub places: BTreeSet<String>,
    /// Its kinds, by their names.
    pub kinds: BTreeSet<String>,
    /// The last day it may ship, where its record says one.
    pub until: Option<Day>,
    /// Its carriers, as written.
    pub carriers: BTreeSet<String>,
}

/// The members of the list `text` holds, by their names: the variants of
/// `enum Makeshift`, each with what its arm of `record` says.
///
/// # Errors
///
/// The finding, at the list, where the text is no Rust, holds no `enum
/// Makeshift`, or a member's places or kinds are not read from its arm:
/// each must be a literal list, `&[...]` of string literals and of the
/// kinds' paths, in a record that takes nothing from another (`..base`) --
/// anything else could widen the list unseen.
pub fn members(text: &str) -> Result<BTreeMap<String, Member>, Finding> {
    let unread = |message: String| Finding {
        path: LIST.to_owned(),
        line: 0,
        column: 0,
        rule: PARAGRAPH,
        message,
    };
    let file = crate::syntax::read(LIST, text.as_bytes(), PARAGRAPH)?;
    let mut unread_arms = Vec::new();
    let mut members: BTreeMap<String, Member> = variants(&file, "Makeshift")
        .ok_or_else(|| unread("it holds no `enum Makeshift`".to_owned()))?
        .into_iter()
        .map(|(name, line)| {
            (
                name,
                Member {
                    line,
                    ..Member::default()
                },
            )
        })
        .collect();
    let records = constants(&file, &mut unread_arms);
    // The one `record` the list's members are read from is the inherent
    // method of `impl Makeshift`, the same in every build: a second inherent
    // one anywhere in the crate does not compile, and a trait's would yield
    // to it.
    let mut read = 0;
    for item in &file.items {
        let syn::Item::Impl(implementation) = item else {
            continue;
        };
        let inherent = implementation.trait_.is_none()
            && !implementation.attrs.iter().any(conditional)
            && matches!(&*implementation.self_ty, syn::Type::Path(named)
                if named.qself.is_none() && named.path.is_ident("Makeshift"));
        for item in &implementation.items {
            let syn::ImplItem::Fn(function) = item else {
                continue;
            };
            if function.sig.ident != "record" {
                continue;
            }
            if !inherent || function.attrs.iter().any(conditional) {
                unread_arms.push(
                    "a `record` of a trait's, of a type other than `Makeshift` or compiled only \
                     sometimes: the list's is the inherent method of `impl Makeshift` alone"
                        .to_owned(),
                );
                continue;
            }
            read += 1;
            let mut arms = Arms {
                members: &mut members,
                records: &records,
                unread: &mut unread_arms,
            };
            syn::visit::Visit::visit_block(&mut arms, &function.block);
            // `record` is its match alone: a statement before it, or an
            // `if` around it, could return a record no arm says.
            let matched = matches!(
                function.block.stmts.as_slice(),
                [syn::Stmt::Expr(syn::Expr::Match(matched), None)]
                    if matches!(&*matched.expr, syn::Expr::Path(path) if path.path.is_ident("self"))
            );
            if !matched {
                unread_arms.push(
                    "`record` is not one `match self` alone: what else it returns, the reading \
                     does not see"
                        .to_owned(),
                );
            }
        }
    }
    // An emptied list needs no `record`; a list with members, one.
    if read > 1 || (read == 0 && !members.is_empty()) {
        unread_arms.push(format!(
            "`impl Makeshift` declares `record` {read} time(s): the list's members are read from \
             one"
        ));
    }
    if let Some(why) = unread_arms.into_iter().next() {
        return Err(unread(why));
    }
    // A record this reading does not reach would read as one narrowed to
    // nothing, and any place it gained would pass unseen.
    if let Some((name, _)) = members
        .iter()
        .find(|(_, member)| member.places.is_empty() || member.kinds.is_empty())
    {
        return Err(unread(format!(
            "the record of Makeshift::{name} is not read: its arm of `record` names a \
             `Record` written there or a constant of the file holding one"
        )));
    }
    Ok(members)
}

/// The constants of `file` by their names, each a record an arm may name;
/// one compiled only sometimes or declared twice said in `unread`.
fn constants<'a>(file: &'a syn::File, unread: &mut Vec<String>) -> BTreeMap<String, &'a syn::Expr> {
    let mut records: BTreeMap<String, &syn::Expr> = BTreeMap::new();
    for item in &file.items {
        let syn::Item::Const(record) = item else {
            continue;
        };
        let name = record.ident.to_string();
        // A constant compiled only sometimes, or named twice, is a record
        // the reading could take for another.
        if !record
            .attrs
            .iter()
            .all(|attribute| attribute.path().is_ident("doc"))
        {
            unread.push(format!(
                "the constant {name} carries an attribute: a record is the same in every build"
            ));
        }
        if records.insert(name.clone(), &*record.expr).is_some() {
            unread.push(format!("the constant {name} is declared twice"));
        }
    }
    records
}

/// Whether `attribute` compiles what it is on only sometimes.
fn conditional(attribute: &syn::Attribute) -> bool {
    attribute.path().is_ident("cfg") || attribute.path().is_ident("cfg_attr")
}

/// The variants of `enum name` in `file`, each with its line; none where
/// the file has no such enum.
fn variants(file: &syn::File, name: &str) -> Option<Vec<(String, usize)>> {
    file.items.iter().find_map(|item| match item {
        syn::Item::Enum(declared) if declared.ident == name => Some(
            declared
                .variants
                .iter()
                .map(|variant| {
                    (
                        variant.ident.to_string(),
                        crate::syntax::place(variant.ident.span()).0,
                    )
                })
                .collect(),
        ),
        _ => None,
    })
}

/// The arms of `record`'s match, read into the members they name: each
/// arm's record written in it, or the constant of the file it names. What
/// is not a literal list, or a record that takes fields from another, is
/// said in `unread`.
struct Arms<'a, 'b> {
    members: &'a mut BTreeMap<String, Member>,
    records: &'a BTreeMap<String, &'b syn::Expr>,
    unread: &'a mut Vec<String>,
}

impl<'ast> syn::visit::Visit<'ast> for Arms<'_, '_> {
    // `record` names the file's constants and declares nothing of its own,
    // which could shadow one of them.
    fn visit_item(&mut self, _: &'ast syn::Item) {
        self.unread.push(
            "`record` declares an item of its own: its records are the file's constants".to_owned(),
        );
    }

    fn visit_local(&mut self, _: &'ast syn::Local) {
        self.unread
            .push("`record` binds a name of its own, which could shadow a record".to_owned());
    }

    fn visit_macro(&mut self, _: &'ast syn::Macro) {
        self.unread
            .push("`record` calls a macro, whose expansion the reading does not see".to_owned());
    }

    fn visit_arm(&mut self, arm: &'ast syn::Arm) {
        if !arm.attrs.is_empty() {
            self.unread.push(
                "an arm of `record` carries an attribute: a record is the same in every build"
                    .to_owned(),
            );
        }
        // An arm of another pattern (`_`) names no member: the members it
        // stands for are found as not read.
        let syn::Pat::Path(pattern) = &arm.pat else {
            return;
        };
        let name = pattern
            .path
            .segments
            .iter()
            .map(|segment| segment.ident.to_string())
            .next_back()
            .unwrap_or_default();
        let Some(member) = self.members.get_mut(&name) else {
            return;
        };
        let named = match &*arm.body {
            syn::Expr::Path(named) => named
                .path
                .get_ident()
                .and_then(|named| self.records.get(&named.to_string()).copied()),
            _ => None,
        };
        let syn::Expr::Struct(record) = named.unwrap_or(&*arm.body) else {
            return;
        };
        if record.rest.is_some() {
            self.unread.push(format!(
                "the record of Makeshift::{name} takes fields from another (`..`): each record \
                 says its places and kinds itself"
            ));
            return;
        }
        for field in &record.fields {
            let syn::Member::Named(named) = &field.member else {
                self.unread.push(format!(
                    "the record of Makeshift::{name} names a field by its number: each record \
                     names its fields"
                ));
                continue;
            };
            let read: Result<(), String> = if named == "places" {
                literal_list(&field.expr, string_literal)
                    .map(|places| member.places.extend(places))
                    .map_err(said)
            } else if named == "kinds" {
                literal_list(&field.expr, kind_path)
                    .map(|kinds| member.kinds.extend(kinds))
                    .map_err(said)
            } else if named == "carriers" {
                literal_list(&field.expr, string_literal)
                    .map(|carriers| member.carriers.extend(carriers))
                    .map_err(said)
            } else if named == "until" {
                match string_literal(&field.expr).as_deref().map(Day::written) {
                    Some(Some(day)) => {
                        member.until = Some(day);
                        Ok(())
                    }
                    Some(None) => Err("a text that is no day".to_owned()),
                    None => Err(said(&field.expr)),
                }
            } else {
                Ok(())
            };
            if let Err(why) = read {
                self.unread.push(if named == "until" {
                    format!(
                        "the until of Makeshift::{name} is not a day written as a literal: \
                         {why} -- it is written \"YYYY-MM-DD\""
                    )
                } else {
                    format!(
                        "the {named} of Makeshift::{name} are not a literal list: {why} -- \
                         each is written `&[...]`, its elements {}",
                        if named == "kinds" {
                            "kinds by their paths"
                        } else {
                            "string literals"
                        }
                    )
                });
            }
        }
    }
}

/// The elements of the literal list `expression`, `&[...]`, each read by
/// `element`.
///
/// # Errors
///
/// The expression, or its first element, that is not read.
fn literal_list(
    expression: &syn::Expr,
    element: fn(&syn::Expr) -> Option<String>,
) -> Result<Vec<String>, &syn::Expr> {
    let syn::Expr::Reference(reference) = expression else {
        return Err(expression);
    };
    let syn::Expr::Array(array) = &*reference.expr else {
        return Err(expression);
    };
    array
        .elems
        .iter()
        .map(|item| element(item).ok_or(item))
        .collect()
}

/// What `expression` is, as a finding says it.
fn said(expression: &syn::Expr) -> String {
    let path = |path: &syn::Path| {
        path.segments
            .iter()
            .map(|segment| segment.ident.to_string())
            .collect::<Vec<_>>()
            .join("::")
    };
    match expression {
        syn::Expr::Path(named) => format!("`{}`", path(&named.path)),
        syn::Expr::Macro(called) => format!("the macro `{}!`", path(&called.mac.path)),
        syn::Expr::MethodCall(called) => format!("a call of `.{}()`", called.method),
        syn::Expr::Call(_) => "a call".to_owned(),
        syn::Expr::Index(_) => "an index".to_owned(),
        syn::Expr::Reference(_) => "a reference".to_owned(),
        syn::Expr::Array(_) => "a list".to_owned(),
        syn::Expr::Lit(_) => "a literal of another type".to_owned(),
        _ => "an expression of another form".to_owned(),
    }
}

/// A string literal's value.
fn string_literal(expression: &syn::Expr) -> Option<String> {
    match expression {
        syn::Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Str(literal),
            attrs,
        }) if attrs.is_empty() => Some(literal.value()),
        _ => None,
    }
}

/// A kind by its path, `Kind::Name`: its name.
fn kind_path(expression: &syn::Expr) -> Option<String> {
    match expression {
        syn::Expr::Path(path) if path.attrs.is_empty() && path.qself.is_none() => {
            let segments: Vec<String> = path
                .path
                .segments
                .iter()
                .map(|segment| segment.ident.to_string())
                .collect();
            match segments.as_slice() {
                [kind, name] if kind == "Kind" => Some(name.clone()),
                _ => None,
            }
        }
        _ => None,
    }
}

/// The text of `path` in `tree`, where it holds it.
fn read(tree: &Tree, path: &str) -> Option<String> {
    tree.file(path)
        .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
}

/// The list's `LATEST`, the last day any member may ship, where `text`
/// says it as a string literal that is a day.
fn latest(text: &str) -> Option<Day> {
    let file = syn::parse_file(text).ok()?;
    file.items.iter().find_map(|item| match item {
        syn::Item::Const(constant) if constant.ident == "LATEST" => string_literal(&constant.expr)
            .as_deref()
            .and_then(Day::written),
        _ => None,
    })
}

/// The list `text`'s `GRANTED`, as written, where it is Rust and has one.
fn granting(text: &str) -> Option<syn::Expr> {
    let file = syn::parse_file(text).ok()?;
    file.items.into_iter().find_map(|item| match item {
        syn::Item::Const(constant) if constant.ident == "GRANTED" => Some(*constant.expr),
        _ => None,
    })
}

/// The grants the list `text` cites in its `GRANTED`: none where it has no
/// `GRANTED`, is no Rust, or `GRANTED` is not a literal list of string
/// literals -- which [`held`] finds.
fn cited(text: &str) -> BTreeSet<String> {
    granting(text)
        .and_then(|granted| literal_list(&granted, string_literal).ok())
        .map_or_else(BTreeSet::new, |grants| grants.into_iter().collect())
}

/// The owner's grant the change's list `now` cites for moving a day
/// later, where one holds: a question settled in the questions of the
/// change's base, `grants`, that names the list by its path, and that no
/// list before cites, `spent` -- a grant given for what it comes with,
/// never one the change writes and settles itself, nor one spent before
/// and its citation taken out and written again.
fn granted(grants: &Tree, spent: &BTreeSet<String>, now: &str) -> Option<String> {
    let settled = read(grants, QUESTIONS).map(|text| questions(&text))?;
    cited(now).into_iter().find(|grant| {
        !spent.contains(grant)
            && settled
                .get(grant)
                .is_some_and(|question| !question.open && question.text.contains(LIST))
    })
}

/// What the step `tree` adds to the list and to `Outside` against the
/// tree before it, `base`: every member, place, kind and case that tree
/// does not have, and every day it moves later than that tree's but by the
/// owner's grant, read in the change's base, `grants`, and cited by none of
/// the change's trees before the step, `earlier`, nor by `base`.
#[must_use]
pub fn grown(base: &Tree, tree: &Tree, grants: &Tree, earlier: &[&Tree]) -> Vec<Finding> {
    let mut findings = Vec::new();
    let finding = |path: &str, line: usize, message: String| Finding {
        path: path.to_owned(),
        line,
        column: 0,
        rule: PARAGRAPH,
        message,
    };
    if let Some(now) = read(tree, LIST) {
        match members(&now) {
            Err(unread) => findings.push(unread),
            Ok(now) => {
                let was = read(base, LIST);
                let text = read(tree, LIST).unwrap_or_default();
                let spent: BTreeSet<String> = earlier
                    .iter()
                    .copied()
                    .chain([base])
                    .filter_map(|tree| read(tree, LIST))
                    .flat_map(|text| cited(&text))
                    .collect();
                // A day moved later stands by the owner's grant alone.
                if granted(grants, &spent, &text).is_none() {
                    if let (Some(before), Some(after)) =
                        (was.as_deref().and_then(latest), latest(&text))
                        && after > before
                    {
                        findings.push(finding(
                            LIST,
                            0,
                            format!(
                                "LATEST is {after}, later than the base's {before}: the bound of \
                                 every makeshift is the owner's, and only he moves it -- by a \
                                 question settled on the base that names {LIST}, cited in \
                                 `GRANTED`"
                            ),
                        ));
                    }
                    findings.extend(
                        moved(was.as_deref(), &now)
                            .into_iter()
                            .map(|(line, what)| finding(LIST, line, what)),
                    );
                }
                let before = was.map(|text| members(&text));
                if let Some(Ok(before)) = before {
                    findings.extend(widened(&before, &now).into_iter().map(|(line, what)| {
                        finding(
                            LIST,
                            line,
                            format!(
                                "{what}, which the base's list does not have: the list only \
                                 shrinks, and a makeshift is never landed -- start the program \
                                 itself, from a typed command of a unit of its own, or stop \
                                 and ask the owner before anything is built"
                            ),
                        )
                    }));
                }
            }
        }
    }
    let cases = |tree: &Tree| {
        let text = read(tree, OUTSIDE)?;
        let file = syn::parse_file(&text).ok()?;
        variants(&file, "Outside")
    };
    if let (Some(before), Some(now)) = (cases(base), cases(tree)) {
        for (name, line) in now {
            if !before.iter().any(|(was, _)| *was == name) {
                findings.push(finding(
                    OUTSIDE,
                    line,
                    format!(
                        "Outside::{name}, a case of the `+` the base does not have: the `+` is \
                         only ever taken out (its carrier, 03-clockjudge, deletes the type)"
                    ),
                ));
            }
        }
    }
    findings
}

/// Each member of `now` whose day is later than the base's list `was`
/// gives it, with the member's line.
fn moved(was: Option<&str>, now: &BTreeMap<String, Member>) -> Vec<(usize, String)> {
    let Some(Ok(before)) = was.map(members) else {
        return Vec::new();
    };
    now.iter()
        .filter_map(|(name, member)| {
            let (Some(after), Some(earlier)) = (member.until, before.get(name)?.until) else {
                return None;
            };
            (after > earlier).then(|| {
                (
                    member.line,
                    format!(
                        "Makeshift::{name} ships until {after}, later than the base's \
                         {earlier}: a makeshift's day is moved only by the owner, by a question \
                         settled on the base that names {LIST}, cited in `GRANTED`"
                    ),
                )
            })
        })
        .collect()
}

/// What keeps the list of `tree` short-lived and carried on `today`: each
/// member's day said, no later than the list's `LATEST` and not past, and
/// each of its carriers a row of the roadmap's milestones in `tree`. A list
/// that does not read is [`grown`]'s finding, said once.
#[must_use]
pub fn held(tree: &Tree, today: Day) -> Vec<Finding> {
    let Some(text) = read(tree, LIST) else {
        return Vec::new();
    };
    let Ok(members) = members(&text) else {
        return Vec::new();
    };
    let finding = |line: usize, message: String| Finding {
        path: LIST.to_owned(),
        line,
        column: 0,
        rule: PARAGRAPH,
        message,
    };
    let Some(bound) = latest(&text) else {
        return vec![finding(
            0,
            "the list says no `LATEST`, the last day any member may ship, as a string literal \
             \"YYYY-MM-DD\""
                .to_owned(),
        )];
    };
    let rows = read(tree, ROADMAP).map(|text| crate::records::ids::roadmap_rows(&text));
    let mut findings = granted_wrong(tree, &text)
        .into_iter()
        .map(|why| finding(0, why))
        .collect::<Vec<_>>();
    for (name, member) in &members {
        let mut say = |message: String| findings.push(finding(member.line, message));
        match member.until {
            None => say(format!(
                "Makeshift::{name} says no `until`: every makeshift ships a short time only, \
                 no later than {bound} (the owner, D-20261223-0809-8, D-20261223-0824)"
            )),
            Some(until) if until > bound => say(format!(
                "Makeshift::{name} ships until {until}, past the bound {bound}: a later day is \
                 the owner's alone"
            )),
            Some(until) if today > until => say(format!(
                "Makeshift::{name}'s time ran out on {until}: remove it, as its carriers \
                 say ({}), or ask the owner",
                member
                    .carriers
                    .iter()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            )),
            Some(_) => {}
        }
        if member.carriers.is_empty() {
            say(format!(
                "Makeshift::{name} names no carrier: each is a row of {ROADMAP} that removes it"
            ));
        }
        for carrier in &member.carriers {
            match &rows {
                Some(rows) if rows.contains(carrier) => {}
                Some(_) => say(format!(
                    "Makeshift::{name}'s carrier {carrier} is no row of {ROADMAP}'s milestones: \
                     a carrier is a row that exists, `M<milestone>.<row>`"
                )),
                None => say(format!(
                    "Makeshift::{name}'s carrier {carrier} cannot be held: {ROADMAP} is not in \
                     the tree"
                )),
            }
        }
    }
    findings
}

/// What is wrong with the grants the list `text` cites, against the
/// questions of `tree`: a `GRANTED` that is no literal list, and a grant
/// that is no question, or no settled one.
fn granted_wrong(tree: &Tree, text: &str) -> Vec<String> {
    if let Some(granting) = granting(text)
        && let Err(unread) = literal_list(&granting, string_literal)
    {
        return vec![format!(
            "GRANTED is not a literal list: {} -- it is written `&[\"Q-<n>\"]`",
            said(unread)
        )];
    }
    let settled = read(tree, QUESTIONS).map(|text| questions(&text));
    cited(text)
        .into_iter()
        .filter_map(|grant| {
            if !is_question(&grant) {
                return Some(format!(
                    "GRANTED cites {grant}, which is no question, written Q-<n>: the owner's \
                     grant is a settled question"
                ));
            }
            match settled.as_ref().map(|settled| settled.get(&grant)) {
                None => Some(format!(
                    "GRANTED cites {grant}, which cannot be read: {QUESTIONS} is not in the tree"
                )),
                Some(None) => Some(format!(
                    "GRANTED cites {grant}, which {QUESTIONS} does not hold"
                )),
                Some(Some(question)) if question.open => Some(format!(
                    "GRANTED cites {grant}, which is open: only a settled question is the \
                     owner's grant"
                )),
                Some(Some(_)) => None,
            }
        })
        .collect()
}

/// Every member of the list of `tree` whose last day is within
/// [`NOTICE_DAYS`] of `today`, said a line each: what the driver says
/// before the day comes, so that its carriers remove it, or the owner is
/// asked, in time.
#[must_use]
pub fn ending(tree: &Tree, today: Day) -> Vec<String> {
    let Some(Ok(members)) = read(tree, LIST).map(|text| members(&text)) else {
        return Vec::new();
    };
    let notice = today.plus(NOTICE_DAYS);
    members
        .iter()
        .filter_map(|(name, member)| {
            let until = member
                .until
                .filter(|until| *until >= today && *until <= notice)?;
            Some(format!(
                "{LIST}:{}: Makeshift::{name} ships until {until}: its carriers ({}) are to \
                 remove it before, or the owner grants a later day",
                member.line,
                member
                    .carriers
                    .iter()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            ))
        })
        .collect()
}

/// What `now` has beyond `before`: each member, place and kind, with the
/// member's line.
fn widened(
    before: &BTreeMap<String, Member>,
    now: &BTreeMap<String, Member>,
) -> Vec<(usize, String)> {
    let mut found = Vec::new();
    for (name, member) in now {
        let Some(was) = before.get(name) else {
            found.push((member.line, format!("Makeshift::{name}, a member")));
            continue;
        };
        for place in member.places.difference(&was.places) {
            found.push((
                member.line,
                format!("Makeshift::{name} covers the place {place}"),
            ));
        }
        for kind in member.kinds.difference(&was.kinds) {
            found.push((
                member.line,
                format!("Makeshift::{name} covers the kind {kind}"),
            ));
        }
    }
    found
}

/// The rule over a change that holds the list and `Outside` to the base.
pub(crate) const RULE: ChangeRule = ChangeRule {
    paragraph: PARAGRAPH,
    holds: HOLDS,
    class: Class::Security,
    places: PLACES,
    compared: Some(Compared {
        subject: LIST,
        places: &[LIST, OUTSIDE],
        present: |tree| tree.file(LIST).is_some(),
        reads,
        introduced: "3422a99af9b16e6ed047578793e0eb9e9babb367",
        grown: grown_in,
    }),
    held: Some(held),
    breakers: BREAKERS,
    passers: PASSERS,
};

/// Whether the file at `path` of `tree` reads as the rule reads it: the
/// list by its members, each with its day, and its `LATEST`; `Outside` by
/// its cases.
fn reads(tree: &Tree, path: &str) -> bool {
    read(tree, path).is_some_and(|text| {
        if path == LIST {
            latest(&text).is_some()
                && members(&text)
                    .is_ok_and(|members| members.values().all(|member| member.until.is_some()))
        } else {
            syn::parse_file(&text)
                .ok()
                .and_then(|file| variants(&file, "Outside"))
                .is_some()
        }
    })
}

/// [`grown`] over the step of `change`.
fn grown_in(change: &Change<'_>) -> Vec<Finding> {
    grown(change.before, change.tree, change.grants, change.earlier)
}

/// A list of one member, `A`, carried by the roadmap's row M9.2 until
/// 2027-01-15.
const ONE: (&str, &str) = (
    LIST,
    "pub enum Makeshift {\n    /// A.\n    A,\n}\nimpl Makeshift {\n    pub const fn record(self) \
     -> Record {\n        match self {\n            Self::A => Record { places: &[\"etc/a\"], \
     kinds: &[Kind::Script], until: \"2027-01-15\", carriers: &[\"M9.2\"] },\n        }\n    \
     }\n}\npub const LATEST: &str = \"2027-01-15\";\n",
);

/// [`ONE`] with a second member, `B`.
const TWO: (&str, &str) = (
    LIST,
    "pub enum Makeshift {\n    /// A.\n    A,\n    /// B.\n    B,\n}\nimpl Makeshift {\n    pub \
     const fn record(self) -> Record {\n        match self {\n            Self::A => Record { \
     places: &[\"etc/a\"], kinds: &[Kind::Script], until: \"2027-01-15\", carriers: \
     &[\"M9.2\"] },\n            Self::B => Record { places: &[\"etc/b\"], kinds: \
     &[Kind::Script], until: \"2027-01-15\", carriers: &[\"M9.2\"] },\n        }\n    }\n}\n\
     pub const LATEST: &str = \"2027-01-15\";\n",
);

/// The roadmap with the row the lists' members are carried by.
const ROWS: (&str, &str) = (ROADMAP, "| ID | Item |\n| --- | --- |\n| M9.2 | a |\n");

/// [`ONE`] with its day and the bound two weeks later, by the grant Q-7.
const LATER: (&str, &str) = (
    LIST,
    "pub enum Makeshift {\n    /// A.\n    A,\n}\nimpl Makeshift {\n    pub const fn record(self) \
     -> Record {\n        match self {\n            Self::A => Record { places: &[\"etc/a\"], \
     kinds: &[Kind::Script], until: \"2027-01-29\", carriers: &[\"M9.2\"] },\n        }\n    \
     }\n}\npub const LATEST: &str = \"2027-01-29\";\npub const GRANTED: &[&str] = &[\"Q-7\"];\n",
);

/// The owner's questions, Q-7 settled for the list.
const GRANT: (&str, &str) = (
    QUESTIONS,
    "| ID | Answer |\n|---|---|\n| Q-7 | granted for `crates/atomos-config/src/makeshift.rs`: two \
     weeks more |\n",
);

/// What the rule must find.
const BREAKERS: &[Pair] = &[
    Pair {
        name: "a base without the list, the change not its introduction",
        says: "no verdict: the change holds crates/atomos-config/src/makeshift.rs",
        base: &[],
        tree: &[TWO, ROWS],
        today: "2026-12-23",
    },
    Pair {
        name: "a day moved later by a grant the change itself settles",
        says: "LATEST is 2027-01-29, later than the base's 2027-01-15",
        base: &[ONE, ROWS],
        tree: &[LATER, ROWS, GRANT],
        today: "2027-01-16",
    },
    Pair {
        name: "a member the base's list lacks",
        says: "Makeshift::B, a member",
        base: &[ONE, ROWS],
        tree: &[TWO, ROWS],
        today: "2026-12-23",
    },
    Pair {
        name: "a member past its day",
        says: "Makeshift::A's time ran out on 2027-01-15",
        base: &[ONE, ROWS],
        tree: &[ONE, ROWS],
        today: "2027-01-16",
    },
];

/// What the rule must pass.
const PASSERS: &[Pair] = &[
    Pair {
        name: "a day moved later by the owner's grant, settled on the base",
        says: "",
        base: &[ONE, ROWS, GRANT],
        tree: &[LATER, ROWS, GRANT],
        today: "2027-01-16",
    },
    Pair {
        name: "the list as the base has it, on its last day",
        says: "",
        base: &[ONE, ROWS],
        tree: &[ONE, ROWS],
        today: "2027-01-15",
    },
    Pair {
        name: "a list narrowed",
        says: "",
        base: &[TWO, ROWS],
        tree: &[ONE, ROWS],
        today: "2026-12-23",
    },
    Pair {
        name: "the list taken out whole, as the list leaves the code",
        says: "",
        base: &[ONE, ROWS],
        tree: &[ROWS],
        today: "2026-12-23",
    },
];

#[cfg(test)]
mod tests {
    //! The list held against its base (technique: equivalence partitioning
    //! over what a change does to a member -- adds, widens, narrows,
    //! removes -- and to `Outside`; oracle: the rule's statement, that the
    //! list and the `+` only shrink).

    use super::{LIST, OUTSIDE, QUESTIONS, ending, grown, held, members, moved};
    use crate::Day;
    use crate::records::ids::ROADMAP;
    use crate::{Finding, Tree};

    const BASE: &str = r#"
pub enum Makeshift {
    /// One.
    Reboot,
    /// Two.
    Pools,
}
impl Makeshift {
    pub const fn record(self) -> Record {
        match self {
            Self::Reboot => Record {
                places: &["etc/systemd/system/a.service"],
                kinds: &[Kind::Interpreted, Kind::Privileged],
                what: "a",
                until: "2027-01-10",
                carriers: &["M9.2"],
            },
            Self::Pools => POOLS,
        }
    }
}
const POOLS: Record = Record {
    places: &["etc/systemd/system/atomos-pool-*.service"],
    kinds: &[Kind::Interpreted],
    what: "b",
    until: "2027-01-15",
    carriers: &["M9.2", "M19.49"],
};
pub const LATEST: &str = "2027-01-15";
"#;

    const OUTSIDE_BASE: &str = "pub enum Outside { AsksTheManager, AsksTheClock }\n";

    fn trees(list: &str, outside: &str) -> (Tree, Tree) {
        let mut base = Tree::new();
        base.insert(LIST, BASE);
        base.insert(OUTSIDE, OUTSIDE_BASE);
        let mut tree = Tree::new();
        tree.insert(LIST, list);
        tree.insert(OUTSIDE, outside);
        (base, tree)
    }

    fn messages(list: &str, outside: &str) -> Vec<String> {
        let (base, tree) = trees(list, outside);
        grown(&base, &tree, &base, &[&base])
            .into_iter()
            .map(|finding| format!("{}:{} {}", finding.path, finding.line, finding.message))
            .collect()
    }

    #[test]
    fn a_member_s_places_and_kinds_are_read_from_its_arm_or_the_constant_it_names() {
        let read = members(BASE).expect("the list reads");
        let names: Vec<&String> = read.keys().collect();
        assert_eq!(names, ["Pools", "Reboot"]);
        let reboot = &read["Reboot"];
        assert_eq!(reboot.line, 4);
        assert_eq!(
            reboot.places.iter().collect::<Vec<_>>(),
            ["etc/systemd/system/a.service"]
        );
        assert_eq!(
            reboot.kinds.iter().collect::<Vec<_>>(),
            ["Interpreted", "Privileged"]
        );
        let pools = &read["Pools"];
        assert_eq!(
            pools.places.iter().collect::<Vec<_>>(),
            ["etc/systemd/system/atomos-pool-*.service"]
        );
        assert_eq!(pools.kinds.iter().collect::<Vec<_>>(), ["Interpreted"]);
    }

    #[test]
    fn the_list_as_it_was_and_the_list_narrowed_pass() {
        assert_eq!(messages(BASE, OUTSIDE_BASE), Vec::<String>::new());
        let narrowed = BASE
            .replace("    /// Two.\n    Pools,\n", "")
            .replace(", Kind::Privileged", "");
        assert_eq!(messages(&narrowed, OUTSIDE_BASE), Vec::<String>::new());
        // Outside deleted by its carrier: nothing to compare.
        assert_eq!(messages(BASE, "pub enum Other {}\n"), Vec::<String>::new());
        assert_eq!(
            messages(BASE, "pub enum Outside { AsksTheClock }\n"),
            Vec::<String>::new()
        );
    }

    #[test]
    fn a_member_a_place_a_kind_or_a_case_the_base_lacks_is_found() {
        let added = BASE
            .replace("    Pools,\n}", "    Pools,\n    /// New.\n    Fresh,\n}")
            .replace(
                "Self::Pools => POOLS,",
                "Self::Pools => POOLS,\n            Self::Fresh => POOLS,",
            );
        let said = messages(&added, OUTSIDE_BASE);
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(said[0].contains("Makeshift::Fresh, a member"), "{said:?}");

        let placed = BASE.replace(
            "\"etc/systemd/system/a.service\"",
            "\"etc/systemd/system/a.service\", \"etc/b\"",
        );
        let said = messages(&placed, OUTSIDE_BASE);
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(
            said[0].starts_with(&format!(
                "{LIST}:4 Makeshift::Reboot covers the place etc/b"
            )),
            "{said:?}"
        );

        let kinded = BASE.replace(
            "kinds: &[Kind::Interpreted],",
            "kinds: &[Kind::Interpreted, Kind::Script],",
        );
        let said = messages(&kinded, OUTSIDE_BASE);
        assert!(
            said[0].contains("Makeshift::Pools covers the kind Script"),
            "{said:?}"
        );

        let said = messages(
            BASE,
            "pub enum Outside {\n    AsksTheManager,\n    AsksTheClock,\n    ReadsMore,\n}\n",
        );
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(
            said[0].starts_with(&format!("{OUTSIDE}:4 Outside::ReadsMore")),
            "{said:?}"
        );
    }

    #[test]
    fn a_list_that_cannot_be_read_is_found_and_a_base_without_one_introduces_it() {
        let said = messages("pub enum Other {}", OUTSIDE_BASE);
        assert_eq!(said.len(), 1);
        assert!(said[0].contains("holds no `enum Makeshift`"), "{said:?}");
        let said = messages("fn (", OUTSIDE_BASE);
        assert!(said[0].contains("is no Rust the rule can read"), "{said:?}");
        let hidden = BASE.replace("Self::Pools => POOLS,", "Self::Pools => { POOLS }");
        let said = messages(&hidden, OUTSIDE_BASE);
        assert!(
            said[0].contains("the record of Makeshift::Pools is not read"),
            "{said:?}"
        );
        // An arm of any member (`_`), or a macro beside the match, says no
        // record the reading sees.
        let any = BASE.replace("Self::Pools => POOLS,", "_ => POOLS,");
        let said = messages(&any, OUTSIDE_BASE);
        assert!(
            said.iter()
                .any(|said| said.contains("the record of Makeshift::Pools is not read")),
            "{said:?}"
        );
        let called = BASE.replace(
            "        match self {",
            "        pools!();\n        match self {",
        );
        let said = messages(&called, OUTSIDE_BASE);
        assert!(
            said.iter()
                .any(|said| said.contains("`record` calls a macro")),
            "{said:?}"
        );
        // Another item of `impl Makeshift`, a constant or a method of
        // another name, is no record and reads as nothing.
        let beside = BASE.replace(
            "impl Makeshift {\n",
            "impl Makeshift {\n    const WIDE: bool = true;\n    fn wide(self) -> bool { WIDE }\n",
        );
        assert_eq!(messages(&beside, OUTSIDE_BASE), Vec::<String>::new());

        let mut tree = Tree::new();
        tree.insert(LIST, BASE);
        assert_eq!(
            grown(&Tree::new(), &tree, &Tree::new(), &[]),
            Vec::<Finding>::new()
        );
    }

    #[test]
    fn places_and_kinds_are_literal_lists_of_literals_alone() {
        // Technique: equivalence partitioning over what a field's
        // expression can be besides a literal list -- a constant, a call, a
        // macro, a nested list, a bare kind, an element of another type, a
        // reference, an operation; oracle: the rule's statement, that
        // whatever could widen the list unseen is found.
        for (from, to, said) in [
            (
                "places: &[\"etc/systemd/system/a.service\"],",
                "places: A_PLACES,",
                "the places of Makeshift::Reboot are not a literal list: `A_PLACES`",
            ),
            (
                "places: &[\"etc/systemd/system/a.service\"],",
                "places: &[\"etc/systemd/system/a.service\", MORE],",
                "the places of Makeshift::Reboot are not a literal list: `MORE`",
            ),
            (
                "places: &[\"etc/systemd/system/a.service\"],",
                "places: &[concat!(\"etc/\", \"a\")],",
                "the places of Makeshift::Reboot are not a literal list: the macro `concat!`",
            ),
            (
                "places: &[\"etc/systemd/system/a.service\"],",
                "places: &[\"etc/a\", [\"etc/b\"][0]],",
                "the places of Makeshift::Reboot are not a literal list: an index",
            ),
            (
                "places: &[\"etc/systemd/system/a.service\"],",
                "places: &[\"etc/a\", &\"etc/b\"],",
                "the places of Makeshift::Reboot are not a literal list: a reference",
            ),
            (
                "places: &[\"etc/systemd/system/a.service\"],",
                "places: PLACES.as_slice(),",
                "the places of Makeshift::Reboot are not a literal list: a call of `.as_slice()`",
            ),
            (
                "kinds: &[Kind::Interpreted, Kind::Privileged],",
                "kinds: &[Kind::Interpreted, EVERY[1]],",
                "the kinds of Makeshift::Reboot are not a literal list: an index",
            ),
            (
                "kinds: &[Kind::Interpreted, Kind::Privileged],",
                "kinds: &[Interpreted],",
                "the kinds of Makeshift::Reboot are not a literal list: `Interpreted`",
            ),
            (
                "places: &[\"etc/systemd/system/a.service\"],",
                "places: &[1],",
                "the places of Makeshift::Reboot are not a literal list: a literal of another type",
            ),
            (
                "kinds: &[Kind::Interpreted],",
                "kinds: KINDS,",
                "the kinds of Makeshift::Pools are not a literal list: `KINDS`",
            ),
            (
                "places: &[\"etc/systemd/system/a.service\"],",
                "places: &PLACES,",
                "the places of Makeshift::Reboot are not a literal list: a reference",
            ),
            (
                "places: &[\"etc/systemd/system/a.service\"],",
                "places: &[place()],",
                "the places of Makeshift::Reboot are not a literal list: a call",
            ),
            (
                "places: &[\"etc/systemd/system/a.service\"],",
                "places: &[[\"etc/a\"]],",
                "the places of Makeshift::Reboot are not a literal list: a list",
            ),
            (
                "places: &[\"etc/systemd/system/a.service\"],",
                "places: &[\"etc/\" + \"a\"],",
                "the places of Makeshift::Reboot are not a literal list: an expression of another \
                 form",
            ),
        ] {
            found_alone(from, to, said);
        }
    }

    #[test]
    fn a_record_is_the_one_match_of_the_inherent_method_and_names_its_fields() {
        // Technique: equivalence partitioning over what could say a record
        // the reading does not see -- another `record`, a conditional one,
        // a statement beside the match, an attribute on an arm or a
        // constant, a constant twice, a field by number, a rest; oracle:
        // the rule's statement.
        for (from, to, said) in [
            (
                "    what: \"b\",",
                "    0: \"b\",",
                "the record of Makeshift::Pools names a field by its number",
            ),
            (
                "impl Makeshift {",
                "#[cfg(test)]\nimpl Makeshift {",
                "a `record` of a trait's, of a type other than `Makeshift` or compiled only",
            ),
            (
                "    pub const fn record",
                "    #[cfg_attr(test, inline)]\n    pub const fn record",
                "a `record` of a trait's, of a type other than `Makeshift` or compiled only",
            ),
            (
                "    what: \"b\",\n    until: \"2027-01-15\",\n    carriers: &[\"M9.2\", \"M19.49\"],\n};",
                "    ..OTHER\n};",
                "the record of Makeshift::Pools takes fields from another (`..`)",
            ),
            (
                "        match self {",
                "        const POOLS: Record = Record { places: &[\"x\"], kinds: &[Kind::Script], \
                 what: \"\", carriers: &[] };\n        match self {",
                "`record` declares an item of its own",
            ),
            (
                "        match self {",
                "        let POOLS = 1;\n        match self {",
                "`record` binds a name of its own",
            ),
            (
                "        match self {",
                "        if WIDE {\n            return OTHER;\n        }\n        match self {",
                "`record` is not one `match self` alone",
            ),
            (
                "impl Makeshift {",
                "impl Listed for Makeshift {",
                "a `record` of a trait's",
            ),
            (
                "            Self::Pools => POOLS,",
                "            #[cfg(test)]\n            Self::Pools => POOLS,",
                "an arm of `record` carries an attribute",
            ),
            (
                "const POOLS: Record = Record {",
                "#[cfg(test)]\nconst POOLS: Record = Record {",
                "the constant POOLS carries an attribute",
            ),
            (
                "const POOLS: Record = Record {",
                "const POOLS: Record = Record { places: &[\"x\"], kinds: &[Kind::Script], what: \
                 \"\", carriers: &[] };\nconst POOLS: Record = Record {",
                "the constant POOLS is declared twice",
            ),
        ] {
            found_alone(from, to, said);
        }
    }

    /// The base with `from` written `to` is found, `said` alone.
    fn found_alone(from: &str, to: &str, said: &str) {
        assert!(BASE.contains(from), "{from}");
        let said_now = messages(&BASE.replacen(from, to, 1), OUTSIDE_BASE);
        assert_eq!(said_now.len(), 1, "{to}: {said_now:?}");
        assert!(said_now[0].contains(said), "{to}: {said_now:?}");
    }

    #[test]
    fn carriers_are_a_literal_list_and_a_day_a_literal_day() {
        // Technique: equivalence partitioning as above, over the carriers
        // and the day; oracle: the rule's statement.
        for (from, to, said) in [
            (
                "carriers: &[\"M9.2\"],",
                "carriers: ROWS,",
                "the carriers of Makeshift::Reboot are not a literal list: `ROWS`",
            ),
            (
                "until: \"2027-01-15\",",
                "until: DAY,",
                "the until of Makeshift::Pools is not a day written as a literal: `DAY`",
            ),
            (
                "until: \"2027-01-15\",",
                "until: \"2027-02-30\",",
                "the until of Makeshift::Pools is not a day written as a literal: a text that is \
                 no day",
            ),
        ] {
            found_alone(from, to, said);
        }
    }

    /// What [`held`] says of `list` beside `roadmap` on `today`.
    fn held_on(list: &str, roadmap: Option<&str>, today: Day) -> Vec<String> {
        let mut tree = Tree::new();
        tree.insert(LIST, list);
        if let Some(roadmap) = roadmap {
            tree.insert(ROADMAP, roadmap);
        }
        held(&tree, today)
            .into_iter()
            .map(|finding| format!("{}:{} {}", finding.path, finding.line, finding.message))
            .collect()
    }

    const ROWS: &str = "| ID | Item |\n| --- | --- |\n| M9.2 | a |\n| M19.49 | b |\n\
                        ## Dropped or changed\n| M4.11 | merged |\n";

    fn day(year: i32, month: u32, of_month: u32) -> Day {
        Day::written(&format!("{year:04}-{month:02}-{of_month:02}")).expect("a day of the calendar")
    }

    #[test]
    fn a_member_ships_until_its_day_and_no_later_than_the_bound() {
        // Technique: boundary values around each member's day and the
        // bound (the day itself, the day after), and equivalence partitions
        // of the day's form (said, missing, past the bound); oracle: the
        // owner's words (D-20261223-0809-8, D-20261223-0824), that the list
        // goes red the day after a member's day and no day passes the bound.
        assert_eq!(
            held_on(BASE, Some(ROWS), day(2027, 1, 10)),
            Vec::<String>::new()
        );
        let said = held_on(BASE, Some(ROWS), day(2027, 1, 11));
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(
            said[0].starts_with(&format!(
                "{LIST}:4 Makeshift::Reboot's time ran out on 2027-01-10: remove it, as its \
                 carriers say (M9.2)"
            )),
            "{said:?}"
        );
        assert_eq!(held_on(BASE, Some(ROWS), day(2027, 1, 16)).len(), 2);

        let later = BASE.replace("until: \"2027-01-15\",", "until: \"2027-01-16\",");
        let said = held_on(&later, Some(ROWS), day(2026, 12, 23));
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(
            said[0].contains("Makeshift::Pools ships until 2027-01-16, past the bound 2027-01-15"),
            "{said:?}"
        );

        let unsaid = BASE.replace("    until: \"2027-01-15\",\n", "");
        let said = held_on(&unsaid, Some(ROWS), day(2026, 12, 23));
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(
            said[0].contains("Makeshift::Pools says no `until`"),
            "{said:?}"
        );

        let boundless = BASE.replace("pub const LATEST: &str = \"2027-01-15\";\n", "");
        let said = held_on(&boundless, Some(ROWS), day(2026, 12, 23));
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(said[0].contains("the list says no `LATEST`"), "{said:?}");

        // A list that does not read is grown's to say, once.
        assert_eq!(
            held_on("pub enum Other {}", Some(ROWS), day(2026, 12, 23)),
            Vec::<String>::new()
        );
        assert_eq!(held(&Tree::new(), day(2026, 12, 23)), Vec::<Finding>::new());
    }

    #[test]
    fn a_member_is_carried_by_rows_of_the_roadmap_s_milestones() {
        // Technique: equivalence partitioning over a carrier -- a row of a
        // milestone, a row only the table of what changed names, no row, a
        // brief's name, none at all, no roadmap; oracle: the coordinator's
        // ruling (archreview-r32 R32-9), that a carrier is a row that exists.
        let today = day(2026, 12, 23);
        for (carriers, said) in [
            ("&[\"M4.11\"]", "carrier M4.11 is no row of"),
            ("&[\"M9.3\"]", "carrier M9.3 is no row of"),
            ("&[\"03-clockjudge\"]", "carrier 03-clockjudge is no row of"),
            ("&[]", "Makeshift::Reboot names no carrier"),
        ] {
            let list = BASE.replace("carriers: &[\"M9.2\"],", &format!("carriers: {carriers},"));
            let found = held_on(&list, Some(ROWS), today);
            assert_eq!(found.len(), 1, "{carriers}: {found:?}");
            assert!(found[0].contains(said), "{carriers}: {found:?}");
        }
        let found = held_on(BASE, None, today);
        assert_eq!(found.len(), 3, "{found:?}");
        assert!(
            found
                .iter()
                .all(|said| said.contains(&format!("{ROADMAP} is not in the tree"))),
            "{found:?}"
        );
    }

    #[test]
    fn a_base_without_a_list_or_a_day_moves_no_day() {
        let now = members(BASE).expect("the list reads");
        assert_eq!(moved(None, &now), []);
        assert_eq!(moved(Some("fn ("), &now), []);
        // A member without a day, in the base or in the change, moves none.
        let dayless = BASE.replace("                until: \"2027-01-10\",\n", "");
        let later = BASE.replace("2027-01-10", "2027-01-12");
        assert_eq!(moved(Some(&dayless), &members(&later).expect("reads")), []);
        assert_eq!(moved(Some(BASE), &members(&dayless).expect("reads")), []);
        // And one with a later day than the base's is said.
        assert_eq!(moved(Some(BASE), &members(&later).expect("reads")).len(), 1);
    }

    /// The questions with `answer` for Q-7.
    fn asked(answer: &str) -> String {
        format!("| ID | Answer |\n|---|---|\n| Q-7 | {answer} |\n| Q-8 | **Open -- later** |\n")
    }

    /// The list with every day and the bound two weeks later, citing
    /// `grants` in its `GRANTED`.
    fn later(grants: &str) -> String {
        BASE.replace("2027-01-10", "2027-01-24")
            .replace("2027-01-15", "2027-01-29")
            + &format!("pub const GRANTED: &[&str] = {grants};\n")
    }

    /// What [`grown`] and [`held`] say of `list` against `base`, the base's
    /// questions `before` and the change's `now`, on 2027-01-16.
    fn granted_said(
        base: &str,
        before: Option<&str>,
        list: &str,
        now: Option<&str>,
    ) -> Vec<String> {
        let mut was = Tree::new();
        was.insert(LIST, base);
        was.insert(ROADMAP, ROWS);
        let mut tree = Tree::new();
        tree.insert(LIST, list);
        tree.insert(ROADMAP, ROWS);
        for (into, questions) in [(&mut was, before), (&mut tree, now)] {
            if let Some(questions) = questions {
                into.insert(QUESTIONS, questions);
            }
        }
        let mut said = grown(&was, &tree, &was, &[&was]);
        said.extend(held(&tree, day(2027, 1, 16)));
        said.into_iter().map(|finding| finding.message).collect()
    }

    #[test]
    fn only_the_owner_s_grant_settled_on_the_base_moves_a_day() {
        // Technique: equivalence partitioning over a grant -- settled on
        // the base for the list, written by the change itself, open, for
        // another list, cited by the base already, no question, no literal
        // list, unreadable -- oracle: the lists' rule C-LISTS-2, that only a
        // question settled on the base that names the list and the base
        // cites on no row is the owner's grant for what it comes with.
        let settled = asked(&format!("granted for `{LIST}`: two weeks more"));
        let granted = later("&[\"Q-7\"]");
        assert_eq!(
            granted_said(BASE, Some(&settled), &granted, Some(&settled)),
            Vec::<String>::new()
        );
        // The day after the old bound, without the grant, every member's
        // time ran out: what the grant is for.
        assert_eq!(
            granted_said(BASE, Some(&settled), BASE, Some(&settled)).len(),
            2
        );
        let moved_unseen = |said: &[String]| {
            said.iter()
                .any(|said| said.contains("LATEST is 2027-01-29, later than the base's 2027-01-15"))
                && said
                    .iter()
                    .any(|said| said.contains("Makeshift::Reboot ships until 2027-01-24, later"))
        };
        for (name, before, list, now) in [
            (
                "settled by the change",
                None,
                granted.clone(),
                Some(settled.clone()),
            ),
            (
                "for another list",
                Some(asked("granted for `ci/a.tsv`")),
                granted.clone(),
                Some(asked("granted for `ci/a.tsv`")),
            ),
            (
                "cited by the base already",
                Some(settled.clone()),
                granted.clone(),
                Some(settled.clone()),
            ),
            (
                "open",
                Some(settled.clone()),
                later("&[\"Q-8\"]"),
                Some(settled.clone()),
            ),
        ] {
            let base = if name == "cited by the base already" {
                format!("{BASE}pub const GRANTED: &[&str] = &[\"Q-7\"];\n")
            } else {
                BASE.to_owned()
            };
            let said = granted_said(&base, before.as_deref(), &list, now.as_deref());
            assert!(moved_unseen(&said), "{name}: {said:?}");
        }
        // What the change's list cites is held to the change's questions.
        for (grants, now, says) in [
            (
                "&[\"Q-8\"]",
                Some(settled.as_str()),
                "GRANTED cites Q-8, which is open",
            ),
            (
                "&[\"Q-9\"]",
                Some(settled.as_str()),
                "GRANTED cites Q-9, which docs/QUESTIONS.md does not hold",
            ),
            (
                "&[\"soon\"]",
                Some(settled.as_str()),
                "GRANTED cites soon, which is no question",
            ),
            (
                "&[\"Q-7\"]",
                None,
                "GRANTED cites Q-7, which cannot be read",
            ),
            (
                "GRANTS",
                Some(settled.as_str()),
                "GRANTED is not a literal list: `GRANTS`",
            ),
        ] {
            let said = held_on_with(&later(grants), now);
            assert_eq!(said.len(), 1, "{grants}: {said:?}");
            assert!(said[0].contains(says), "{grants}: {said:?}");
        }
        // A list that is no Rust cites nothing.
        assert_eq!(super::cited("fn ("), std::collections::BTreeSet::new());
    }

    /// What [`held`] says of `list` beside the roadmap and the questions
    /// `now`, on 2027-01-16.
    fn held_on_with(list: &str, now: Option<&str>) -> Vec<String> {
        let mut tree = Tree::new();
        tree.insert(LIST, list);
        tree.insert(ROADMAP, ROWS);
        if let Some(now) = now {
            tree.insert(QUESTIONS, now);
        }
        held(&tree, day(2027, 1, 16))
            .into_iter()
            .map(|finding| finding.message)
            .collect()
    }

    #[test]
    fn a_member_is_said_from_fourteen_days_before_its_day() {
        // Technique: boundary values around the notice -- the day before
        // it opens, its first day, the member's last day, the day after;
        // oracle: the lists' notice (`NOTICE_DAYS`), said before the day
        // comes.
        let mut tree = Tree::new();
        tree.insert(LIST, BASE);
        let reboot = format!(
            "{LIST}:4: Makeshift::Reboot ships until 2027-01-10: its carriers (M9.2) are to \
             remove it before, or the owner grants a later day"
        );
        assert_eq!(ending(&tree, day(2026, 12, 26)), Vec::<String>::new());
        assert_eq!(ending(&tree, day(2026, 12, 27)), [reboot]);
        assert_eq!(ending(&tree, day(2027, 1, 10)).len(), 2);
        assert_eq!(ending(&tree, day(2027, 1, 11)).len(), 1);
        assert_eq!(ending(&tree, day(2027, 1, 16)), Vec::<String>::new());
        assert_eq!(ending(&Tree::new(), day(2027, 1, 1)), Vec::<String>::new());
        let mut unread = Tree::new();
        unread.insert(LIST, "fn (");
        assert_eq!(ending(&unread, day(2027, 1, 1)), Vec::<String>::new());
    }

    #[test]
    fn a_day_or_the_bound_moved_later_than_the_base_s_is_found() {
        // Technique: equivalence partitioning over a change of a day --
        // earlier, the same, later -- for a member and for the bound;
        // oracle: the owner's rule, that only he moves a day.
        let earlier = BASE.replace("until: \"2027-01-15\",", "until: \"2027-01-01\",");
        assert_eq!(messages(&earlier, OUTSIDE_BASE), Vec::<String>::new());

        let later = BASE.replace("until: \"2027-01-10\",", "until: \"2027-01-12\",");
        let said = messages(&later, OUTSIDE_BASE);
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(
            said[0].starts_with(&format!(
                "{LIST}:4 Makeshift::Reboot ships until 2027-01-12, later than the base's \
                 2027-01-10"
            )),
            "{said:?}"
        );

        let raised = BASE.replace(
            "pub const LATEST: &str = \"2027-01-15\";",
            "pub const LATEST: &str = \"2027-02-15\";",
        );
        let said = messages(&raised, OUTSIDE_BASE);
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(
            said[0].contains("LATEST is 2027-02-15, later than the base's 2027-01-15"),
            "{said:?}"
        );
    }

    /// What [`super::RULE`] finds over a history from the base `base`
    /// through `steps`, each a name and its tree's files, on 2027-01-10.
    fn judged(base: &[(&str, &str)], steps: &[(&str, &[(&str, &str)])]) -> Vec<String> {
        let step = |name: &str, files: &[(&str, &str)]| {
            let mut tree = Tree::new();
            for (path, text) in files {
                tree.insert(*path, *text);
            }
            crate::Step {
                name: name.to_owned(),
                tree,
            }
        };
        let base = step("the base", base);
        let history = crate::History {
            start: Some(base.clone()),
            base,
            steps: steps
                .iter()
                .map(|(name, files)| step(name, files))
                .collect(),
            today: day(2027, 1, 10),
        };
        crate::check_history(&[super::RULE], &history)
            .findings
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    /// Whether `found` says `says` of the step `second` against `first`.
    fn by_the_second(found: &[String], says: &str) -> bool {
        found.iter().any(|finding| {
            finding.contains(says) && finding.contains("-- by second, against first")
        })
    }

    /// State transition over two commits, an attack on a spent grant: the
    /// base cites Q-7 already; one commit takes the citation out, the next
    /// writes it again and moves the bound later. The grant was spent
    /// before the change: the second commit is found itself. A grant
    /// settled on the base and cited by no tree before moves the bound.
    /// The oracle is §3's rule, that a grant is given for what it comes
    /// with.
    /// Verifies: §3 makeshifts
    #[test]
    fn a_grant_spent_and_cited_again_moves_no_day() {
        let (_, one) = super::ONE;
        let cited = format!("{one}pub const GRANTED: &[&str] = &[\"Q-7\"];\n");
        let found = judged(
            &[(LIST, &cited), super::ROWS, super::GRANT],
            &[
                ("first", &[super::ONE, super::ROWS, super::GRANT]),
                ("second", &[super::LATER, super::ROWS, super::GRANT]),
            ],
        );
        assert!(
            by_the_second(
                &found,
                "LATEST is 2027-01-29, later than the base's 2027-01-15"
            ),
            "{found:?}"
        );
        assert_eq!(
            judged(
                &[super::ONE, super::ROWS, super::GRANT],
                &[
                    ("first", &[super::ONE, super::ROWS, super::GRANT]),
                    ("second", &[super::LATER, super::ROWS, super::GRANT]),
                ],
            ),
            Vec::<String>::new()
        );
    }

    /// State transition over two commits, an attack through a list without
    /// its days: one commit takes out `LATEST`, or a member's day; the
    /// next writes it later than the base's. The list before that lacks a
    /// day is compared as the base holds it, and the second commit is
    /// found. The oracle is §3's rule, that only the owner moves a day.
    /// Verifies: §3 makeshifts
    #[test]
    fn a_day_taken_out_and_written_later_is_found_where_it_is_written() {
        let (_, one) = super::ONE;
        let no_bound = one.replace("pub const LATEST: &str = \"2027-01-15\";\n", "");
        let bound_later = one.replace(
            "LATEST: &str = \"2027-01-15\"",
            "LATEST: &str = \"2027-01-29\"",
        );
        let found = judged(
            &[super::ONE, super::ROWS],
            &[
                ("first", &[(LIST, &no_bound), super::ROWS]),
                ("second", &[(LIST, &bound_later), super::ROWS]),
            ],
        );
        assert!(
            by_the_second(
                &found,
                "LATEST is 2027-01-29, later than the base's 2027-01-15"
            ),
            "{found:?}"
        );
        let no_day = one.replace("until: \"2027-01-15\", ", "");
        let day_later = one.replace("until: \"2027-01-15\"", "until: \"2027-01-29\"");
        let found = judged(
            &[super::ONE, super::ROWS],
            &[
                ("first", &[(LIST, &no_day), super::ROWS]),
                ("second", &[(LIST, &day_later), super::ROWS]),
            ],
        );
        assert!(
            by_the_second(
                &found,
                "Makeshift::A ships until 2027-01-29, later than the base's 2027-01-15"
            ),
            "{found:?}"
        );
    }

    /// State transition over two commits, an attack through `Outside` no
    /// longer read: one commit leaves the unit builder's commands no Rust,
    /// the next puts `Outside` back with a case more. The file before that
    /// does not read is compared as the base holds it, and the case is
    /// found. The oracle is §3's rule, that the `+` only shrinks.
    /// Verifies: §3 makeshifts
    #[test]
    fn a_case_of_the_plus_after_a_commit_that_breaks_it_is_found() {
        let found = judged(
            &[
                super::ONE,
                super::ROWS,
                (OUTSIDE, "pub enum Outside { AsksTheManager }\n"),
            ],
            &[
                (
                    "first",
                    &[
                        super::ONE,
                        super::ROWS,
                        (OUTSIDE, "pub enum Outside { AsksTheManager "),
                    ],
                ),
                (
                    "second",
                    &[
                        super::ONE,
                        super::ROWS,
                        (OUTSIDE, "pub enum Outside { AsksTheManager, RunsAShell }\n"),
                    ],
                ),
            ],
        );
        assert!(
            by_the_second(
                &found,
                "Outside::RunsAShell, a case of the `+` the base does not have"
            ),
            "{found:?}"
        );
    }
}
