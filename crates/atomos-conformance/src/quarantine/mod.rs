// SPDX-License-Identifier: Apache-2.0

//! The quarantine of flaky tests (decision 0259 §9, Q-643; CONTRIBUTING §7a
//! rule 15; roadmap M0.134; decision 0358, the owner's landing rules of
//! 2026-12-25): the one list of tests whose reds are chance.
//!
//! A flaky test -- one that passes now and then -- is mended at its cause,
//! never retried. Once its flakiness is proven on a tree without the
//! change a run judges, and until it is mended, it may be out of a gate's
//! way for seven days: a row of
//! [`LIST`], `ci/quarantine.tsv`, an ordinary list of exceptions of
//! CONTRIBUTING §10's grammar, declared
//!
//! each `<TAB>` a tab:
//!
//! ```text
//! # kind: exceptions
//! # columns:<TAB>test<TAB>signature<TAB>[failed:]<TAB>[runs:]<TAB>[condition:]<TAB>[captured:]<TAB>[owner:]<TAB>[entered:]<TAB>why
//! ```
//!
//! each row a test, named by the lists' one identity
//! ([`TestIdentity`], `<crate>/<lib|bin|test>/<target>/<full name>`), and a
//! debt read by their one core ([`Debt`]) -- `until:`, its entry's day and
//! seven more, and `row:` before its why, the owner's standing grant
//! `granted: Q-643` after them where the row is new. Its proof,
//! `captured:`, names the commit both its captures ran on and the two runs,
//! one failed and one passed: a run honours the row only where that commit
//! is in its base's history, a tree without the change it judges. The
//! driver reads which tests are quarantined by [`read`] and holds only
//! those [`admit`] admits ([`Admitted`]), writes the cause of a failure it
//! sees by [`signature`], and says where an entry stands by [`standing`].
//! Every entry is kept in the ledger, [`LEDGER`], a list of data that only
//! grows, so that no cause enters twice.
//!
//! Two rules over a change hold the list:
//!
//! - **C-QUARANTINE-1** (class P): every row reads and holds decision 0259
//!   §9's conditions -- its proof (it failed and it passed, two captures of
//!   one commit), its owner, its debt of [`HORIZON_DAYS`] days from its
//!   entry, its signature in its normal form, and its row of the ledger;
//!   commit by commit, the ledger only grows and no cause it held enters
//!   again.
//! - **C-QUARANTINE-2** (class S): no row names a test of security: a test
//!   whose `Verifies:` trace names a requirement whose quality key is
//!   security's -- its class in the specification's registry, wherever the
//!   test lies -- nor a test of a part of security ([`GUARDED`]) unless its
//!   trace names requirements all outside the security characteristic.
//!   The driver holds a row to the same refusal ([`admit`]) before it
//!   honours it, so that no run honours what the rule refuses.

mod cases;
mod trace;

use std::collections::BTreeSet;

use atomos_tsv::declaration::{Column, Kind, declared};
use atomos_tsv::list::{Row, rows};

use crate::lists::debt::{Debt, Unstated};
use crate::lists::identity::{TargetKind, TestIdentity};
use crate::{Change, ChangeRule, Class, Compared, Day, Finding, Tree};

/// The quarantine of flaky tests: a list of exceptions, each row a debt.
pub const LIST: &str = "ci/quarantine.tsv";

/// The ledger of every entry the quarantine had: a list of data that only
/// grows, by which no cause enters twice.
pub const LEDGER: &str = "ci/quarantine-entries.tsv";

/// The owner's standing grant of the quarantine (decision 0259 §9): the one
/// grant cited on more than one row of its list.
pub const GRANT: &str = "Q-643";

/// The days a test stays in quarantine after it entered: its last day is
/// seven days later (decision 0259 §9; decision 0358).
pub const HORIZON_DAYS: i64 = 7;

/// How many passes in a row, under the condition it failed under, mend a
/// quarantined test: one failure in a hundred bounded at 95 % (decision
/// 0259 §9, the rule of three).
pub const MENDED_AFTER: u32 = 300;

/// The most characters a signature has.
const LONGEST: usize = 160;

/// The id of the rule over the quarantine's proof.
const PROOF_ID: &str = "C-QUARANTINE-1";

/// The id of the rule over the tests of security.
const SECURITY_ID: &str = "C-QUARANTINE-2";

/// The specification, whose requirements a test's trace names.
pub const SPECIFICATION: &str = "docs/specification/";

/// The named columns of the quarantine's rows, in order: what a row is
/// about.
const NAMED: [&str; 2] = ["test", "signature"];

/// The named columns the quarantine's rows had before the lists' one
/// identity named a test, which a list declaring them is told of
/// (archreview-r50 R50-9(a); decision 0082: no former form is read).
const FORMER: [&str; 4] = ["crate", "target", "test", "signature"];

/// The keyed columns of the quarantine's rows, in order, each with how its
/// value is written.
const KEYED: [(&str, &str); 6] = [
    ("failed", "<the failures measured, a whole number>"),
    ("runs", "<the runs measured, a whole number>"),
    ("condition", "<the condition it failed under>"),
    (
        "captured",
        "<the commit both ran on, 40 hexadecimal digits> <a run where it failed> <a run where it \
         passed>, one space between",
    ),
    ("owner", "<the lane that mends it>"),
    ("entered", "<YYYY-MM-DD>"),
];

/// The named columns of the ledger's rows, in order.
const LEDGER_NAMED: [&str; 3] = ["test", "signature", "entered"];

/// A test in quarantine: a row of [`LIST`], read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Its line in the list, from one.
    pub line: usize,
    /// The test, by the lists' one identity: its crate, its program's
    /// target -- its kind and the name cargo gives it -- and its full name
    /// as libtest lists it (`atomos-files/test/window/a_window_opens`). The
    /// driver knows a failed test by the same identity, the target as the
    /// test programs' runner recorded it from cargo.
    pub test: TestIdentity,
    /// The cause it fails by, in its normal form ([`signature`]).
    pub signature: String,
    /// How many of the runs measured failed.
    pub failed: u32,
    /// How many runs were measured, under one condition, on one tree.
    pub runs: u32,
    /// The condition it failed under.
    pub condition: String,
    /// The two captures that prove it, and the commit they ran on.
    pub captured: Captured,
    /// The lane that mends it.
    pub owner: String,
    /// The day it entered.
    pub entered: Day,
    /// Its debt, read by the lists' one core: its last day (`until:`), the
    /// roadmap row whose work mends it (`row:`) and the owner's grant it
    /// cites, [`GRANT`] where the row is new.
    pub debt: Debt,
}

/// The proof of a test's flakiness: two runs of one commit, one where it
/// failed and one where it passed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Captured {
    /// The commit both ran on, its full name: a tree without the change a
    /// run judges where it is in that run's base's history (decision 0358).
    pub commit: String,
    /// A run where it failed: a gate's log or a run's id.
    pub failed: String,
    /// A run where it passed, on the same commit.
    pub passed: String,
}

/// Whether `name` is a commit's full name: 40 hexadecimal digits, in lower
/// case.
#[must_use]
pub fn is_commit(name: &str) -> bool {
    name.len() == 40
        && name
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Where a quarantined test stands on a day (decision 0259 §9's
/// transitions).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// Out of a gate's way: it runs, classified, and its failing sometimes
    /// makes the run exit 2.
    Quarantined,
    /// Past its last day: it fails every gate again.
    Expired,
    /// Passed [`MENDED_AFTER`] times in a row under its condition: it
    /// leaves the quarantine.
    Mended,
}

/// Where `entry` stands on `today`, having passed `clean_in_a_row` times in
/// a row under its condition: mended at [`MENDED_AFTER`], whatever the
/// day; else expired after its last day; else in quarantine.
#[must_use]
pub fn standing(entry: &Entry, today: Day, clean_in_a_row: u32) -> Standing {
    if clean_in_a_row >= MENDED_AFTER {
        Standing::Mended
    } else if today > entry.debt.until {
        Standing::Expired
    } else {
        Standing::Quarantined
    }
}

/// A part of the workspace whose tests are of security, never in quarantine
/// (decision 0259 §9): a whole crate, a test program of it, or a module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Guarded {
    /// The crate, as its manifest names it.
    pub krate: &'static str,
    /// The test program, by its target's kind and name as a
    /// [`TestIdentity`] names them, where only it is guarded.
    pub target: Option<(TargetKind, &'static str)>,
    /// The module, a path within its program, where only it is guarded.
    pub module: Option<&'static str>,
    /// What of security its tests are, in decision 0259 §9's words.
    pub why: &'static str,
}

/// The guarded part of `krate`: the whole crate.
const fn whole(krate: &'static str, why: &'static str) -> Guarded {
    Guarded {
        krate,
        target: None,
        module: None,
        why,
    }
}

/// The guarded test program of `krate` built from its integration test
/// `target`, `tests/<target>.rs` or `tests/<target>/main.rs`.
const fn program(krate: &'static str, target: &'static str, why: &'static str) -> Guarded {
    Guarded {
        krate,
        target: Some((TargetKind::Test, target)),
        module: None,
        why,
    }
}

/// The guarded module `module` of `krate`.
const fn module(krate: &'static str, module: &'static str, why: &'static str) -> Guarded {
    Guarded {
        krate,
        target: None,
        module: Some(module),
        why,
    }
}

/// The guarded module `module` of the test program of `krate` built from
/// its integration test `target`.
const fn within(
    krate: &'static str,
    target: &'static str,
    module: &'static str,
    why: &'static str,
) -> Guarded {
    Guarded {
        krate,
        target: Some((TargetKind::Test, target)),
        module: Some(module),
        why,
    }
}

/// The vault and its keys.
const VAULT: &str = "the vault and its keys";
/// Signatures.
const SIGNATURES: &str = "signatures";
/// Updates.
const UPDATES: &str = "updates";
/// Boot.
const BOOT: &str = "boot";
/// Login.
const LOGIN: &str = "login";
/// Permissions.
const PERMISSIONS: &str = "permissions";
/// The firewall, by the coordinator's reading of the list.
const FIREWALL: &str = "the firewall";

/// The tests of security, a closed set named part by part: decision 0259
/// §9's list -- the vault and its keys, signatures, updates, boot, login,
/// permissions, and, by the coordinator's reading, the firewall.
pub const GUARDED: &[Guarded] = &[
    whole("atomos-vault", VAULT),
    whole("atomos-secret", VAULT),
    // The keyring and the Secret Service: the keys a session unlocks.
    whole("atomos-keyring", VAULT),
    whole("atomos-secret-service", VAULT),
    whole("atomos-cryptography", SIGNATURES),
    whole("atomos-openssl", SIGNATURES),
    // A server's certificate held to the machine's trust store.
    whole("atomos-https", SIGNATURES),
    whole("atomos-ledger", SIGNATURES),
    // The journal's seal.
    whole("atomos-journal", SIGNATURES),
    whole("atomos-update", UPDATES),
    // The updates and their rollback floor an image expects.
    module("atomos-config", "expectations::updates", UPDATES),
    whole("atomos-init", BOOT),
    whole("atomos-image", BOOT),
    // The one reader of ELF, by which the build lays what init and every
    // service need to start: atomos-image's until roadmap M15.133.
    whole("atomos-elf", BOOT),
    whole("atomos-login", LOGIN),
    whole("atomos-login-client", LOGIN),
    whole("atomos-greeter", LOGIN),
    whole("atomos-greeter-model", LOGIN),
    // The account databases a login reads.
    whole("atomos-accounts", LOGIN),
    whole("atomos-password-policy", LOGIN),
    whole("atomos-permissions", PERMISSIONS),
    whole("atomos-polkit-agent", PERMISSIONS),
    whole("atomos-polkit-agent-model", PERMISSIONS),
    whole("atomos-confinement", PERMISSIONS),
    whole("atomos-peer", PERMISSIONS),
    // What an app may reach of the person's: the portal's grants.
    whole("atomos-portal", PERMISSIONS),
    // A client heeding only its service's owner: permissions, until the
    // coordinator's reading says otherwise.
    module("atomos-network-manager", "supplicant", PERMISSIONS),
    // Its tests as a program of their own: a stranger's forged signal
    // refused among them.
    program("atomos-network-manager", "supplicant", PERMISSIONS),
    // Confinement.
    program("atomos-picture-loader", "confined", PERMISSIONS),
    // A packet socket confined to its own card (REQ-SYSCALL-3,
    // confidentiality): the flakes stage's first run found one of its
    // tests flaky, and the list held no part of it (flakesbase, 2026-12-25).
    module("atomos-syscall", "net", PERMISSIONS),
    program("atomos-files-thumbnailer", "confined", PERMISSIONS),
    // Certificates.
    program("atomos-node", "shipped", SIGNATURES),
    // The publish barrier: a machine takes only a generation proven first.
    module("atomos-cli", "publish", UPDATES),
    whole("atomos-ingress", FIREWALL),
    // The program's attachments, budgets, leases and statements, which the
    // build and the units share.
    whole("atomos-ingress-definition", FIREWALL),
    program("atomos-config", "filtering", FIREWALL),
    program("atomos-config", "reputation", FIREWALL),
    program("atomos-modules", "filtering", FIREWALL),
    program("atomos-modules", "pair", FIREWALL),
    program("atomos-modules", "reputation", FIREWALL),
    // The firewall module, its unit tests and its program's.
    module("atomos-modules", "firewall", FIREWALL),
    program("atomos-modules", "firewall", FIREWALL),
    // The firewall and the vault an image expects.
    within("atomos-config", "expectations", "firewall", FIREWALL),
    within("atomos-config", "expectations", "vault", VAULT),
];

/// The part of [`GUARDED`] the test `test` is in, where it is a test of
/// security: a whole crate's, a program's where the program is it, or a
/// module's where the test's path lies beneath it.
#[must_use]
pub fn guarded(test: &TestIdentity) -> Option<&'static Guarded> {
    GUARDED.iter().find(|part| {
        part.krate == test.crate_name
            && part
                .target
                .is_none_or(|(kind, name)| test.target.kind == kind && test.target.name == name)
            && part.module.is_none_or(|module| {
                test.test
                    .strip_prefix(module)
                    .is_some_and(|rest| rest.starts_with("::"))
            })
    })
}

/// The normal form of a failure's cause, by which both a row's signature
/// and a failure the driver sees are written: the panic's `site`,
/// `<file>:<line>:<column>`, reduced to `<file>:<line>` with the file made
/// relative to its crate -- everything up to the last `crates/<name>/`,
/// or `crates/<place>/<name>/` after the move, taken off -- then `: ` and
/// the first line of `message`, trimmed, in
/// [`normalised`]'s form.
#[must_use]
pub fn signature(site: &str, message: &str) -> String {
    let first = message.lines().next().unwrap_or_default().trim();
    normalised(&format!("{}: {first}", reduced(site)))
}

/// A panic's `site` reduced to its file, relative to its crate, and its
/// line.
fn reduced(site: &str) -> &str {
    let site = site.trim();
    let site = match site.rsplit_once(':') {
        Some((rest, column))
            if digits(column) && rest.rsplit_once(':').is_some_and(|(_, line)| digits(line)) =>
        {
            rest
        }
        _ => site,
    };
    let start = site
        .match_indices("crates/")
        .filter(|(at, _)| *at == 0 || site[..*at].ends_with('/'))
        .filter_map(|(at, _)| {
            // The crate's directory, flat or under its place, taken off.
            let krate = crate::domains::in_crate(&site[at..])?;
            (!krate.within.is_empty()).then_some(at + krate.directory.len() + 1)
        })
        .last();
    start.map_or(site, |at| &site[at..])
}

/// Whether `text` is one digit or more and nothing else.
fn digits(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit())
}

/// `signature` in its normal form: its first line, each control character
/// a space, trimmed; a leading site, `<file>.rs:<line>:` of a relative
/// file, kept; in the rest, every token that begins with `/` -- an absolute
/// path -- written `<path>`, then every run of eight or more hexadecimal
/// digits `<h>`, then every run of decimal digits `<n>`; cut to at most
/// 160 characters and trimmed again. A text in its normal form is its own:
/// `normalised(normalised(s)) == normalised(s)`.
#[must_use]
pub fn normalised(signature: &str) -> String {
    let line: String = signature
        .lines()
        .next()
        .unwrap_or_default()
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect();
    let line = line.trim();
    let (site, message) = line.split_at(site_end(line).unwrap_or(0));
    let said = format!("{site}{}", numbers(&runs(&paths(message), 8, "<h>"), 1));
    said.chars()
        .take(LONGEST)
        .collect::<String>()
        .trim_end()
        .to_owned()
}

/// Where the site `line` begins with ends, after its colon: a relative
/// file's path without whitespace, `.rs:`, its line and `:`, no longer than
/// a signature.
fn site_end(line: &str) -> Option<usize> {
    site(line).map(|(_, end)| end)
}

/// The site `line` begins with, as [`site_end`] reads it: where its line
/// begins, after `.rs:`, and where the site ends, after its colon.
fn site(line: &str) -> Option<(usize, usize)> {
    let at = line.find(".rs:")?;
    let path = &line[..at];
    if path.is_empty() || path.starts_with('/') || path.contains(char::is_whitespace) {
        return None;
    }
    let rest = &line[at + 4..];
    let length = rest.bytes().take_while(u8::is_ascii_digit).count();
    let end = at + 4 + length + 1;
    (length > 0 && rest.as_bytes().get(length) == Some(&b':') && line[..end].len() <= LONGEST)
        .then_some((at + 4, end))
}

/// A cause as two failures are the same one by: `signature` without its
/// site's line -- `src/window.rs: assertion failed` for
/// `src/window.rs:61: assertion failed` -- so that an edit that moves the
/// test's lines makes no new cause of the same failure (decision 0259 §9:
/// not entered a second time for the same cause).
#[must_use]
pub fn unlined(signature: &str) -> String {
    site(signature).map_or_else(
        || signature.to_owned(),
        |(line, end)| format!("{}{}", &signature[..line], &signature[end..]),
    )
}

/// `text` with every token that begins with `/` -- after whitespace, or at
/// its start -- written `<path>`.
fn paths(text: &str) -> String {
    let mut said = String::with_capacity(text.len());
    let mut within = false;
    let mut after_space = true;
    for character in text.chars() {
        if character.is_whitespace() {
            within = false;
        } else if after_space && character == '/' {
            within = true;
            said.push_str("<path>");
        }
        after_space = character.is_whitespace();
        if !within {
            said.push(character);
        }
    }
    said
}

/// `text` with every run of `least` or more hexadecimal digits written
/// `instead`.
fn runs(text: &str, least: usize, instead: &str) -> String {
    replaced(text, least, instead, |character| {
        character.is_ascii_hexdigit()
    })
}

/// `text` with every run of `least` or more decimal digits written `<n>`.
fn numbers(text: &str, least: usize) -> String {
    replaced(text, least, "<n>", |character| character.is_ascii_digit())
}

/// `text` with every run of `least` or more characters `of` takes written
/// `instead`.
fn replaced(text: &str, least: usize, instead: &str, of: fn(char) -> bool) -> String {
    let mut said = String::with_capacity(text.len());
    let mut run = String::new();
    let flush = |run: &mut String, said: &mut String| {
        if run.chars().count() >= least {
            said.push_str(instead);
        } else {
            said.push_str(run);
        }
        run.clear();
    };
    for character in text.chars() {
        if of(character) {
            run.push(character);
        } else {
            flush(&mut run, &mut said);
            said.push(character);
        }
    }
    flush(&mut run, &mut said);
    said
}

/// Whether `signature` is in its normal form: [`normalised`] leaves it as
/// it is.
#[must_use]
pub fn is_normal(signature: &str) -> bool {
    normalised(signature) == signature
}

/// The tests in quarantine the list `text` holds, each row read; or, where
/// a row or the list does not read, every such place by its line (nought
/// for the list as a whole), each naming the field and how to write it.
/// It reads the list by the lists' one declaration and row reader, and
/// never panics.
///
/// # Errors
///
/// Every line that is no entry -- a declaration other than the
/// quarantine's, a row not of its columns, a field missing or that does not
/// read -- with why.
pub fn read(text: &str) -> Result<Vec<Entry>, Vec<(usize, String)>> {
    let (entries, wrong) = read_each(text);
    if wrong.is_empty() {
        Ok(entries)
    } else {
        Err(wrong)
    }
}

/// The columns named `names`, in order.
fn named(names: &[&str]) -> Vec<Column> {
    names
        .iter()
        .map(|name| Column::Named((*name).to_owned()))
        .collect()
}

/// The columns the quarantine declares.
fn columns() -> Vec<Column> {
    named(&NAMED)
        .into_iter()
        .chain(
            KEYED
                .iter()
                .map(|(key, _)| Column::Keyed((*key).to_owned())),
        )
        .chain([Column::Named("why".to_owned())])
        .collect()
}

/// The columns the ledger declares.
fn ledger_columns() -> Vec<Column> {
    LEDGER_NAMED
        .iter()
        .chain(&["why"])
        .map(|name| Column::Named((*name).to_owned()))
        .collect()
}

/// The entries of `text` that read, and apart, every place that does not,
/// by its line.
fn read_each(text: &str) -> (Vec<Entry>, Vec<(usize, String)>) {
    let declaration = match declared(text, false) {
        Ok(declaration) => declaration,
        Err(wrong) => {
            return (
                Vec::new(),
                wrong
                    .into_iter()
                    .map(|(line, why)| (line, why.to_string()))
                    .collect(),
            );
        }
    };
    if declaration.kind != Kind::Exceptions || declaration.columns != columns() {
        let former = declaration.columns.starts_with(&named(&FORMER));
        return (
            Vec::new(),
            vec![(
                0,
                format!(
                    "declares {}: write `# kind: exceptions` and `# columns:<TAB>test<TAB>\
                     signature<TAB>[failed:]<TAB>[runs:]<TAB>[condition:]<TAB>[captured:]<TAB>\
                     [owner:]<TAB>[entered:]<TAB>why`, a test named by the lists' one identity \
                     `<crate>/<lib|bin|test>/<target>/<full name>`",
                    if former {
                        "the quarantine's former columns crate, target and test, which one test \
                         column replaced (archreview-r50 R50-9(a); decision 0082: no former form \
                         is read before 1.0)"
                    } else {
                        "another list than the quarantine"
                    }
                ),
            )],
        );
    }
    let (rows, misread) = rows(text, &declaration);
    let mut wrong: Vec<(usize, String)> = misread
        .into_iter()
        .map(|(line, why)| (line, why.to_string()))
        .collect();
    let mut entries = Vec::new();
    for row in &rows {
        match entry(row) {
            Ok(entry) => entries.push(entry),
            Err(why) => wrong.extend(why.into_iter().map(|why| (row.line, why))),
        }
    }
    wrong.sort();
    (entries, wrong)
}

/// What makes a field of the quarantine's row, or its ledger, not read,
/// each condition a variant.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
enum Unread {
    /// A keyed column the row lacks.
    #[error("has no `{key}:` column: write `{key}: {form}` in its place, a tab before it")]
    NoColumn {
        /// The column's key.
        key: String,
        /// How its value is written.
        form: &'static str,
    },
    /// A count that is no whole number.
    #[error("`{key}: {said}` is no whole number: write `{key}: <n>`, digits")]
    NoNumber {
        /// The column's key.
        key: String,
        /// What it says.
        said: String,
    },
    /// A day that is none of the calendar.
    #[error("`{key}: {said}` is no day of the calendar: write `{key}: <YYYY-MM-DD>`")]
    NoDay {
        /// The column's key.
        key: String,
        /// What it says.
        said: String,
    },
    /// Captures that are not a commit and two distinct references.
    #[error(
        "`captured: {0}` is not a commit and two captures: write `captured: <the commit both ran \
         on, 40 hexadecimal digits> <a run where it failed> <a run where it passed>`, the runs \
         distinct, one space between -- the commit a tree without the change a run judges \
         (decision 0358)"
    )]
    NotTwoCaptures(String),
    /// A test that is not named by the lists' one identity.
    #[error(
        "names the test `{0}`: write it as the lists' one identity names a test, \
         `<crate>/<lib|bin|test>/<target>/<full name>` -- the target as cargo names it, \
         `atomos-files/test/window/browser::tests::a_window_opens` -- never a pattern"
    )]
    NoTest(String),
    /// A column of the row's debt missing or not of its form.
    #[error("{0} -- {DEBT}")]
    Debt(Unstated),
    /// A ledger not declared as one.
    #[error(
        "{LEDGER} does not read as the ledger: declare `# kind: data` and `# \
         columns:<TAB>test<TAB>signature<TAB>entered<TAB>why`"
    )]
    NoLedger,
}

/// The keyed value `key` of `row`, or why there is none.
fn keyed<'a>(row: &'a Row, key: &str) -> Result<&'a str, Unread> {
    row.keyed
        .iter()
        .find_map(|said| said.strip_prefix(key)?.strip_prefix(": "))
        .ok_or_else(|| Unread::NoColumn {
            key: key.to_owned(),
            form: KEYED
                .iter()
                .find(|(known, _)| *known == key)
                .map_or("<value>", |(_, form)| form),
        })
}

/// The whole number `key` of `row` says, or why it does not.
fn count(row: &Row, key: &str) -> Result<u32, Unread> {
    let said = keyed(row, key)?;
    said.parse::<u32>()
        .ok()
        .filter(|_| digits(said))
        .ok_or_else(|| Unread::NoNumber {
            key: key.to_owned(),
            said: said.to_owned(),
        })
}

/// The day `said` is, as `key`'s, or why it is none.
fn day(key: &str, said: &str) -> Result<Day, Unread> {
    Day::written(said).ok_or_else(|| Unread::NoDay {
        key: key.to_owned(),
        said: said.to_owned(),
    })
}

/// What a row without a debt's columns is told.
const DEBT: &str = "a quarantine is a debt, its last day and the roadmap row that mends it, and \
                    a grant alone holds no test out of a gate's way";

/// The value `result` holds, or none, its why put into `wrong`.
fn noted<T>(wrong: &mut Vec<String>, result: Result<T, Unread>) -> Option<T> {
    result.map_err(|why| wrong.push(why.to_string())).ok()
}

/// The entry `row` is, or every field of it that does not read.
fn entry(row: &Row) -> Result<Entry, Vec<String>> {
    let mut wrong = Vec::new();
    let mut columns = row.named();
    let (named, signature) = (
        columns.next().unwrap_or_default(),
        columns.next().unwrap_or_default(),
    );
    let test = noted(
        &mut wrong,
        TestIdentity::of(named).ok_or_else(|| Unread::NoTest(named.to_owned())),
    );
    let failed = noted(&mut wrong, count(row, "failed"));
    let runs = noted(&mut wrong, count(row, "runs"));
    let condition = noted(&mut wrong, keyed(row, "condition").map(str::to_owned));
    let captured = noted(
        &mut wrong,
        keyed(row, "captured").and_then(|said| {
            match said.split(' ').collect::<Vec<_>>().as_slice() {
                [commit, failed, passed]
                    if is_commit(commit)
                        && !failed.is_empty()
                        && !passed.is_empty()
                        && failed != passed =>
                {
                    Ok(Captured {
                        commit: (*commit).to_owned(),
                        failed: (*failed).to_owned(),
                        passed: (*passed).to_owned(),
                    })
                }
                _ => Err(Unread::NotTwoCaptures(said.to_owned())),
            }
        }),
    );
    let owner = noted(&mut wrong, keyed(row, "owner").map(str::to_owned));
    let entered = noted(
        &mut wrong,
        keyed(row, "entered").and_then(|said| day("entered", said)),
    );
    let debt = Debt::of(row)
        .map_err(|unstated| {
            wrong.extend(
                unstated
                    .into_iter()
                    .map(|why| Unread::Debt(why).to_string()),
            );
        })
        .ok();
    match (
        test, failed, runs, condition, captured, owner, entered, debt,
    ) {
        (
            Some(test),
            Some(failed),
            Some(runs),
            Some(condition),
            Some(captured),
            Some(owner),
            Some(entered),
            Some(debt),
        ) => Ok(Entry {
            line: row.line,
            test,
            signature: signature.to_owned(),
            failed,
            runs,
            condition,
            captured,
            owner,
            entered,
            debt,
        }),
        _ => Err(wrong),
    }
}

/// Whether `name` is a lane's: lower-case letters, digits and `-`, one or
/// more.
fn is_lane(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// The commit that introduced the quarantine and its ledger, by its full
/// hash: the one step judged by no ledger before it.
const INTRODUCED: &str = "f8a00dccdb62a32fe9b90f7aae41fae6a1f476dd";

/// The rule over the quarantine's proof.
pub(crate) const PROOF: ChangeRule = ChangeRule {
    id: PROOF_ID,
    paragraph: "\u{a7}10",
    holds: "every row of ci/quarantine.tsv reads and holds decision 0259 §9's conditions: it failed \
            and it passed, two captures of one commit prove it, a lane owns it, its debt ends seven \
            days after it entered, not later than today, its signature is in its normal form and \
            the ledger keeps its entry; commit by commit, the ledger only grows and no cause it \
            held enters again",
    class: Class::Positive,
    spellings: &[crate::Spelling {
        text: "rs",
        unreached: Some(crate::classes::CARGO),
    }],
    places: &[LIST, LEDGER],
    compared: Some(Compared {
        subject: LEDGER,
        places: &[LIST, LEDGER],
        present: |tree| tree.file(LEDGER).is_some(),
        reads,
        introduced: INTRODUCED,
        grown,
    }),
    held: Some(proven),
    breakers: cases::PROOF_BREAKERS,
    passers: cases::PROOF_PASSERS,
};

/// The places the rule over the tests of security reads: the list, the
/// specification, and the crates, where a row's test and its trace are.
const SECURITY_PLACES: &[&str] = &[LIST, SPECIFICATION, "crates/"];

/// The rule over the tests of security.
pub(crate) const SECURITY: ChangeRule = ChangeRule {
    id: SECURITY_ID,
    paragraph: "\u{a7}10",
    holds: "no row of ci/quarantine.tsv names a test of security: one whose Verifies: trace names \
            a requirement whose quality key is security's, wherever it lies, or one of the vault \
            and its keys, signatures, updates, boot, login, permissions or the firewall but one \
            whose trace names requirements of the specification all outside the security \
            characteristic",
    class: Class::Security,
    spellings: &[
        crate::Spelling {
            text: "bin",
            unreached: Some(crate::classes::CARGO),
        },
        crate::Spelling {
            text: "lib",
            unreached: Some(crate::classes::CARGO),
        },
        crate::Spelling {
            text: "M0",
            unreached: Some(crate::classes::PAGE),
        },
        crate::Spelling {
            text: "security",
            unreached: Some(crate::classes::PAGE),
        },
    ],
    places: SECURITY_PLACES,
    compared: None,
    held: Some(unguarded),
    breakers: cases::SECURITY_BREAKERS,
    passers: cases::SECURITY_PASSERS,
};

/// A finding of the rule `rule` at `line` of `path`.
fn finding(rule: &'static str, path: &str, line: usize, message: String) -> Finding {
    Finding {
        path: path.to_owned(),
        line,
        column: 0,
        rule,
        message,
    }
}

/// The text of the file at `path` of `tree`, where it holds one.
fn text(tree: &Tree, path: &str) -> Option<String> {
    tree.file(path)
        .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
}

/// The ledger's rows, read from `text`; or why it does not read.
fn ledger(text: &str) -> Result<Vec<Row>, Unread> {
    match declared(text, false) {
        Ok(declaration)
            if declaration.kind == Kind::Data && declaration.columns == ledger_columns() =>
        {
            Ok(rows(text, &declaration).0)
        }
        _ => Err(Unread::NoLedger),
    }
}

/// What a row of the ledger or an entry is about without its day: the
/// cause it entered for, its test as written and its signature without
/// its line ([`unlined`]).
fn cause(test: &str, signature: &str) -> String {
    [test, &unlined(signature)].join("\t")
}

/// The cause a row of the ledger is of: its subject without its day, its
/// signature without its line.
fn ledger_cause(row: &Row) -> String {
    let mut fields = row.named();
    let mut next = || fields.next().unwrap_or_default();
    let (test, signature) = (next(), next());
    cause(test, signature)
}

/// Whether the file at `path` of `tree` reads as [`PROOF`] reads it: the
/// ledger as a list of data of its columns, the quarantine without a
/// wrong row.
fn reads(tree: &Tree, path: &str) -> bool {
    text(tree, path).is_some_and(|text| match path {
        LEDGER => ledger(&text).is_ok(),
        _ => read_each(&text).1.is_empty(),
    })
}

/// The causes of the entries of the quarantine `tree` holds.
fn entered_causes(tree: &Tree) -> BTreeSet<String> {
    text(tree, LIST)
        .map_or_default(|text| read_each(&text).0)
        .iter()
        .map(|entry| cause(&entry.test.to_string(), &entry.signature))
        .collect()
}

/// Every place of the step that breaks [`PROOF`] against the tree before
/// it: a row of the ledger before gone or changed ([`kept`]), and an entry
/// for a cause the ledger before holds that the quarantine before had not.
fn grown(change: &Change<'_>) -> Vec<Finding> {
    let mut found = kept(change);
    let Some(list) = text(change.tree, LIST) else {
        return found;
    };
    let ledger_before: BTreeSet<String> = text(change.before, LEDGER)
        .and_then(|text| ledger(&text).ok())
        .map_or_default(|rows| rows.iter().map(ledger_cause).collect());
    let entries_before = entered_causes(change.before);
    for entry in read_each(&list).0 {
        let cause = cause(&entry.test.to_string(), &entry.signature);
        if ledger_before.contains(&cause) && !entries_before.contains(&cause) {
            found.push(finding(
                PROOF_ID,
                LIST,
                entry.line,
                format!(
                    "{} entered the quarantine for the cause `{}` before, as the ledger before \
                     says: a test is not entered a second time for the same cause (decision 0259 \
                     §9) -- mend it at its cause",
                    entry.test, entry.signature
                ),
            ));
        }
    }
    found
}

/// Every place of the change's last tree, `tree`, that breaks [`PROOF`] on
/// `today`: a row that does not read or does not hold its conditions, an
/// entry the ledger lacks, and a cause the ledger holds twice.
fn proven(tree: &Tree, today: Day) -> Vec<Finding> {
    let mut found = Vec::new();
    let Some(list) = text(tree, LIST) else {
        return found;
    };
    let (entries, wrong) = read_each(&list);
    found.extend(
        wrong
            .into_iter()
            .map(|(line, why)| finding(PROOF_ID, LIST, line, why)),
    );
    let held = match text(tree, LEDGER).map(|text| ledger(&text)) {
        Some(Ok(rows)) => Some(rows),
        unread => {
            if !entries.is_empty() {
                let why = match unread {
                    Some(Err(why)) => why.to_string(),
                    _ => format!(
                        "{LEDGER} is not there: every test that enters the quarantine is a row of \
                         its ledger, a list of data that only grows"
                    ),
                };
                found.push(finding(PROOF_ID, LEDGER, 0, why));
            }
            None
        }
    };
    // One row a cause, ever: its day of entry is then fixed, and so is the
    // last day seven after it.
    if let Some(held) = &held {
        let mut causes = BTreeSet::new();
        for row in held {
            if !causes.insert(ledger_cause(row)) {
                found.push(finding(
                    PROOF_ID,
                    LEDGER,
                    row.line,
                    format!(
                        "enters `{}` a second time: the ledger holds one row a cause, its day of \
                         entry fixed, so that no quarantine is dated again (decision 0259 §9)",
                        ledger_cause(row).replace('\t', " ")
                    ),
                ));
            }
        }
    }
    for entry in &entries {
        let said = |why: String| finding(PROOF_ID, LIST, entry.line, why);
        found.extend(unproven(entry, today).into_iter().map(said));
        let test = entry.test.to_string();
        // Its row of the ledger as it is written: the signature whole.
        let subject = [test.as_str(), &entry.signature, &entry.entered.to_string()].join("\t");
        if let Some(held) = &held
            && !held.iter().any(|row| row.subject == subject)
        {
            found.push(said(format!(
                "{} is in no row of the ledger: add to {LEDGER} the row `{}<TAB>entered by \
                 <lane>` -- the ledger keeps every entry, so that no cause enters twice",
                entry.test,
                subject.replace('\t', "<TAB>")
            )));
        }
    }
    found
}

/// What of decision 0259 §9's conditions `entry` does not hold on `today`,
/// each said with the condition.
fn unproven(entry: &Entry, today: Day) -> Vec<String> {
    let mut wrong = Vec::new();
    let test = &entry.test;
    if entry.failed == 0 {
        wrong.push(format!(
            "{test} failed in none of its {} runs: a quarantine stands on proof, its failures \
             measured -- `failed:` at least 1",
            entry.runs
        ));
    } else if entry.failed >= entry.runs {
        wrong.push(format!(
            "{test} failed {} of {} runs: failing each time it is broken, not flaky, and fails the \
             gate until it is mended -- a quarantine holds a test that failed some runs and \
             passed others",
            entry.failed, entry.runs
        ));
    }
    if !is_lane(&entry.owner) {
        wrong.push(format!(
            "{test} is owned by `{}`, which is no lane: name the lane that mends it, lower-case \
             letters, digits and `-`",
            entry.owner
        ));
    }
    if entry.entered > today {
        wrong.push(format!(
            "{test} entered on {}, after today, {today}: an entry is written on the day it is \
             made",
            entry.entered
        ));
    }
    let last = entry.entered.plus(HORIZON_DAYS);
    if entry.debt.until != last {
        wrong.push(format!(
            "{test} stands until {}, where it entered on {}: its last day is {HORIZON_DAYS} days \
             after it entered (decision 0259 §9; decision 0358) -- set until: {last}",
            entry.debt.until, entry.entered
        ));
    }
    if !is_normal(&entry.signature) {
        wrong.push(format!(
            "{test}'s signature `{}` is not in its normal form: write `{}`, as the driver writes \
             the failure it sees",
            entry.signature,
            normalised(&entry.signature)
        ));
    }
    wrong
}

/// Every row of the ledger before the step the step's has not, each a
/// finding: the ledger only grows.
fn kept(change: &Change<'_>) -> Vec<Finding> {
    let Some(Ok(before)) = text(change.before, LEDGER).map(|text| ledger(&text)) else {
        return Vec::new();
    };
    let now = text(change.tree, LEDGER)
        .and_then(|text| ledger(&text).ok())
        .unwrap_or_default();
    let unlined = |row: &Row| Row {
        line: 0,
        ..row.clone()
    };
    let mut left: Vec<Row> = now.iter().map(unlined).collect();
    before
        .iter()
        .filter_map(|was| {
            let at = left.iter().position(|row| *row == unlined(was));
            match at {
                Some(at) => {
                    left.remove(at);
                    None
                }
                None => Some(finding(
                    PROOF_ID,
                    LEDGER,
                    was.line,
                    format!(
                        "the row of {} entered {} that the ledger before holds is gone or \
                         changed: the ledger only grows, so that no cause enters twice -- put \
                         the row back as it was",
                        was.first,
                        was.named().next_back().unwrap_or_default()
                    ),
                )),
            }
        })
        .collect()
}

/// Why the test of `entry` may never be in quarantine, read in `tree` --
/// its test's sources and the specification -- against the
/// specification's `requirements`: a test of security, by its trace's
/// registry class wherever it lies, or of a part of security ([`GUARDED`])
/// whose trace does not admit it; none where it may be.
fn refusal(
    tree: &Tree,
    entry: &Entry,
    requirements: &std::collections::BTreeMap<String, bool>,
) -> Option<String> {
    let part = guarded(&entry.test);
    let why = trace::refused(tree, &entry.test, requirements)?;
    Some(match part {
        Some(part) => format!(
            "{} is a test of {}, and a test of {} is never in quarantine (decision 0259 §9): \
             {why} -- mend it, or trace it to requirements all outside security",
            entry.test, part.why, part.why
        ),
        None => format!(
            "{} is in quarantine only by the class of what it verifies, read whole and all \
             outside security, since a test of security never is (decision 0259 §9; decision \
             0358): {why} -- mend it, or trace it to requirements all outside security",
            entry.test
        ),
    })
}

/// A row of the quarantine the security rule admits: a run honours no other
/// ([`admit`] is the one way to one).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Admitted {
    /// The row.
    entry: Entry,
}

impl Admitted {
    /// The row admitted.
    #[must_use]
    pub fn entry(&self) -> &Entry {
        &self.entry
    }
}

/// `entry` admitted, its test and the specification read in `tree` -- the
/// base a run judges against, which holds the row -- by the refusal of
/// C-QUARANTINE-2; or why it is refused.
///
/// # Errors
///
/// The test may be one of security: what C-QUARANTINE-2 says of it.
pub fn admit(tree: &Tree, entry: Entry) -> Result<Admitted, Refused> {
    match refusal(tree, &entry, &trace::requirements(tree)) {
        None => Ok(Admitted { entry }),
        Some(why) => Err(Refused::Security { why }),
    }
}

/// Why a row of the quarantine is not admitted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    /// Its test is, or may be, one of security: C-QUARANTINE-2's words.
    #[error("{why}")]
    Security {
        /// The rule's words.
        why: String,
    },
}

/// Every place of the change's last tree, `tree`, that breaks
/// [`SECURITY`], on any day.
fn unguarded(tree: &Tree, _today: Day) -> Vec<Finding> {
    let Some(list) = text(tree, LIST) else {
        return Vec::new();
    };
    let requirements = trace::requirements(tree);
    read_each(&list)
        .0
        .iter()
        .filter_map(|entry| {
            let why = refusal(tree, entry, &requirements)?;
            Some(finding(SECURITY_ID, LIST, entry.line, why))
        })
        .collect()
}

#[cfg(test)]
mod tests;
