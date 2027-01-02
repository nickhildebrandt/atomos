// SPDX-License-Identifier: Apache-2.0

//! The one list of the known reds (decision 0259 §9, Q-643; CONTRIBUTING
//! §7a rule 15; roadmap M0.134; decision 0358, the owner's landing rules of
//! 2026-12-25; decision 0438, the landing until 1.0): the quarantine of
//! flaky tests, whose reds are chance, and, until 1.0, the reds landed with
//! the change that brought them.
//!
//! A flaky test -- one that passes now and then -- is mended at its cause,
//! never retried. Once its flakiness is proven on a tree without the
//! change a run judges, and until it is mended, it may be out of a gate's
//! way for seven days. A red that takes long to repeat lands, until 1.0,
//! with the change that brought it, known, owned and mended within seven
//! days (the owner, 2026-12-29 02:15). Each is a row of
//! [`LIST`], `ci/quarantine.tsv`, an ordinary list of exceptions of
//! CONTRIBUTING §10's grammar, declared
//!
//! each `<TAB>` a tab:
//!
//! ```text
//! # kind: exceptions
//! # columns:<TAB>test<TAB>signature<TAB>[kind:]<TAB>[class:]<TAB>[verifies:]<TAB>[measures:]<TAB>[failed:]<TAB>[runs:]<TAB>[condition:]<TAB>[captured:]<TAB>[owner:]<TAB>[entered:]<TAB>why
//! ```
//!
//! each row a test, named by the lists' one identity
//! ([`TestIdentity`], `<crate>/<lib|bin|test>/<target>/<full name>`) -- or,
//! a landed row's, a job of the driver's whose red is no test's
//! (`<stage>/<job>[/<crate>]`; [`Identity`]) -- the kind of red it knows
//! ([`Red`], `kind: flaky` or `kind: landed`), and a debt read by their one
//! core ([`Debt`]) -- `until:`, its entry's day and seven more, and `row:`
//! before its why, the owner's standing grant of its kind after them where
//! the row is new ([`Red::grant`]). Past its last day ([`past`]) a row of
//! either kind holds the landings that change its test program's own crate,
//! never its owner's mend and never a revert, and no others, judged at the
//! landing alone, never in a stage (decision 0424 points 3 and 5;
//! [`Standing::Expired`]).
//!
//! - **A flaky row** ([`Entry`]) is proven by `failed:` and `runs:` measured
//!   under one `condition:`, and `captured:`, the commit both its captures
//!   ran on and the two runs, one failed and one passed: a run honours the
//!   row only where that commit is in its base's history, a tree without
//!   the change it judges. The driver reads which tests are quarantined by
//!   [`read`] and holds only those [`admit`] admits ([`Admitted`]), writes
//!   the cause of a failure it sees by [`signature`], and says where an
//!   entry stands by [`standing`].
//! - **A landed row** ([`Landed`]) is proven by `captured:`, the commit it
//!   was first seen on and the run it failed in there, its evidence, and
//!   sorted by `class:` ([`Sorted`]): `security` or `other`, with one line
//!   of reason. It takes nothing out of a gate's way: no run honours it --
//!   [`admit`] takes a flaky row alone -- and its test fails every run it
//!   fails. A landed row of security ([`of_security`]: a trace to a
//!   requirement of security, or one that cannot be read, whatever its
//!   class; a test of no trace by its kind whose row names no requirement
//!   of the base's outside security, `verifies:`; else its class
//!   `security`; and a row without a class) holds
//!   every release while it stands, and stands only where the red is the
//!   base's, not the change's; from 1.0 every row holds every release, and
//!   a landed row stands in no tree ([`reached_first_release`]): from then
//!   on every change is gated in full.
//!
//! Every entry is kept in the ledger, [`LEDGER`], a list of data that only
//! grows, so that no cause enters twice, a landed test enters once but by
//! a decision of its own that its row names, and no term is extended.
//!
//! Two rules over a change hold the list:
//!
//! - **C-QUARANTINE-1** (class P): every row reads and holds its kind's
//!   conditions -- a flaky row decision 0259 §9's proof (it failed and it
//!   passed, two captures of one commit), a landed row the run it failed in
//!   and a tree before 1.0 -- and both an owner, a debt of
//!   [`HORIZON_DAYS`] days from its entry, the standing grant of its kind
//!   where it cites one, a signature in its normal form, and a row of the
//!   ledger; commit by commit, the ledger only grows, no cause it held
//!   enters again, and no landed test it held enters again but by a
//!   decision of its own that its row names.
//! - **C-QUARANTINE-2** (class S): no flaky row names a test of security: a
//!   test whose `Verifies:` trace names a requirement whose quality key is
//!   security's -- its class in the specification's registry, wherever the
//!   test lies -- nor a test of a part of security ([`GUARDED`]) unless its
//!   trace names requirements all outside the security characteristic.
//!   The driver holds a row to the same refusal ([`admit`]) before it
//!   honours it, so that no run honours what the rule refuses. A test's
//!   class is read in the change and, where the base holds the test, in
//!   the base, the stricter winning, so that no change traces its own test
//!   out of security. And no
//!   landed row of security stands that the change brings: one stands only
//!   where the base's list holds it already, or the commit it was first
//!   seen on is in the base's history and the run it failed in there shows
//!   it, its evidence read by the driver ([`cited`],
//!   [`crate::History::based`]) -- a security property the change itself
//!   breaks never lands, and a row's word alone shows nothing. Nor does a
//!   change make a landed row of security of the base's one of no
//!   security, read in its own tree alone as a release of it reads it: its
//!   test traced away from security, its `verifies:` or its class changed,
//!   or its requirement made another class's while its row stays, or its
//!   test renamed, moved or removed while the base's list holds the row. A
//!   security test that rightly ceases to be one changes its requirement
//!   first, in the open, and its row goes with it.

mod cases;
mod trace;

use std::collections::BTreeSet;

use atomos_tsv::declaration::{Column, Kind, declared};
use atomos_tsv::list::{Row, rows};

use crate::lists::debt::{Debt, Unstated};
use crate::lists::identity::{Identity, TargetKind, TestIdentity};
use crate::{Change, ChangeRule, Class, Compared, Day, Finding, LastTree, Tree};

/// The quarantine of flaky tests: a list of exceptions, each row a debt.
pub const LIST: &str = "ci/quarantine.tsv";

/// The ledger of every entry the quarantine had: a list of data that only
/// grows, by which no cause enters twice.
pub const LEDGER: &str = "ci/quarantine-entries.tsv";

/// The owner's standing grant of the quarantine of flaky tests (decision
/// 0259 §9), cited on more than one flaky row of its list.
pub const GRANT: &str = "Q-643";

/// The owner's standing grant of the reds landed until 1.0 (the owner,
/// 2026-12-29 02:15; decision 0438), cited on more than one landed row of
/// the list.
pub const LANDED_GRANT: &str = "Q-723";

/// The first number of the first release, 1.0: the reds landed until it
/// end there (decision 0438).
pub const FIRST_RELEASE: u64 = 1;

/// The workspace's manifest, whose version says whether 1.0 is reached.
pub const MANIFEST: &str = "Cargo.toml";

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
const KEYED: [(&str, &str); 10] = [
    ("kind", "<flaky or landed>"),
    ("class", "<security or other>, <one line of reason>"),
    (
        "verifies",
        "<the requirement its test verifies, one id the base's specification holds>",
    ),
    (
        "measures",
        "<the file or directory a job of the whole workspace measures, a path from the \
         repository's root>",
    ),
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

/// The keyed columns that prove a flaky row alone: a count of failures
/// under one condition, which a landed row is not proven by.
const FLAKY_ONLY: [&str; 3] = ["failed", "runs", "condition"];

/// The keyed columns that sort a landed red alone -- its class, and the
/// requirement a test of no trace by its kind verifies: a flaky row is
/// never one of security (C-QUARANTINE-2), and needs no sorting.
const LANDED_ONLY: [&str; 2] = ["class", "verifies"];

/// How a landed row's `captured:` is written.
const SEEN: &str = "<the commit it was first seen on, 40 hexadecimal digits> <the run it failed \
                    in there>, one space between";

/// The named columns of the ledger's rows, in order.
const LEDGER_NAMED: [&str; 3] = ["test", "signature", "entered"];

/// The kind of red a row of [`LIST`] knows: what proves it, and whether a
/// run honours it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Red {
    /// A flaky test, proven by two captures of one commit, one failed and
    /// one passed: a run honours it ([`Entry`]).
    Flaky,
    /// A red landed with the change that brought it, until 1.0, proven by
    /// the run it failed in: no run honours it ([`Landed`]).
    Landed,
}

impl Red {
    /// Every kind, in the order the list's documentation names them.
    pub const ALL: [Self; 2] = [Self::Flaky, Self::Landed];

    /// Its word, as a row's `kind:` writes it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Flaky => "flaky",
            Self::Landed => "landed",
        }
    }

    /// The owner's standing grant of its rows: [`GRANT`] or
    /// [`LANDED_GRANT`].
    #[must_use]
    pub const fn grant(self) -> &'static str {
        match self {
            Self::Flaky => GRANT,
            Self::Landed => LANDED_GRANT,
        }
    }

    /// The kind named `name`, as a row's `kind:` writes it.
    #[must_use]
    pub fn named(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|red| red.word() == name)
    }
}

/// Whether `grant` is the owner's standing grant of a kind of the list's
/// rows, given for every row of its kind (C-LISTS-2).
#[must_use]
pub fn is_standing(grant: &str) -> bool {
    Red::ALL.iter().any(|red| red.grant() == grant)
}

/// What a landed red is of, as its sorter says (`class:`; the coordinator,
/// 2026-12-29): whether it holds every image while it stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sort {
    /// A red of security: no machine gets an image until it is mended.
    Security,
    /// Any other red: it holds no image.
    Other,
}

impl Sort {
    /// Every sort, in the order the list's documentation names them.
    pub const ALL: [Self; 2] = [Self::Security, Self::Other];

    /// Its word, as a row's `class:` writes it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Security => "security",
            Self::Other => "other",
        }
    }

    /// The sort named `name`, as a row's `class:` writes it.
    #[must_use]
    pub fn named(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|sort| sort.word() == name)
    }
}

/// A landed red's sorting: its sort and the one line of its reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sorted {
    /// What it is of.
    pub sort: Sort,
    /// Why, in one line.
    pub why: String,
}

/// Whether `version`, a workspace's version as Cargo writes it, is of 1.0
/// or later: its first number [`FIRST_RELEASE`] or more, whatever its
/// pre-release -- `1.0.0-nightly.20270101` is a release of 1.0 -- read by
/// the workspace's one reader of a version ([`atomos_intake::version`]);
/// none where it is no version.
#[must_use]
pub fn reached_first_release(version: &str) -> Option<bool> {
    atomos_intake::version::read(version)
        .ok()
        .map(|read| read.number(0) >= FIRST_RELEASE)
}

atomos_error::error! {
    /// Why whether a workspace is of 1.0 or later is not known, each
    /// condition a variant.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unversioned {
        /// The manifest is not there.
        #[error("{MANIFEST} is not there to say the workspace's version")]
        NoManifest,
        /// The manifest does not read.
        #[error("{MANIFEST} does not read")]
        Unread(#[source] atomos_cargo_workspace::Error),
        /// The manifest names no version of the workspace.
        #[error("{MANIFEST} names no version of [workspace.package]")]
        NoVersion,
        /// The version it names is no version.
        #[error("{MANIFEST}'s version `{0}` is no version")]
        NotAVersion(String),
    }
}

/// Whether the workspace of `tree` is of 1.0 or later, by its manifest's
/// version ([`reached_first_release`]).
///
/// # Errors
///
/// Why it is not known: the manifest is not there, does not read, names no
/// version of the workspace or one that is no version.
pub fn released(tree: &Tree) -> Result<bool, Unversioned> {
    let text = text(tree, MANIFEST).ok_or(Unversioned::NoManifest)?;
    let version = atomos_cargo_workspace::manifest::read(&text)
        .map_err(Unversioned::Unread)?
        .version
        .ok_or(Unversioned::NoVersion)?;
    reached_first_release(&version).ok_or(Unversioned::NotAVersion(version))
}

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

/// A red landed with the change that brought it (decision 0438): a row of
/// [`LIST`] of the kind [`Red::Landed`], read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Landed {
    /// Its line in the list, from one.
    pub line: usize,
    /// What is red: a test, by the lists' one identity, or a job of the
    /// driver's whose red is no test's ([`Identity`]).
    pub identity: Identity,
    /// The cause it fails by, in its normal form ([`signature`]).
    pub signature: String,
    /// Where it was first seen.
    pub seen: Seen,
    /// What its sorter says it is of, where a sorter said it: a row without
    /// one counts as one of security ([`of_security`]).
    pub class: Option<Sorted>,
    /// The requirement its test verifies, as its row names it
    /// (`verifies:`): what classes a test of no trace by its kind, a QEMU
    /// test's among them, where the base's specification holds it
    /// ([`of_security`]).
    pub verifies: Option<String>,
    /// The place a job of the whole workspace measures (`measures:`), a
    /// file or directory by its path from the repository's root, which the
    /// tree holds: what the landing holds it by past its last day (decision
    /// 0424 point 5). Every row naming such a job has one, and no other
    /// row.
    pub measures: Option<String>,
    /// The lane that mends it.
    pub owner: String,
    /// The day it entered.
    pub entered: Day,
    /// Its debt: its last day, the roadmap row whose work mends it and the
    /// owner's grant it cites, [`LANDED_GRANT`] where the row is new.
    pub debt: Debt,
    /// Its why: its evidence, and where its test enters again, the decision
    /// of its own that lets it.
    pub why: String,
}

/// Where a landed red was first seen: the commit, and the run it failed in
/// there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    /// The commit, its full name: the tree that landed with it.
    pub commit: String,
    /// The run it failed in, its evidence: the name of its directory
    /// beneath the runs' directory (`target/ci/<run>`), where the driver
    /// reads it to find the red the base's ([`crate::History::based`]).
    pub run: String,
}

/// The rows of [`LIST`], read, by their kind.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Listed {
    /// The flaky tests: the rows a run may honour.
    pub flaky: Vec<Entry>,
    /// The reds landed: rows no run honours.
    pub landed: Vec<Landed>,
}

impl Listed {
    /// Every row of either kind, as every kind says it ([`Listing`]), in
    /// the order of their lines.
    #[must_use]
    pub fn rows(&self) -> Vec<Listing<'_>> {
        let mut rows: Vec<_> = self
            .flaky
            .iter()
            .map(|entry| Listing {
                line: entry.line,
                identity: Identity::Test(entry.test.clone()),
                signature: &entry.signature,
                measures: None,
                owner: &entry.owner,
                entered: entry.entered,
                until: entry.debt.until,
            })
            .chain(self.landed.iter().map(|landed| Listing {
                line: landed.line,
                identity: landed.identity.clone(),
                signature: &landed.signature,
                measures: landed.measures.as_deref(),
                owner: &landed.owner,
                entered: landed.entered,
                until: landed.debt.until,
            }))
            .collect();
        rows.sort_by_key(|listing| listing.line);
        rows
    }
}

/// A row of [`LIST`] of either kind, as every kind says it: what the rules
/// over the whole list, the release's hold and the landing's judgement of
/// a last day read alike, by one code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listing<'a> {
    /// Its line in the list, from one.
    pub line: usize,
    /// What is red: a test, or, a landed row's, a job of the driver's.
    pub identity: Identity,
    /// The cause it fails by, as written.
    pub signature: &'a str,
    /// The place a job of the whole workspace measures, a path from the
    /// repository's root ([`Landed::measures`]); none for any other row.
    pub measures: Option<&'a str>,
    /// The lane that mends it.
    pub owner: &'a str,
    /// The day it entered.
    pub entered: Day,
    /// Its last day.
    pub until: Day,
}

impl Listing<'_> {
    /// What it is about without its day: what it names and its signature
    /// without its line ([`unlined`]), the one cause a row and its row of
    /// the ledger share.
    #[must_use]
    pub fn cause(&self) -> String {
        cause(&self.identity.to_string(), self.signature)
    }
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
/// transitions; decision 0424 points 3 and 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// Out of a gate's way: it runs, classified, and its failing sometimes
    /// makes the run exit 2.
    Quarantined,
    /// Past its last day. No stage judges the day -- a run honours the row as
    /// before it, and the lists' rule reads only that its `until:` is a day of
    /// the calendar -- the landing does: the row holds the landings that change
    /// its test program's own crate, never its owner's mend and never a revert,
    /// and no others, and is never extended (`cargo xtask __overdue`; decision
    /// 0424 point 5).
    Expired,
    /// Passed [`MENDED_AFTER`] times in a row under its condition: it
    /// leaves the quarantine.
    Mended,
}

/// Where `entry` stands on `today`, having passed `clean_in_a_row` times in
/// a row under its condition: mended at [`MENDED_AFTER`], whatever the
/// day; else expired after its last day ([`past`]); else in quarantine.
#[must_use]
pub fn standing(entry: &Entry, today: Day, clean_in_a_row: u32) -> Standing {
    if clean_in_a_row >= MENDED_AFTER {
        Standing::Mended
    } else if past(entry.debt.until, today) {
        Standing::Expired
    } else {
        Standing::Quarantined
    }
}

/// Whether a row whose last day is `until` is past it on `today`: from the
/// day after it -- on its last day it still stands. The one reading of a
/// row's term, of either kind, for the run's word and the landing's
/// judgement alike.
#[must_use]
pub fn past(until: Day, today: Day) -> bool {
    today > until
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
    // What PID 1 holds a sealed credential on the ESP to, and where it
    // hands the signed PCR policy on (roadmap M3.307).
    whole("atomos-init-interface", BOOT),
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

/// The rows the list `text` holds, each read by its kind; or, where a row
/// or the list does not read, every such place by its line (nought for the
/// list as a whole), each naming the field and how to write it. It reads
/// the list by the lists' one declaration and row reader, and never
/// panics.
///
/// # Errors
///
/// Every line that is no row -- a declaration other than the
/// quarantine's, a row not of its columns, a field missing, not of its
/// kind or that does not read -- with why.
pub fn read(text: &str) -> Result<Listed, Vec<(usize, String)>> {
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

/// The rows of `text` that read, and apart, every place that does not, by
/// its line.
fn read_each(text: &str) -> (Listed, Vec<(usize, String)>) {
    let declaration = match declared(text, false) {
        Ok(declaration) => declaration,
        Err(wrong) => {
            return (
                Listed::default(),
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
            Listed::default(),
            vec![(
                0,
                format!(
                    "declares {}: write `# kind: exceptions` and `# columns:<TAB>test<TAB>\
                     signature<TAB>[kind:]<TAB>[class:]<TAB>[verifies:]<TAB>\
                     [measures:]<TAB>[failed:]<TAB>[runs:]<TAB>\
                     [condition:]<TAB>\
                     [captured:]<TAB>[owner:]<TAB>[entered:]<TAB>why`, a test named by the lists' \
                     one identity `<crate>/<lib|bin|test>/<target>/<full name>`",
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
    let mut listed = Listed::default();
    for row in &rows {
        match entry(row) {
            Ok(Kinded::Flaky(entry)) => listed.flaky.push(entry),
            Ok(Kinded::Landed(landed)) => listed.landed.push(landed),
            Err(why) => wrong.extend(why.into_iter().map(|why| (row.line, why))),
        }
    }
    wrong.sort();
    (listed, wrong)
}

atomos_error::error! {
    /// What makes a field of the quarantine's row, or its ledger, not read,
    /// each condition a variant.
    #[derive(Debug, Clone, PartialEq, Eq)]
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
        /// A kind the list does not know.
        #[error("`kind: {0}` is no kind of the list's: write `kind: flaky` or `kind: landed`")]
        NoKind(String),
        /// A count of failures on a landed row.
        #[error(
            "`{0}:` proves a flaky test, and a landed red is proven by the run it failed in: take it \
             out, and write `captured: {SEEN}`"
        )]
        NotOfLanded(&'static str),
        /// A sorting on a flaky row.
        #[error(
            "`{0}:` sorts a landed red, and a flaky row is never one of security \
             (C-QUARANTINE-2): take it out"
        )]
        NotOfFlaky(&'static str),
        /// A landed row's sorting that is not a sort and its why.
        #[error(
            "`class: {0}` is not a sort and why: write `class: security, <why>` or `class: other, \
             <why>`, one line of reason after the comma"
        )]
        NoSort(String),
        /// A landed row's requirement that is not one id.
        #[error(
            "`verifies: {0}` is not one requirement: write `verifies: <id>`, the one requirement the \
             test verifies as the base's specification names it, `REQ-NET-1`"
        )]
        NoRequirement(String),
        /// A landed row's capture that is not a commit and a run.
        #[error("`captured: {0}` is not a commit and a run: write `captured: {SEEN}`")]
        NotSeen(String),
        /// Captures that are not a commit and two distinct references.
        #[error(
            "`captured: {0}` is not a commit and two captures: write `captured: <the commit both ran \
             on, 40 hexadecimal digits> <a run where it failed> <a run where it passed>`, the runs \
             distinct, one space between -- the commit a tree without the change a run judges \
             (decision 0358)"
        )]
        NotTwoCaptures(String),
        /// A test that is not named by the lists' one identity, nor a job of
        /// the driver's.
        #[error(
            "names the test `{0}`: write it as the lists' one identity names a test, \
             `<crate>/<lib|bin|test>/<target>/<full name>` -- the target as cargo names it, \
             `atomos-files/test/window/browser::tests::a_window_opens` -- or, for a landed red that \
             is no test's, the driver's job, `<stage>/<job>` or `<stage>/<job>/<crate>` \
             (`coverage/measured/atomos-tpm`) -- never a pattern"
        )]
        NoTest(String),
        /// A flaky row that names a job.
        #[error(
            "names the job `{0}` on a flaky row: a run honours a flaky row by the test it repeats, \
             and a job is no test -- a red of a job is a landed row, `kind: landed`"
        )]
        JobNotFlaky(String),
        /// A job of the whole workspace without the place it measures.
        #[error(
            "names the job `{0}` of the whole workspace and no place it measures: write `measures: \
             <the file or directory it measures, a path from the repository's root>`, which the \
             landing holds the row by past its last day (decision 0424 point 5)"
        )]
        NoMeasures(String),
        /// A place measured named on a row whose red is of one crate.
        #[error(
            "names `{0}`, judged by its crate, and a place it measures: `measures:` is a job's of the \
             whole workspace alone -- take it out"
        )]
        MeasuresOfOne(String),
        /// A place measured that is no path from the repository's root.
        #[error(
            "`measures: {0}` is no path from the repository's root: write a file or a directory, \
             relative, without a space, `.` or `..`, an empty part or a closing `/`"
        )]
        NoPlace(String),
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

/// A row of the list, read by its kind.
enum Kinded {
    /// A flaky test's.
    Flaky(Entry),
    /// A red landed's.
    Landed(Landed),
}

/// What every row says, whatever its kind: what it names, its signature,
/// its owner, the day it entered and its debt.
struct Common {
    /// What it names: a test, or a job of the driver's.
    identity: Identity,
    /// Its cause, as written.
    signature: String,
    /// The lane that mends it.
    owner: String,
    /// The day it entered.
    entered: Day,
    /// Its debt.
    debt: Debt,
    /// Its why, its last column.
    why: String,
}

/// The kind of red `row` knows, or why it names none the list knows.
fn kind(row: &Row) -> Result<Red, Unread> {
    let said = keyed(row, "kind")?;
    Red::named(said).ok_or_else(|| Unread::NoKind(said.to_owned()))
}

/// The row `row` is, read by its kind, or every field of it that does not
/// read.
fn entry(row: &Row) -> Result<Kinded, Vec<String>> {
    let mut wrong = Vec::new();
    let red = noted(&mut wrong, kind(row));
    let common = common(row, &mut wrong);
    let kinded = match red {
        Some(Red::Flaky) => {
            let proof = flaky(row, &mut wrong);
            // A run honours a flaky row by the test it repeats.
            let test = common.as_ref().and_then(|common| match &common.identity {
                Identity::Test(test) => Some(test.clone()),
                Identity::Job(job) => {
                    wrong.push(Unread::JobNotFlaky(job.to_string()).to_string());
                    None
                }
            });
            proof.zip(common).zip(test).map(
                |(((failed, runs, condition, captured), common), test)| {
                    Kinded::Flaky(Entry {
                        line: row.line,
                        test,
                        signature: common.signature,
                        failed,
                        runs,
                        condition,
                        captured,
                        owner: common.owner,
                        entered: common.entered,
                        debt: common.debt,
                    })
                },
            )
        }
        Some(Red::Landed) => {
            let columns = landed(row, &mut wrong);
            if let (Some((_, _, _, measures)), Some(common)) = (&columns, &common) {
                wrong.extend(
                    scoped(&common.identity, measures.as_deref()).map(|why| why.to_string()),
                );
            }
            columns
                .zip(common)
                .map(|((seen, class, verifies, measures), common)| {
                    Kinded::Landed(Landed {
                        line: row.line,
                        identity: common.identity,
                        signature: common.signature,
                        seen,
                        class,
                        verifies,
                        measures,
                        owner: common.owner,
                        entered: common.entered,
                        debt: common.debt,
                        why: common.why,
                    })
                })
        }
        None => None,
    };
    kinded.filter(|_| wrong.is_empty()).ok_or(wrong)
}

/// What `row` says whatever its kind, or none, every field that does not
/// read put into `wrong`.
fn common(row: &Row, wrong: &mut Vec<String>) -> Option<Common> {
    let mut columns = row.named();
    let (named, signature) = (
        columns.next().unwrap_or_default(),
        columns.next().unwrap_or_default(),
    );
    let identity = noted(
        wrong,
        Identity::of(named).ok_or_else(|| Unread::NoTest(named.to_owned())),
    );
    let owner = noted(wrong, keyed(row, "owner").map(str::to_owned));
    let entered = noted(
        wrong,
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
    Some(Common {
        identity: identity?,
        signature: signature.to_owned(),
        owner: owner?,
        entered: entered?,
        debt: debt?,
        why: row.why.clone(),
    })
}

/// A flaky row's proof -- its failures, its runs, its condition and its
/// captures -- or none, every field that does not read put into `wrong`.
fn flaky(row: &Row, wrong: &mut Vec<String>) -> Option<(u32, u32, String, Captured)> {
    for key in LANDED_ONLY {
        if keyed(row, key).is_ok() {
            wrong.push(Unread::NotOfFlaky(key).to_string());
        }
    }
    if keyed(row, "measures").is_ok() {
        let named = row.named().next().unwrap_or_default();
        wrong.push(Unread::MeasuresOfOne(named.to_owned()).to_string());
    }
    let failed = noted(wrong, count(row, "failed"));
    let runs = noted(wrong, count(row, "runs"));
    let condition = noted(wrong, keyed(row, "condition").map(str::to_owned));
    let captured = noted(
        wrong,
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
    Some((failed?, runs?, condition?, captured?))
}

/// What a landed row reads beside what every row says: where it was first
/// seen, its sorting and the requirement it verifies, and the place it
/// measures, each where it has one.
type LandedRead = (Seen, Option<Sorted>, Option<String>, Option<String>);

/// Why a row naming `identity` and measuring `measures` is of no scope the
/// landing can judge it by: a job of the whole workspace measures a place,
/// and nothing else names one; or none.
fn scoped(identity: &Identity, measures: Option<&str>) -> Option<Unread> {
    match (identity, measures) {
        (Identity::Job(job), None) if job.crate_name.is_none() => {
            Some(Unread::NoMeasures(job.to_string()))
        }
        (Identity::Job(job), Some(_)) if job.crate_name.is_none() => None,
        (_, Some(_)) => Some(Unread::MeasuresOfOne(identity.to_string())),
        (_, None) => None,
    }
}

/// Whether `path` is a path from the repository's root: relative, of
/// parts neither empty nor `.` nor `..`, without a space.
fn is_place(path: &str) -> bool {
    !path.is_empty()
        && !path.contains(char::is_whitespace)
        && path
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

/// A landed row's proof -- where it was first seen -- its sorting and the
/// place it measures where it has them, or none, every field that does not
/// read, and every count of a flaky test's it holds, put into `wrong`.
fn landed(row: &Row, wrong: &mut Vec<String>) -> Option<LandedRead> {
    for key in FLAKY_ONLY {
        if keyed(row, key).is_ok() {
            wrong.push(Unread::NotOfLanded(key).to_string());
        }
    }
    let class = match keyed(row, "class") {
        Err(_) => Some(None),
        Ok(said) => noted(wrong, sorted(said).map(Some)),
    };
    let verifies = match keyed(row, "verifies") {
        Err(_) => Some(None),
        Ok(said) => noted(
            wrong,
            Some(said)
                .filter(|id| {
                    !id.is_empty()
                        && !id.contains(|character: char| {
                            character.is_whitespace() || character == ','
                        })
                })
                .map(|id| Some(id.to_owned()))
                .ok_or_else(|| Unread::NoRequirement(said.to_owned())),
        ),
    };
    let measures = match keyed(row, "measures") {
        Err(_) => Some(None),
        Ok(said) => noted(
            wrong,
            Some(said)
                .filter(|path| is_place(path))
                .map(|path| Some(path.to_owned()))
                .ok_or_else(|| Unread::NoPlace(said.to_owned())),
        ),
    };
    let Ok(said) = keyed(row, "captured") else {
        wrong.push(
            Unread::NoColumn {
                key: "captured".to_owned(),
                form: SEEN,
            }
            .to_string(),
        );
        return None;
    };
    let seen = noted(
        wrong,
        match said.split(' ').collect::<Vec<_>>().as_slice() {
            [commit, run] if is_commit(commit) && !run.is_empty() => Ok(Seen {
                commit: (*commit).to_owned(),
                run: (*run).to_owned(),
            }),
            _ => Err(Unread::NotSeen(said.to_owned())),
        },
    );
    Some((seen?, class?, verifies?, measures?))
}

/// The sorting a landed row's `class:` says, `said`: a sort's word, a
/// comma, and its why; or why it is none.
fn sorted(said: &str) -> Result<Sorted, Unread> {
    said.split_once(", ")
        .and_then(|(word, why)| {
            Some(Sorted {
                sort: Sort::named(word)?,
                why: why.trim().to_owned(),
            })
        })
        .filter(|sorted| !sorted.why.is_empty())
        .ok_or_else(|| Unread::NoSort(said.to_owned()))
}

/// Whether `name` is a lane's: lower-case letters, digits and `-`, one or
/// more.
#[must_use]
pub fn is_lane(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// The commit that introduced the quarantine and its ledger, by its full
/// hash: the one step judged by no ledger before it.
const INTRODUCED: &str = "f8a00dccdb62a32fe9b90f7aae41fae6a1f476dd";

/// The places the rule over the list's proof reads: the list, its ledger,
/// the workspace's manifest, whose version says whether 1.0 is reached, and
/// the records of the decisions, whose own decision lets a landed test
/// enter again.
const PROOF_PLACES: &[&str] = &[LIST, LEDGER, MANIFEST, DECISIONS];

/// The records of the decisions, each `<number>-<title>.md`.
const DECISIONS: &str = "docs/decisions/";

/// The rule over the quarantine's proof.
pub(crate) const PROOF: ChangeRule = ChangeRule {
    id: PROOF_ID,
    paragraph: "\u{a7}10",
    holds: "every row of ci/quarantine.tsv reads and holds its kind's conditions -- a flaky row \
            decision 0259 §9's, it failed and it passed, two captures of one commit prove it; a \
            landed row decision 0438's, the run it failed in on the commit it was first seen on \
            proves it, in a tree whose workspace version is before 1.0 -- and each: a lane owns \
            it, its debt ends seven days after it entered, not later than today, it cites no \
            standing grant but its kind's, its signature is in its normal form and the ledger \
            keeps its entry; commit by commit, the ledger only grows, no cause it held enters \
            again, and no landed test it held enters again but by the owner's grant that names \
            it",
    class: Class::Positive,
    places: PROOF_PLACES,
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
/// specification, and the crates, where a row's test and its trace are --
/// in the change's last tree and in its base, whose list says which landed
/// reds are the base's.
const SECURITY_PLACES: &[&str] = &[LIST, SPECIFICATION, "crates/"];

/// The rule over the tests of security.
pub(crate) const SECURITY: ChangeRule = ChangeRule {
    id: SECURITY_ID,
    paragraph: "\u{a7}10",
    holds: "no flaky row of ci/quarantine.tsv -- a row a run honours -- names a test of security: \
            one whose Verifies: trace names a requirement whose quality key is security's, \
            wherever it lies, or one of the vault and its keys, signatures, updates, boot, login, \
            permissions or the firewall but one whose trace names requirements of the \
            specification all outside the security characteristic, read in the change and, \
            where the base holds the test, in the base, the stricter winning; and no landed \
            row of security -- traced to a requirement of security or by a trace that cannot \
            be read, of no trace by its kind and naming no requirement of the base's outside \
            security, sorted security, or not sorted -- stands but where the base's list holds \
            it already or the commit it was first seen on is in the base's history and its run \
            there, read by the driver, shows it; nor does a change make a landed row of security \
            of the base's one of no security, its test traced away from security, its verifies: \
            or its class changed, or its requirement made another class's while its row stays, \
            or its test renamed, moved or removed -- a security test that rightly ceases to be \
            one changes its requirement first, in the open, and its row goes with it",
    class: Class::Security,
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

/// The causes of the rows of the list `tree` holds, of either kind.
fn entered_causes(tree: &Tree) -> BTreeSet<String> {
    text(tree, LIST)
        .map_or_default(|text| read_each(&text).0)
        .rows()
        .iter()
        .map(Listing::cause)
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
    let listed = read_each(&list).0;
    for entry in &listed.flaky {
        let (line, test, signature) = (entry.line, &entry.test, entry.signature.as_str());
        let cause = cause(&test.to_string(), signature);
        if ledger_before.contains(&cause) && !entries_before.contains(&cause) {
            found.push(finding(
                PROOF_ID,
                LIST,
                line,
                format!(
                    "{test} entered the list for the cause `{signature}` before, as the ledger \
                     before says: a test is not entered a second time for the same cause, and no \
                     term is extended (decision 0259 §9; decision 0438) -- mend it at its cause"
                ),
            ));
        }
    }
    found.extend(entered_once(change, &listed.landed));
    found
}

/// Every landed row of `landed`, the step's, whose test the ledger before
/// the step holds while the list before held it not as entered on the same
/// day, each a finding of [`PROOF`] -- but one whose row names a decision
/// of its own that names the test ([`redecided`]): a landed test enters
/// once, and no term is extended by a new signature or a new day (the
/// coordinator, 2026-12-29, on decision 0438).
fn entered_once(change: &Change<'_>, landed: &[Landed]) -> Vec<Finding> {
    let tests_before: BTreeSet<String> = text(change.before, LEDGER)
        .and_then(|text| ledger(&text).ok())
        .map_or_default(|rows| {
            rows.iter()
                .map(|row| row.named().next().unwrap_or_default().to_owned())
                .collect()
        });
    let listed_before = text(change.before, LIST).map_or_default(|text| read_each(&text).0);
    let kept = |row: &Landed| {
        listed_before
            .rows()
            .iter()
            .any(|listing| listing.identity == row.identity && listing.entered == row.entered)
    };
    landed
        .iter()
        .filter(|row| tests_before.contains(&row.identity.to_string()) && !kept(row))
        .filter(|row| !redecided(change.grants, row))
        .map(|row| {
            finding(
                PROOF_ID,
                LIST,
                row.line,
                format!(
                    "{} entered the list before, as the ledger before says: a landed test enters \
                     once, and no term is extended by a new signature or a new day (decision \
                     0438) -- mend it at its cause, or name in its row's why `decision <nnnn>`, a \
                     decision of its own recorded on the base that names the test and its new \
                     cause",
                    row.identity
                ),
            )
        })
        .collect()
}

/// Whether the landed row `row` names a decision of its own that lets its
/// test enter again, read in the change's base, `base`: its why says
/// `decision <nnnn>`, four digits, and the base's record of that number
/// names the test by the lists' one identity.
fn redecided(base: &Tree, row: &Landed) -> bool {
    let test = row.identity.to_string();
    let named: BTreeSet<&str> = row
        .why
        .match_indices("decision ")
        .filter_map(|(at, word)| row.why.get(at + word.len()..at + word.len() + 4))
        .filter(|number| digits(number))
        .collect();
    base.under(&[DECISIONS]).any(|(path, bytes)| {
        path.strip_prefix(DECISIONS)
            .and_then(|name| name.split_once('-'))
            .is_some_and(|(number, rest)| {
                named.contains(number)
                    && std::path::Path::new(rest)
                        .extension()
                        .is_some_and(|extension| extension.eq_ignore_ascii_case("md"))
                    && String::from_utf8_lossy(bytes).contains(&test)
            })
    })
}

/// Every place of the change's last tree that breaks [`PROOF`] on the day
/// of the run: a row that does not read or does not hold its kind's
/// conditions, a landed row in a tree of 1.0 or later, an entry the ledger
/// lacks, and a cause the ledger holds twice.
fn proven(end: &LastTree<'_>) -> Vec<Finding> {
    let (tree, today) = (end.tree, end.today);
    let mut found = Vec::new();
    let Some(list) = text(tree, LIST) else {
        return found;
    };
    let (listed, wrong) = read_each(&list);
    found.extend(
        wrong
            .into_iter()
            .map(|(line, why)| finding(PROOF_ID, LIST, line, why)),
    );
    let rows = listed.rows();
    let held = match text(tree, LEDGER).map(|text| ledger(&text)) {
        Some(Ok(rows)) => Some(rows),
        unread => {
            if !rows.is_empty() {
                let why = match unread {
                    Some(Err(why)) => why.to_string(),
                    _ => format!(
                        "{LEDGER} is not there: every test that enters the list is a row of its \
                         ledger, a list of data that only grows"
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
    let said = |line: usize| move |why: String| finding(PROOF_ID, LIST, line, why);
    for entry in &listed.flaky {
        found.extend(unproven(entry).into_iter().map(said(entry.line)));
        found.extend(
            owed(&Owed::of_flaky(entry), today)
                .into_iter()
                .map(said(entry.line)),
        );
    }
    if let Some(first) = listed.landed.first() {
        let before_one = match released(tree) {
            Ok(false) => None,
            Ok(true) => Some(format!(
                "the workspace's version is of 1.0 or later ({MANIFEST}): from 1.0 no red lands \
                 and every change is gated in full (decision 0438) -- mend each landed red, or \
                 take out the change that brought it, before the version says 1.0"
            )),
            Err(why) => Some(format!(
                "{}, and a landed row stands only in a tree before 1.0 (decision 0438)",
                atomos_error::said(&why)
            )),
        };
        if let Some(why) = before_one {
            found.push(finding(PROOF_ID, LIST, first.line, why));
        }
    }
    for landed in &listed.landed {
        found.extend(
            owed(&Owed::of_landed(landed), today)
                .into_iter()
                .map(said(landed.line)),
        );
    }
    if let Some(held) = &held {
        found.extend(unledgered(&rows, held));
    }
    found.extend(uncrated(tree, &listed.landed));
    found.extend(unplaced(end, &listed.landed));
    found
}

/// Every landed row of `landed` measuring a place that the change's last
/// tree `end` holds neither as a file nor as a directory, each a finding
/// of [`PROOF`]: the landing holds a job of the whole workspace by the
/// place it measures (decision 0424 point 5), so a place of nothing would
/// hold nothing. The place is looked up among every path of the tree, as
/// the driver lists the index ([`LastTree::holds_place`]), not among the
/// files the rules read alone: `README.md` is none of theirs (pastdaystop's
/// second review, decision 1 (b)).
fn unplaced(end: &LastTree<'_>, landed: &[Landed]) -> Vec<Finding> {
    landed
        .iter()
        .filter_map(|row| Some((row, row.measures.as_deref()?)))
        .filter(|(_, place)| !end.holds_place(place))
        .map(|(row, place)| {
            finding(
                PROOF_ID,
                LIST,
                row.line,
                format!(
                    "measures {place}, which the tree holds neither as a file nor as a directory: \
                     the landing holds a job of the whole workspace by the place it measures \
                     (decision 0424 point 5) -- name a file or directory of the tree"
                ),
            )
        })
        .collect()
}

/// Every landed row of `landed` naming a job of one crate that the
/// workspace `tree` holds no manifest of, each a finding of [`PROOF`]: the
/// landing holds by the crate a job's row names (decision 0424 point 5), so
/// a crate of no folder would hold nothing.
fn uncrated(tree: &Tree, landed: &[Landed]) -> Vec<Finding> {
    let named: Vec<(usize, &str, &str)> = landed
        .iter()
        .filter_map(|row| match &row.identity {
            Identity::Job(job) => job
                .crate_name
                .as_deref()
                .map(|krate| (row.line, krate, job.job.as_str())),
            Identity::Test(_) => None,
        })
        .collect();
    if named.is_empty() {
        return Vec::new();
    }
    let crates: BTreeSet<&str> = tree
        .under(&["crates/"])
        .filter_map(|(path, _)| crate::domains::in_crate(path))
        .filter(|krate| krate.within == MANIFEST)
        .map(|krate| krate.folder)
        .collect();
    named
        .into_iter()
        .filter(|(_, krate, _)| !crates.contains(krate))
        .map(|(line, krate, job)| {
            finding(
                PROOF_ID,
                LIST,
                line,
                format!(
                    "names the crate {krate} of the job {job}, and the workspace holds no crate of \
                     that folder: the landing holds by the crate a job's row names (decision 0424 \
                     point 5) -- name a crate of the workspace by its folder, or for a job of the \
                     whole workspace none, and the place it measures (`measures:`)"
                ),
            )
        })
        .collect()
}

/// Every row of `rows` the ledger's rows `held` hold not, as it is written
/// there -- what it names, its signature whole and its day of entry -- each
/// a finding of [`PROOF`].
fn unledgered(rows: &[Listing<'_>], held: &[Row]) -> Vec<Finding> {
    rows.iter()
        .filter_map(|listing| {
            let test = &listing.identity;
            let subject = [
                test.to_string().as_str(),
                listing.signature,
                &listing.entered.to_string(),
            ]
            .join("\t");
            (!held.iter().any(|row| row.subject == subject)).then(|| {
                finding(
                    PROOF_ID,
                    LIST,
                    listing.line,
                    format!(
                        "{test} is in no row of the ledger: add to {LEDGER} the row `{}<TAB>entered \
                         by <lane>` -- the ledger keeps every entry, so that no cause enters twice",
                        subject.replace('\t', "<TAB>")
                    ),
                )
            })
        })
        .collect()
}

/// What every row owes whatever its kind: its test, kind, owner, day of
/// entry, debt and signature.
struct Owed<'a> {
    /// What it names, as written.
    test: String,
    /// Its kind.
    red: Red,
    /// The lane that mends it.
    owner: &'a str,
    /// The day it entered.
    entered: Day,
    /// Its debt.
    debt: &'a Debt,
    /// Its signature, as written.
    signature: &'a str,
}

impl<'a> Owed<'a> {
    /// What the flaky row `entry` owes.
    fn of_flaky(entry: &'a Entry) -> Self {
        Self {
            test: entry.test.to_string(),
            red: Red::Flaky,
            owner: &entry.owner,
            entered: entry.entered,
            debt: &entry.debt,
            signature: &entry.signature,
        }
    }

    /// What the landed row `landed` owes.
    fn of_landed(landed: &'a Landed) -> Self {
        Self {
            test: landed.identity.to_string(),
            red: Red::Landed,
            owner: &landed.owner,
            entered: landed.entered,
            debt: &landed.debt,
            signature: &landed.signature,
        }
    }
}

/// What of decision 0259 §9's proof the flaky row `entry` does not hold,
/// each said with the condition.
fn unproven(entry: &Entry) -> Vec<String> {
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
    wrong
}

/// What of the conditions every row owes `row` does not hold on `today`,
/// each said with the condition: a lane that owns it, a day of entry not
/// after today, a last day seven after it, no standing grant but its
/// kind's, and a signature in its normal form.
fn owed(row: &Owed<'_>, today: Day) -> Vec<String> {
    let mut wrong = Vec::new();
    let test = &row.test;
    if !is_lane(row.owner) {
        wrong.push(format!(
            "{test} is owned by `{}`, which is no lane: name the lane that mends it, lower-case \
             letters, digits and `-`",
            row.owner
        ));
    }
    if row.entered > today {
        wrong.push(format!(
            "{test} entered on {}, after today, {today}: an entry is written on the day it is \
             made",
            row.entered
        ));
    }
    let last = row.entered.plus(HORIZON_DAYS);
    if row.debt.until != last {
        wrong.push(format!(
            "{test} stands until {}, where it entered on {}: its last day is {HORIZON_DAYS} days \
             after it entered, never extended (decision 0259 §9; decision 0358; decision 0438) \
             -- set until: {last}",
            row.debt.until, row.entered
        ));
    }
    if let Some(grant) = row.debt.granted.as_deref()
        && is_standing(grant)
        && grant != row.red.grant()
    {
        wrong.push(format!(
            "{test} is a {} row and cites {grant}, the standing grant of another kind: cite \
             granted: {}, its own kind's",
            row.red.word(),
            row.red.grant()
        ));
    }
    if !is_normal(row.signature) {
        wrong.push(format!(
            "{test}'s signature `{}` is not in its normal form: write `{}`, as the driver writes \
             the failure it sees",
            row.signature,
            normalised(row.signature)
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

/// Why the test `test`, its trace read as `traced`, may never be in
/// quarantine: a test of security, by its trace's registry class wherever
/// it lies, or of a part of security ([`GUARDED`]) whose trace does not
/// admit it; none where it may be.
fn refusal(test: &TestIdentity, traced: trace::Traced) -> Option<String> {
    let part = guarded(test);
    let why = trace::refused(traced)?;
    Some(match part {
        Some(part) => format!(
            "{test} is a test of {}, and a test of {} is never in quarantine (decision 0259 §9): \
             {why} -- mend it, or trace it to requirements all outside security",
            part.why, part.why
        ),
        None => format!(
            "{test} is in quarantine only by the class of what it verifies, read whole and all \
             outside security, since a test of security never is (decision 0259 §9; decision \
             0358): {why} -- mend it, or trace it to requirements all outside security"
        ),
    })
}

/// Why the landed red `landed` is one of security, read in the change's
/// tree `tree` and its base's `base` -- its test's sources and the
/// specification, the stricter reading winning, a test new in the change
/// read in the change alone; for a commit of its own, as a release reads
/// it, both the same tree -- none where it is not (the coordinator,
/// 2026-12-29 and 2026-12-30, on decision 0438):
///
/// - a trace to a requirement of security is security's, whatever the
///   row's class;
/// - a trace that cannot be read -- its function found nowhere, a
///   `Verifies:` line not read whole, or one naming a requirement the
///   specification does not hold -- is security's too, whatever the row's
///   class, as it refuses a flaky row;
/// - a requirement the row names (`verifies:`) that the base's
///   specification does not hold, or one of security, is security's;
/// - a test of no trace by its kind, a QEMU test's among them, or a job of
///   the driver's, whose row names no requirement is security's: nobody
///   clears a red by silence;
/// - else -- its trace read whole outside security, or none by its kind
///   and the row naming a requirement of the base's outside security --
///   its sorter's class says it: `security` is, `other` is not;
/// - and a row without a class is.
///
/// Such a red holds every release while it stands (the owner, 2026-12-29
/// 02:15: no machine gets an image until it is mended) and lands only as
/// the base's (C-QUARANTINE-2).
#[must_use]
pub fn of_security(base: &Tree, tree: &Tree, landed: &Landed) -> Option<String> {
    let test = &landed.identity;
    let (change, before) = (trace::Reading::of(tree), trace::Reading::of(base));
    let traced = match test {
        Identity::Test(test) => trace::traced_in(&change, &before, test),
        // A job's red is no test's: no function carries its trace.
        Identity::Job(job) => trace::Traced::Untraced(format!(
            "{job} is a job of the driver's, whose red is no test's"
        )),
    };
    if let trace::Traced::Security(why) = &traced {
        return Some(format!("{test} is a test of security: {why}"));
    }
    if let trace::Traced::Unread(why) = &traced {
        return Some(format!(
            "{test} counts as a test of security whatever its class says, since its trace \
             cannot be read, as a flaky test's counts: {why}"
        ));
    }
    match (&landed.verifies, &traced) {
        (Some(id), _) => match (before.is_security(id), change.is_security(id)) {
            (None, _) => {
                return Some(format!(
                    "{test} is classed by `verifies: {id}`, which the base's specification \
                     does not hold, and so counts as a test of security whatever its class \
                     says: name a requirement of the base's"
                ));
            }
            (Some(true), _) | (_, Some(true)) => {
                return Some(format!(
                    "{test} is classed by `verifies: {id}`, a requirement of security"
                ));
            }
            (Some(false), _) => {}
        },
        (None, trace::Traced::Untraced(why)) => {
            return Some(format!(
                "{test} has no trace by its kind ({why}) and its row names no requirement it \
                 verifies, and a red nobody classed counts as one of security: name it, \
                 `verifies: <id>`, a requirement of the base's specification"
            ));
        }
        (None, _) => {}
    }
    match &landed.class {
        Some(sorted) if sorted.sort == Sort::Security => Some(format!(
            "{test} is sorted `class: {}`: {}",
            sorted.sort.word(),
            sorted.why
        )),
        Some(_) => None,
        None => Some(format!(
            "{test} is sorted by no `class:`, and a landed red not sorted counts as one of \
             security"
        )),
    }
}

/// The landed rows of the list of `tree` where C-QUARANTINE-2 asks whether
/// the red is the base's: each by its test and where it was first seen,
/// the commit and the run it failed in there. The driver asks Git whether
/// the base's history holds the commit and reads the run's evidence, and
/// hands the rule each row both show ([`crate::History::based`]): a row's
/// word alone shows nothing (the coordinator's ruling of 2026-12-30 on the
/// review of landuntilone).
#[must_use]
pub fn cited(tree: &Tree) -> Vec<(Identity, Seen)> {
    text(tree, LIST)
        .map_or_default(|text| read_each(&text).0)
        .landed
        .into_iter()
        .map(|landed| (landed.identity, landed.seen))
        .collect()
}

/// How [`crate::History::based`] holds a landed row the driver found the
/// base's: what it names, a test or a job as the lists' identity says it,
/// and the commit it was first seen on.
#[must_use]
pub fn based(identity: &Identity, seen: &Seen) -> (String, String) {
    (identity.to_string(), seen.commit.clone())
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
    let reading = trace::Reading::of(tree);
    match refusal(
        &entry.test,
        trace::traced(tree, &entry.test, &reading.requirements),
    ) {
        None => Ok(Admitted { entry }),
        Some(why) => Err(Refused::Security { why }),
    }
}

atomos_error::error! {
    /// Why a row of the quarantine is not admitted.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refused {
        /// Its test is, or may be, one of security: C-QUARANTINE-2's words.
        #[error("{why}")]
        Security {
            /// The rule's words.
            why: String,
        },
    }
}

/// Every place of the change's last tree that breaks [`SECURITY`], on any
/// day: a flaky row whose test may be one of security, a landed row of
/// security ([`of_security`]) the change brings -- one the base's list does
/// not hold already, and the driver did not find first seen on a commit of
/// the base's history by the evidence of the run it names
/// ([`crate::History::based`]) -- and a landed row of security of the
/// base's the change makes one of no security ([`declassified`]).
fn unguarded(end: &LastTree<'_>) -> Vec<Finding> {
    let tree = end.tree;
    let listed = text(tree, LIST).map_or_default(|text| read_each(&text).0);
    let declassified = declassified(end, &listed);
    if listed.flaky.is_empty() && listed.landed.is_empty() {
        return declassified;
    }
    let (change, before) = (trace::Reading::of(tree), trace::Reading::of(end.base));
    let mut found: Vec<Finding> = listed
        .flaky
        .iter()
        .filter_map(|entry| {
            let why = refusal(&entry.test, trace::traced_in(&change, &before, &entry.test))?;
            Some(finding(SECURITY_ID, LIST, entry.line, why))
        })
        .collect();
    let base_causes: BTreeSet<String> = text(end.base, LIST)
        .map_or_default(|text| read_each(&text).0)
        .landed
        .iter()
        .map(|landed| cause(&landed.identity.to_string(), &landed.signature))
        .collect();
    for landed in &listed.landed {
        let of_the_base = base_causes
            .contains(&cause(&landed.identity.to_string(), &landed.signature))
            || end.based.contains(&based(&landed.identity, &landed.seen));
        if of_the_base {
            continue;
        }
        if let Some(why) = of_security(end.base, tree, landed) {
            found.push(finding(
                SECURITY_ID,
                LIST,
                landed.line,
                format!(
                    "{why} -- and the change brings it: the base's list does not hold it, and \
                     nothing shows it the base's red -- {}, where it was first seen, is not in \
                     the base's history, or `{}`, the run it failed in there, could not be read \
                     where this check runs -- by its directory's name beneath the runs' \
                     directory, no file of it tracked -- as a run of the driver's that opened \
                     and closed on that commit's tree and names the test failed: a row's word \
                     alone shows nothing, so a check that cannot read the evidence refuses. No \
                     evidence is there to find for a run on another machine than this check's, \
                     nor for a red of the QEMU stage, whose jobs write no verdict naming a \
                     test: such a red stands only where the base's list holds it. A security \
                     property the change itself breaks never lands (decision 0438, point 4): \
                     mend it before the landing, bring the run's evidence where the check reads \
                     it, or, where it is no red of security, trace it outside security -- a \
                     test of no trace by its kind, a QEMU test, by naming its requirement, \
                     `verifies: <id>` -- and sort it `class: other, <why>`",
                    landed.seen.commit, landed.seen.run
                ),
            ));
        }
    }
    found.extend(declassified);
    found
}

/// The way a landed row of security leaves security, which every finding
/// of [`declassified`] says (the coordinator's ruling of 2026-12-30).
const IN_THE_OPEN: &str = "a landed row of security leaves security only in the open: a security \
                           test that rightly ceases to be one changes its requirement first, in \
                           the open, and its quarantine row goes with it";

/// Every landed row of security of the base's list ([`of_security`], the
/// base read alone) that the change makes one of no security, each a
/// finding of [`SECURITY`] -- the base's row being the base's red, the
/// check of the rows the change brings asks nothing of it:
///
/// - a row of its test the change's list holds that the change's last
///   tree, read alone as a release of it reads it, finds of no security:
///   its test traced away from security, its `verifies:` or its class
///   changed, or its requirement made another class's;
/// - its test, held by the base, held by the change's last tree no more:
///   renamed, moved or removed, whether the change's list holds the row or
///   not.
///
/// Each finding names what the change loses ([`lost`]). A row of security
/// the change takes out while its test stays is mended, and no finding.
fn declassified(end: &LastTree<'_>, listed: &Listed) -> Vec<Finding> {
    let (tree, base) = (end.tree, end.base);
    let Some(list) = text(base, LIST) else {
        return Vec::new();
    };
    let before = trace::Reading::of(base);
    let mut found = Vec::new();
    for row in &read_each(&list).0.landed {
        let Some(why) = of_security(base, base, row) else {
            continue;
        };
        let identity = &row.identity;
        let kept: Vec<&Landed> = listed
            .landed
            .iter()
            .filter(|landed| landed.identity == *identity)
            .collect();
        // A job's red has no test to rename, move or remove.
        if let Identity::Test(test) = identity
            && trace::found(base, test)
            && !trace::found(tree, test)
        {
            found.push(finding(
                SECURITY_ID,
                LIST,
                kept.first().map_or(0, |landed| landed.line),
                format!(
                    "{why}, as the base reads it, and the change renames, moves or removes its \
                     test -- its function is found in no file of the test program {} of {} -- \
                     while the base's list holds its row: {} -- {IN_THE_OPEN}; else mend it, its \
                     row taken out, before a change of its own renames, moves or removes it",
                    test.target,
                    test.crate_name,
                    lost(&before, row)
                ),
            ));
        } else if let Some(landed) = kept
            .iter()
            .find(|landed| of_security(tree, tree, landed).is_none())
        {
            found.push(finding(
                SECURITY_ID,
                LIST,
                landed.line,
                format!(
                    "{why}, as the base reads it, and the change's last tree, read alone as a \
                     release of it reads it, finds it no red of security, so that it would hold \
                     no release while it stands -- its test traced away from security, its \
                     `verifies:` or its class changed, or its requirement made another class's: \
                     {} -- {IN_THE_OPEN}",
                    lost(&before, row)
                ),
            ));
        }
    }
    found
}

/// What a change loses of a landed row of security of the base's whose
/// trace and `verifies:` name no requirement of security there.
const UNNAMED: &str = "the base traced it to no requirement of security, and the change loses the \
                       base's reading of it";

/// What a change loses of the landed row `row` of the base, of security
/// there: each requirement of security its test's trace and its row's
/// `verifies:` name, read in the base, `before`; or, where they name none,
/// the base's reading of it.
fn lost(before: &trace::Reading<'_>, row: &Landed) -> String {
    let mut ids = match &row.identity {
        Identity::Test(test) => trace::secured(before, test),
        Identity::Job(_) => Vec::new(),
    };
    if let Some(id) = &row.verifies
        && before.is_security(id) == Some(true)
        && !ids.contains(id)
    {
        ids.push(id.clone());
    }
    match ids.as_slice() {
        [] => UNNAMED.to_owned(),
        [id] => format!("the change loses {id}, the requirement of security it verified there"),
        _ => format!(
            "the change loses {}, the requirements of security it verified there",
            ids.join(", ")
        ),
    }
}

#[cfg(test)]
mod tests;
