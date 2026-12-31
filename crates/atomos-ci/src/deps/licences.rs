// SPDX-License-Identifier: Apache-2.0

//! The licence rule (CONTRIBUTING §11; the owner's decisions of 2026-12-23,
//! D-20261223-0809-6, and 2026-12-24, D-20261224-1329-2), held on what
//! Cargo resolved for both workspaces with every feature on.
//!
//! Any licence is taken as long as the source is open, copyleft linked
//! into atomos's own programs included; what atomos writes itself stays
//! Apache-2.0, its ports of GNOME GPL-3.0-or-later (decision 0103), and a
//! program carries the licence that follows from what it links:
//!
//! 1. **A member's own licence** is one of five: `Apache-2.0`, atomos's;
//!    `GPL-3.0-or-later`, a port's, with an `ATTRIBUTION.md` beside its
//!    manifest; `MPL-2.0`, a crate adopted from code under it, which is
//!    copyleft of the file, so that every file the crate follows keeps it
//!    (decision 0415), with an `ATTRIBUTION.md` beside its manifest;
//!    `MIT OR Apache-2.0`, a shared part that a program under another
//!    licence links, offered under MIT beside Apache-2.0
//!    (D-20261230-0011-4), with an `ATTRIBUTION.md` beside its manifest
//!    that says its every file's origin, read before the offer
//!    (D-20261230-0011-3); or `Apache-2.0 AND GPL-3.0-or-later`, a package
//!    that holds files under each -- the fuzz targets, of which one feeds a
//!    port. The one exception is by name: the atomos Shell's crates
//!    ([`is_shell`]), fish adopted, are `GPL-2.0-only` (D-20261223-0532;
//!    the coordinator's ruling of 2026-12-29, 3), and the one other licence
//!    one of them may have is a weak copyleft licence of the table that the
//!    GPL, version 2, takes in ([`Licence::joins_gpl2`]), which a library
//!    of the Shell's, no program, states by its manifest for code it adopts
//!    under it -- an upstream its origin declares is under that same
//!    licence --, with an `ATTRIBUTION.md` beside the manifest
//!    ([`adoptable_by_shell`]): GNU's library code keeps its Library GPL,
//!    `LGPL-2.0-or-later`, rather than take that licence's one-way change
//!    to the GPL (its section 3), by which the Shell's programs, conveyed
//!    under GPL-2.0-only, take it in all the same (the coordinator's ruling
//!    of 2026-12-31, under D-20261223-0532).
//! 2. **Every licence is classed** in [`LICENCES`] by how far its terms
//!    reach into the program it is part of -- permissive, weak copyleft
//!    (the file or the library), strong copyleft (the whole program) -- and
//!    whether a work under the GPL, version 3, can take it in. `deny.toml`
//!    lists exactly the classed licences a program of atomos's can carry,
//!    and excepts no crate: the list is the whole policy, and cargo-deny
//!    refuses a licence off it. A package whose licence has no alternative
//!    on the list is said with the way out: an incompatible licence
//!    (GPL-2.0-only, which neither Apache-2.0 nor GPL-3.0 can be joined
//!    with) by name, any other as no open licence the table knows. A
//!    package whose manifest states no SPDX expression has its expression
//!    stated in `deny.toml`'s `[[licenses.clarify]]`, or no program's
//!    licence could be computed over it.
//! 3. **Each program's licence is computed**: along its normal
//!    dependencies, procedural macros left out (their code is in no
//!    program), each package's licence takes its alternative of the least
//!    reach. Where strong copyleft remains, the program as a whole is
//!    conveyed under the GPL family's licence that joins it all
//!    ([`conveyed`]), and every package it links must join that licence,
//!    else the two are refused by name, once for each package. A program
//!    conveyed under another licence than its crate's own declares it,
//!    `licence` in its `[package.metadata.atomos]`, and declares none
//!    otherwise: so the commit in which a library takes copyleft code
//!    shows, manifest by manifest, every program whose licence it changes.
//!    The graph is every feature's on every platform: what any build could
//!    link.
//! 4. **A shared part is permissive in its whole graph** ([`SHARED`]):
//!    the program under another licence that links it -- the atomos
//!    Shell, conveyed under GPL-2.0-only, which takes in no Apache-2.0 --
//!    links all it links, so every package it reaches along its normal
//!    dependencies has an alternative of permissive licences alone that
//!    the GPL, version 2, takes in, a member of atomos's among them only
//!    where it is a shared part itself; and every upstream its origin
//!    declares code of offers MIT, as rustix's terms do
//!    (D-20261230-0011-3: any other origin is the coordinator's to judge).
//! 5. **The Shell's boundary**: no crate of atomos depends on one of the
//!    Shell's, by any edge -- normal, build or development --, and a crate
//!    of the Shell's on one of atomos's only where it is a shared part
//!    (rule 4; D-20261230-0011-4 amends D-20261223-0532), by any edge, or
//!    one of atomos's test parts, `atomos-test-harness` and
//!    `atomos-testkit`, by a development edge alone: a development
//!    dependency is linked into the crate's tests, benchmarks and examples
//!    alone, none of which an image ships, and a test binary is conveyed to
//!    nobody (the coordinator's ruling D-20261230-0340). A program of the
//!    Shell links only code whose licence has an alternative GPL-2.0-only
//!    can take in ([`Licence::joins_gpl2`], the table's column): Apache-2.0
//!    joins no GPL before version 3, so a crate under `MIT OR Apache-2.0`
//!    is taken under MIT. `deny.toml` excepts the Shell's crates from its
//!    list for GPL-2.0-only alone, by name, and nothing else: a crate of
//!    the Shell's under the licence of code it adopts (rule 1) needs no
//!    exception, that licence being on the list.

use std::collections::{BTreeMap, BTreeSet};

use atomos_conformance::spdx::{self, Alternatives, Unread};

use super::metadata::{Metadata, Package};

/// atomos's licence.
pub const ATOMOS: &str = "Apache-2.0";

/// A port's licence (decision 0103).
pub const DESKTOP: &str = "GPL-3.0-or-later";

/// The fuzz targets', which hold files under each.
pub const BOTH: &str = "Apache-2.0 AND GPL-3.0-or-later";

/// An adoption's of code whose licence is copyleft of the file, which
/// every file it follows keeps: any open licence is fine and the best
/// solution is taken (D-20261223-0809-6), and as a crate carries one
/// licence, the adopted files are a crate of their own (decision 0415).
pub const ADOPTED: &str = "MPL-2.0";

/// A shared part's: atomos's own code, and code adopted under terms that
/// offer MIT, offered under MIT beside Apache-2.0 because a program under
/// another licence links it -- the atomos Shell, GPL-2.0-only, which takes
/// in no Apache-2.0 (D-20261230-0011-4) --, each file's origin read before
/// the offer (D-20261230-0011-3). Apache-2.0 stays the rule: a part is
/// offered so one by one, never all of atomos.
pub const SHARED: &str = "MIT OR Apache-2.0";

/// The licences a member may be under.
const OWN: [&str; 5] = [ATOMOS, DESKTOP, BOTH, ADOPTED, SHARED];

/// The decision every finding of a shared part is under.
const OFFERED: &str = "D-20261230-0011-4";

/// The decision every finding of a shared part's origin is under.
const ORIGIN_READ: &str = "D-20261230-0011-3";

/// The atomos Shell's licence, fish's (D-20261223-0532): its crates' alone.
pub const SHELL: &str = "GPL-2.0-only";

/// The decision the Shell's licence and boundary are under.
const BOUNDARY: &str = "D-20261223-0532";

/// The ruling a crate of the Shell's under the licence of code it adopts is
/// under ([`adoptable_by_shell`]), the coordinator's of 2026-12-31: GNU's
/// library code, which a crate of the Shell's follows, keeps its Library
/// GPL, version 2 or any later version, rather than take that licence's
/// one-way change to the GPL (its section 3), by which the Shell's
/// programs, conveyed under GPL-2.0-only, take it in all the same.
const KEPT: &str = "the coordinator's ruling of 2026-12-31";

/// atomos's test parts, which any crate's tests may build on: a crate of
/// the Shell's depends on them by a development edge alone ([`boundary`]).
const TEST_PARTS: [&str; 2] = ["atomos-test-harness", "atomos-testkit"];

/// The ruling the Shell's development edges to [`TEST_PARTS`] are under,
/// the coordinator's of 2026-12-30: a development dependency is linked
/// into a crate's tests, benchmarks and examples alone, none of which an
/// image ships, and a test binary is conveyed to nobody, so the parts need
/// no licence that joins the Shell's, as long as no test binary, and no
/// test image that carries one, leaves the project.
const UNCONVEYED: &str = "D-20261230-0340";

/// Whether a program conveyed under GPL-2.0-only, the Shell's, may link
/// code under `licence`: the table's own column, [`Licence::joins_gpl2`],
/// one table and no second list (D-20261230-0011-3). Apache-2.0 is not
/// among them, nor Apache-2.0 with the LLVM exception alone: a package that
/// offers MIT beside either is taken by MIT.
fn joins_shell(licence: &str) -> bool {
    LICENCES
        .iter()
        .any(|row| row.joins_gpl2 && row.id == licence)
}

/// Whether a crate of the atomos Shell's may be under `licence`, the one
/// licence its manifest states for code it adopts under it, beside
/// [`SHELL`], fish's (D-20261223-0532): a weak copyleft licence of the
/// table that the GPL, version 2, takes in ([`Licence::joins_gpl2`]) --
/// the Library GPL of GNU's library code among them, which such code keeps
/// (the coordinator's ruling of 2026-12-31). The licence is written as the
/// table writes it, as [`SHELL`] is: an expression of two is none. The
/// crate is a library, its origin declaring the code's upstream under that
/// licence, held where it is judged.
#[must_use]
pub fn adoptable_by_shell(licence: &str) -> bool {
    LICENCES
        .iter()
        .any(|row| row.id == licence && row.class == Class::Weak && row.joins_gpl2)
}

/// Whether the package `name` is a crate of the atomos Shell: the program
/// `atomos-aosh` and its parts `atomos-aosh-<part>`, `atomos-aosh-sys`
/// among them -- by name, as the coordinator ruled (2026-12-29, 3).
#[must_use]
pub fn is_shell(name: &str) -> bool {
    name == "atomos-aosh" || name.starts_with("atomos-aosh-")
}

/// The decision every finding of the list is under.
const OPEN: &str = "D-20261223-0809-6";

/// The decision every finding of a program's licence is under.
const LINKED: &str = "D-20261224-1329-2";

/// How far a licence's terms reach into the program it is part of.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Class {
    /// Notices kept, nothing asked of the rest of the program.
    Permissive,
    /// Copyleft of the file or the library: its own code's source offered,
    /// and with a library linked statically what relinking it takes; the
    /// program keeps its licence.
    Weak,
    /// Copyleft of the whole work: the program, as it is passed on, is
    /// under it.
    Strong,
    /// Open, and joinable with neither atomos's Apache-2.0 nor the GPL,
    /// version 3: no program of atomos's can carry it.
    Incompatible,
}

impl Class {
    /// The class, as findings say it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Permissive => "permissive",
            Self::Weak => "weak copyleft",
            Self::Strong => "strong copyleft",
            Self::Incompatible => "incompatible",
        }
    }
}

/// A licence of the table: its SPDX identifier (with its exception, where
/// it has one), its class, and whether a work under the GPL, version 3, can
/// take it in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Licence {
    /// The SPDX identifier, `<licence> WITH <exception>` for one with an
    /// exception.
    pub id: &'static str,
    /// How far its terms reach.
    pub class: Class,
    /// Whether a program conveyed under the GPL, version 3, may link code
    /// under it.
    pub joins_gpl: bool,
    /// Whether a program conveyed under the GPL, version 2 -- the atomos
    /// Shell, GPL-2.0-only -- may link code under it.
    pub joins_gpl2: bool,
}

/// Every licence atomos classes: the open-source licences found on
/// crates.io and in Debian -- approved by the Open Source Initiative, or
/// free by the Free Software Foundation's list (CC0-1.0, the Creative
/// Commons licences, bzip2's) -- in identifier order within each class.
/// Whether one joins the GPL, version 3, or version 2, is the Free Software
/// Foundation's list of GPL-compatible licences, and for the permissive
/// licences it does not name (0BSD, MIT-0, bzip2-1.0.6) their terms, which
/// ask for a notice at most. Version 2 takes in fewer: not Apache-2.0,
/// whose patent terms it does not have, nor Apache-2.0 with the LLVM
/// exception, whose words set a section aside only "if a court of competent
/// jurisdiction determines" that it conflicts with the GPL, version 2, and
/// which the list does not name -- a case the owner's reading calls unclear
/// and leaves out (D-20261230-0011-3; the coordinator, 2026-12-30): a
/// package that offers MIT beside it is taken by MIT; not CC-BY-4.0,
/// CDDL-1.0, EPL-2.0 without its secondary licence, nor a licence of
/// version 3; MPL-2.0 joins it as one of its secondary licences; the GNU
/// Library GPL, version 2 (LGPL-2.0), joins the GPL of either version by
/// its section 3, which lets a copy be put under the ordinary GPL, version
/// 2 or any later version, as the GNU Lesser GPL, version 2.1, does by its
/// own. The Creative Commons licences with share-alike reach every
/// adaptation, and code compiled into a program is one: CC-BY-SA-4.0 joins
/// the GPL, version 3, alone (Creative Commons' one-way compatibility of
/// 2015), CC-BY-SA-3.0 joins neither it nor Apache-2.0.
pub const LICENCES: &[Licence] = &[
    Licence {
        id: "0BSD",
        class: Class::Permissive,
        joins_gpl: true,
        joins_gpl2: true,
    },
    Licence {
        id: "Apache-2.0",
        class: Class::Permissive,
        joins_gpl: true,
        joins_gpl2: false,
    },
    Licence {
        id: "Apache-2.0 WITH LLVM-exception",
        class: Class::Permissive,
        joins_gpl: true,
        joins_gpl2: false,
    },
    Licence {
        id: "BSD-2-Clause",
        class: Class::Permissive,
        joins_gpl: true,
        joins_gpl2: true,
    },
    Licence {
        id: "BSD-3-Clause",
        class: Class::Permissive,
        joins_gpl: true,
        joins_gpl2: true,
    },
    Licence {
        id: "BSL-1.0",
        class: Class::Permissive,
        joins_gpl: true,
        joins_gpl2: true,
    },
    Licence {
        id: "bzip2-1.0.6",
        class: Class::Permissive,
        joins_gpl: true,
        joins_gpl2: true,
    },
    Licence {
        id: "CC-BY-4.0",
        class: Class::Permissive,
        joins_gpl: true,
        joins_gpl2: false,
    },
    Licence {
        id: "CC0-1.0",
        class: Class::Permissive,
        joins_gpl: true,
        joins_gpl2: true,
    },
    Licence {
        id: "ISC",
        class: Class::Permissive,
        joins_gpl: true,
        joins_gpl2: true,
    },
    Licence {
        id: "MIT",
        class: Class::Permissive,
        joins_gpl: true,
        joins_gpl2: true,
    },
    Licence {
        id: "MIT-0",
        class: Class::Permissive,
        joins_gpl: true,
        joins_gpl2: true,
    },
    Licence {
        id: "NCSA",
        class: Class::Permissive,
        joins_gpl: true,
        joins_gpl2: true,
    },
    Licence {
        id: "Unicode-3.0",
        class: Class::Permissive,
        joins_gpl: true,
        joins_gpl2: true,
    },
    Licence {
        id: "Unicode-DFS-2016",
        class: Class::Permissive,
        joins_gpl: true,
        joins_gpl2: true,
    },
    Licence {
        id: "Unlicense",
        class: Class::Permissive,
        joins_gpl: true,
        joins_gpl2: true,
    },
    Licence {
        id: "Zlib",
        class: Class::Permissive,
        joins_gpl: true,
        joins_gpl2: true,
    },
    Licence {
        id: "CDDL-1.0",
        class: Class::Weak,
        joins_gpl: false,
        joins_gpl2: false,
    },
    Licence {
        id: "EPL-2.0",
        class: Class::Weak,
        joins_gpl: false,
        joins_gpl2: false,
    },
    // The Library GPL, version 2: GPL-compatible by its section 3, which
    // lets whoever conveys a copy put it under the ordinary GPL, version 2
    // or any later version, as the Free Software Foundation's list of
    // GPL-compatible licences says of it (the coordinator's ruling of
    // 2026-12-31).
    Licence {
        id: "LGPL-2.0-only",
        class: Class::Weak,
        joins_gpl: true,
        joins_gpl2: true,
    },
    Licence {
        id: "LGPL-2.0-or-later",
        class: Class::Weak,
        joins_gpl: true,
        joins_gpl2: true,
    },
    Licence {
        id: "LGPL-2.1-only",
        class: Class::Weak,
        joins_gpl: true,
        joins_gpl2: true,
    },
    Licence {
        id: "LGPL-2.1-or-later",
        class: Class::Weak,
        joins_gpl: true,
        joins_gpl2: true,
    },
    Licence {
        id: "LGPL-3.0-only",
        class: Class::Weak,
        joins_gpl: true,
        joins_gpl2: false,
    },
    Licence {
        id: "LGPL-3.0-or-later",
        class: Class::Weak,
        joins_gpl: true,
        joins_gpl2: false,
    },
    Licence {
        id: "MPL-2.0",
        class: Class::Weak,
        joins_gpl: true,
        joins_gpl2: true,
    },
    Licence {
        id: "AGPL-3.0-only",
        class: Class::Strong,
        joins_gpl: true,
        joins_gpl2: false,
    },
    Licence {
        id: "AGPL-3.0-or-later",
        class: Class::Strong,
        joins_gpl: true,
        joins_gpl2: false,
    },
    Licence {
        id: "CC-BY-SA-4.0",
        class: Class::Strong,
        joins_gpl: true,
        joins_gpl2: false,
    },
    Licence {
        id: "GPL-2.0-or-later",
        class: Class::Strong,
        joins_gpl: true,
        joins_gpl2: true,
    },
    Licence {
        id: "GPL-3.0-only",
        class: Class::Strong,
        joins_gpl: true,
        joins_gpl2: false,
    },
    Licence {
        id: "GPL-3.0-or-later",
        class: Class::Strong,
        joins_gpl: true,
        joins_gpl2: false,
    },
    Licence {
        id: "CC-BY-SA-3.0",
        class: Class::Incompatible,
        joins_gpl: false,
        joins_gpl2: false,
    },
    Licence {
        id: "GPL-2.0-only",
        class: Class::Incompatible,
        joins_gpl: false,
        joins_gpl2: true,
    },
];

/// The licence of the table whose identifier is `id`, matched as SPDX
/// matches identifiers, whatever their case.
#[must_use]
pub fn classed(id: &str) -> Option<&'static Licence> {
    LICENCES
        .iter()
        .find(|licence| licence.id.eq_ignore_ascii_case(id))
}

/// The identifiers `deny.toml` lists: every licence of the table a program
/// of atomos's can carry.
pub fn listed() -> impl Iterator<Item = &'static str> {
    LICENCES
        .iter()
        .filter(|licence| licence.class != Class::Incompatible)
        .map(|licence| licence.id)
}

/// An identifier the table classes, as the table writes it: SPDX matches
/// identifiers whatever their case, and what is made of one -- the
/// licence a program is conveyed under, the report -- reads its spelling.
fn canonical(id: String) -> String {
    classed(&id).map_or(id, |licence| licence.id.to_owned())
}

/// The alternatives of the SPDX `expression`, read by the one reader of an
/// expression ([`spdx::alternatives`]), each identifier the table classes
/// spelled as the table writes it, its row's `id`.
///
/// # Errors
///
/// The expression is no SPDX expression, nests deeper or has more
/// alternatives than a crate's licence does ([`Unread`]).
pub fn alternatives(expression: &str) -> Result<Alternatives, Unread> {
    Ok(spdx::alternatives(expression)?
        .into_iter()
        .map(|alternative| alternative.into_iter().map(canonical).collect())
        .collect())
}
/// The alternative a program takes of `alternatives`: of those whose every
/// licence is listed -- and, in a program conveyed under the GPL
/// (`under_gpl`), joins it -- the one of the least reach; of strong
/// copyleft ones, the one whose GPL asks the least ([`conveyed`]: the GPL
/// before the Affero GPL, `-or-later` before `-only`); then of the fewest
/// licences, then the first written.
#[must_use]
pub fn chosen(alternatives: &Alternatives, under_gpl: bool) -> Option<&BTreeSet<String>> {
    alternatives
        .iter()
        .filter_map(|alternative| {
            let mut reach = Class::Permissive;
            for id in alternative {
                let licence = classed(id)?;
                if licence.class == Class::Incompatible || (under_gpl && !licence.joins_gpl) {
                    return None;
                }
                reach = reach.max(licence.class);
            }
            let gpl = if reach == Class::Strong {
                let strong = alternative
                    .iter()
                    .filter(|id| classed(id).is_some_and(|licence| licence.class == Class::Strong))
                    .cloned()
                    .collect();
                CONVEYED
                    .iter()
                    .position(|licence| *licence == conveyed(&strong))
                    .unwrap_or(CONVEYED.len())
            } else {
                0
            };
            Some(((reach, gpl, alternative.len()), alternative))
        })
        .min_by_key(|(rank, _)| *rank)
        .map(|(_, alternative)| alternative)
}

/// Whether a shared part ([`SHARED`]) may link code licensed `alternatives`:
/// whether one alternative is permissive licences alone that the GPL,
/// version 2, takes in, so that the part stays permissive in its whole
/// graph.
#[must_use]
pub fn sharable(alternatives: &Alternatives) -> bool {
    alternatives.iter().any(|alternative| {
        alternative.iter().all(|id| {
            classed(id)
                .is_some_and(|licence| licence.class == Class::Permissive && licence.joins_gpl2)
        })
    })
}

/// Whether `alternatives` offers MIT: an alternative that is MIT alone.
fn offers_mit(alternatives: &Alternatives) -> bool {
    alternatives
        .iter()
        .any(|alternative| alternative.len() == 1 && alternative.contains("MIT"))
}

/// The licences [`conveyed`] makes, from the one that asks the least of
/// whoever conveys the program to the one that asks the most.
const CONVEYED: [&str; 4] = [
    "GPL-3.0-or-later",
    "GPL-3.0-only",
    "AGPL-3.0-or-later",
    "AGPL-3.0-only",
];

/// The licence a program is conveyed under whose code includes the strong
/// copyleft licences `strong`, beside atomos's Apache-2.0 or a port's
/// GPL-3.0-or-later: the GPL, version 3 -- Apache-2.0 joins no earlier one,
/// and GPL-2.0-or-later is taken under version 3 --, Affero where a part is
/// Affero's (each licence's section 13), and "only" where a part allows no
/// later version: one of them `-only`, or CC-BY-SA-4.0, whose compatibility
/// is with version 3 alone.
#[must_use]
pub fn conveyed(strong: &BTreeSet<String>) -> String {
    let affero = strong.iter().any(|id| id.starts_with("AGPL-"));
    let only = strong
        .iter()
        .any(|id| id.ends_with("-only") || id == "CC-BY-SA-4.0");
    format!(
        "{}-3.0-{}",
        if affero { "AGPL" } else { "GPL" },
        if only { "only" } else { "or-later" }
    )
}

/// What `deny.toml` says of licences: its list, each crate excepted from
/// it, and each expression it states for a crate whose manifest states
/// none.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Policy {
    /// The list.
    pub allowed: BTreeSet<String>,
    /// Each crate excepted from the list, with the licences the exception
    /// allows it; an exception that names none by what it is.
    pub exceptions: BTreeMap<String, BTreeSet<String>>,
    /// `[[licenses.clarify]]`: each crate's expression, read from its
    /// licence files.
    pub clarified: BTreeMap<String, String>,
}

impl Policy {
    /// The policy `deny.toml`'s `[licenses]` says.
    #[must_use]
    pub fn of(config: &toml::Table) -> Self {
        let licences = config.get("licenses");
        let entries = |key: &str| {
            licences
                .and_then(|licences| licences.get(key))
                .and_then(toml::Value::as_array)
                .into_iter()
                .flatten()
        };
        Self {
            allowed: entries("allow")
                .filter_map(toml::Value::as_str)
                .map(str::to_owned)
                .collect(),
            exceptions: entries("exceptions")
                .map(|entry| {
                    let name = entry
                        .get("crate")
                        .and_then(toml::Value::as_str)
                        .unwrap_or("an entry that names no crate")
                        .to_owned();
                    let allowed: BTreeSet<String> = entry
                        .get("allow")
                        .and_then(toml::Value::as_array)
                        .into_iter()
                        .flatten()
                        .filter_map(toml::Value::as_str)
                        .map(str::to_owned)
                        .collect();
                    (name, allowed)
                })
                // Two entries of one crate are one exception of both
                // lists, as cargo deny reads them.
                .fold(BTreeMap::new(), |mut exceptions, (name, allowed)| {
                    exceptions
                        .entry(name)
                        .or_insert_with(BTreeSet::new)
                        .extend(allowed);
                    exceptions
                }),
            clarified: entries("clarify")
                .filter_map(|entry| {
                    let name = entry.get("crate")?.as_str()?;
                    let expression = entry.get("expression")?.as_str()?;
                    Some((name.to_owned(), expression.to_owned()))
                })
                .collect(),
        }
    }

    /// Every way it departs from the table: a licence the table lists and
    /// it does not, one it lists and the table does not class or classes
    /// incompatible, and every exception but a Shell crate's for
    /// GPL-2.0-only, fish's licence (a crate of the Shell's under the
    /// licence of code it adopts needs none, that licence being listed).
    #[must_use]
    pub fn departures(&self) -> Vec<String> {
        let mut found = Vec::new();
        for id in listed().filter(|id| !self.allowed.contains(*id)) {
            let class = classed(id).map_or("", |licence| licence.class.word());
            found.push(format!(
                "deny.toml's [licenses] does not list {id}, an open licence, {class}: list it ({OPEN})"
            ));
        }
        for id in &self.allowed {
            match classed(id) {
                Some(licence) if licence.class == Class::Incompatible => found.push(format!(
                    "deny.toml's [licenses] lists {id}, which no program of atomos's can carry: Apache-2.0 and the GPL, version 3, are each joined with it by none ({LINKED})"
                )),
                Some(_) => {}
                None => found.push(format!(
                    "deny.toml's [licenses] lists {id}, which the licence table does not class: class it in atomos-ci's deps::licences, or take it off ({OPEN})"
                )),
            }
        }
        for (name, allowed) in &self.exceptions {
            // The one exception: a crate of the Shell, for GPL-2.0-only.
            if is_shell(name) && allowed.len() == 1 && allowed.contains(SHELL) {
                continue;
            }
            found.push(format!(
                "deny.toml's [licenses] excepts {name} from its list: the list is the whole policy, every open licence on it, but for the atomos Shell's crates, each for GPL-2.0-only alone ({BOUNDARY}); take the exception out ({OPEN})"
            ));
        }
        found
    }
}

/// A program that links copyleft code beyond its crate's own licence: the
/// program, its crate's licence, the licence it is conveyed under, and each
/// package of that code with its copyleft licences.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Computed {
    /// The program's package.
    pub program: String,
    /// Its crate's own licence.
    pub own: String,
    /// The licence it is conveyed under: its crate's own, unless strong
    /// copyleft makes it another.
    pub conveyed: String,
    /// Each package of copyleft code it links beyond its crate's licence,
    /// with that code's licences, weak or strong.
    pub copyleft: BTreeMap<String, String>,
}

impl Computed {
    /// Whether it is conveyed under another licence than its crate's own.
    #[must_use]
    pub fn is_changed(&self) -> bool {
        self.conveyed != self.own
    }

    /// The report's words for it.
    #[must_use]
    pub fn said(&self) -> String {
        let parts = self
            .copyleft
            .iter()
            .map(|(name, licence)| format!("{name} ({licence})"))
            .collect::<Vec<_>>()
            .join(", ");
        if self.is_changed() {
            format!(
                "{} conveyed under {}, not {}, by {parts}",
                self.program, self.conveyed, self.own
            )
        } else {
            format!(
                "{} under its crate's {}, the source of {parts} offered with it",
                self.program, self.own
            )
        }
    }
}

/// What the rule found over both graphs: its findings, and every program
/// that links copyleft code beyond its crate's licence.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Held {
    /// Each finding, said with its way out.
    pub found: Vec<String>,
    /// Each program that links copyleft code beyond its crate's licence,
    /// in the order of its name.
    pub linking: Vec<Computed>,
}

/// A package a program conveyed under the GPL links and the GPL cannot
/// take in: the workspace, the package and its licence.
type Conflict = (String, String, String);

/// What the tree holds beside the members' manifests that the graph does
/// not say, each manifest by its absolute path, as the graph names it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Beside {
    /// The manifests with an `ATTRIBUTION.md` beside them.
    pub attributed: BTreeSet<String>,
    /// The upstreams each manifest's origin declares code of -- adopted,
    /// ported or generated, not studied (C-ORIGIN-1) --, each by its name
    /// and its licence, as the declaration writes them.
    pub upstreams: BTreeMap<String, Vec<(String, String)>>,
}

/// The rule over `workspaces` -- each a name and its graph, the
/// workspace's and the fuzz targets' -- against `policy`, with what the
/// tree holds `beside` the members' manifests.
#[must_use]
pub fn held(workspaces: &[(&str, &Metadata)], policy: &Policy, beside: &Beside) -> Held {
    let mut held = Held {
        found: policy.departures(),
        linking: Vec::new(),
    };
    let mut conflicts: BTreeMap<Conflict, BTreeSet<String>> = BTreeMap::new();
    for (workspace, metadata) in workspaces {
        let mut read: BTreeMap<&str, Read> = BTreeMap::new();
        for package in &metadata.packages {
            if let Some(licence) = judged(
                workspace,
                metadata,
                package,
                policy,
                beside,
                &mut held.found,
            ) {
                read.insert(package.id.as_str(), licence);
            }
        }
        for package in metadata.packages.iter().filter(|package| {
            metadata.is_member(&package.id) && package.license.as_deref() == Some(SHARED)
        }) {
            shared(workspace, metadata, package, &read, beside, &mut held.found);
        }
        boundary(workspace, metadata, &mut held.found);
        for package in metadata
            .packages
            .iter()
            .filter(|package| metadata.is_member(&package.id) && package.is_program())
        {
            if is_shell(&package.name) {
                shell_program(workspace, metadata, package, &read, &mut held.found);
                continue;
            }
            let program = Program {
                workspace,
                metadata,
                package,
                read: &read,
            };
            if let Some(computed) = program.computed(&mut held.found, &mut conflicts) {
                held.linking.push(computed);
            }
        }
    }
    // One cause, one finding: a package the GPL cannot take in, with every
    // program it is linked into.
    for ((workspace, name, licence), programs) in conflicts {
        held.found.push(format!(
            "{workspace}: {name}, licensed {licence:?}, is linked into {}, conveyed under the GPL, version 3, which cannot take it in: take another crate for {name}, or for what makes each program GPL ({LINKED})",
            programs.into_iter().collect::<Vec<_>>().join(", ")
        ));
    }
    held.linking.sort_by(|a, b| a.program.cmp(&b.program));
    held
}

/// A package's licence, read: its expression, as its manifest or
/// `deny.toml`'s `[[licenses.clarify]]` states it, and its alternatives.
type Read = (String, Alternatives);

/// `package`'s licence, where a program may take an alternative of it;
/// each fault into `found`.
fn judged(
    workspace: &str,
    metadata: &Metadata,
    package: &Package,
    policy: &Policy,
    beside: &Beside,
    found: &mut Vec<String>,
) -> Option<Read> {
    let attributed = &beside.attributed;
    let name = &package.name;
    let stated = package
        .license
        .as_deref()
        .filter(|licence| !licence.is_empty());
    if metadata.is_member(&package.id) {
        let licence = stated.unwrap_or_default();
        if is_shell(name) {
            if licence != SHELL && !adoptable_by_shell(licence) {
                let adoptable: Vec<&str> = LICENCES
                    .iter()
                    .map(|row| row.id)
                    .filter(|id| adoptable_by_shell(id))
                    .collect();
                found.push(format!(
                    "{workspace}: {name} is licensed {licence:?}: a crate of the atomos Shell is {SHELL}, fish's licence, which the Shell keeps ({BOUNDARY}), or, for code it adopts, that code's licence where it is weak copyleft the GPL, version 2, takes in: one of {} ({KEPT})",
                    adoptable.join(", ")
                ));
                return None;
            }
            if licence != SHELL {
                adopted_in_shell(workspace, package, licence, beside, found);
            }
            return alternatives(licence)
                .ok()
                .map(|read| (licence.to_owned(), read));
        }
        if !OWN.contains(&licence) {
            found.push(format!(
                "{workspace}: {name} is licensed {licence:?}, none of {}: what atomos writes is Apache-2.0, a port of GNOME GPL-3.0-or-later, an adoption of code under MPL-2.0, a shared part a program under another licence links MIT OR Apache-2.0 (CONTRIBUTING section 11, decisions 0103 and 0415, {OFFERED})",
                OWN.join(", ")
            ));
            return None;
        }
        if licence == DESKTOP && !attributed.contains(&package.manifest_path) {
            found.push(format!(
                "{workspace}: {name} is licensed {licence} and has no ATTRIBUTION.md beside its manifest naming what it ports (decision 0103)"
            ));
        }
        if licence == ADOPTED && !attributed.contains(&package.manifest_path) {
            found.push(format!(
                "{workspace}: {name} is licensed {licence} and has no ATTRIBUTION.md beside its manifest naming what it adopts (decision 0415)"
            ));
        }
        if licence == SHARED && !attributed.contains(&package.manifest_path) {
            found.push(format!(
                "{workspace}: {name} is licensed {licence} and has no ATTRIBUTION.md beside its manifest saying its every file's origin, read before the offer under MIT, and the notices that travel with it ({ORIGIN_READ})"
            ));
        }
    }
    let Some(licence) = stated.or_else(|| policy.clarified.get(name).map(String::as_str)) else {
        found.push(format!(
            "{workspace}: {name} states no SPDX licence in its manifest, and no program's licence can be computed over it: state its licence files' expression in deny.toml's [[licenses.clarify]] ({OPEN})"
        ));
        return None;
    };
    let alternatives = match alternatives(licence) {
        Ok(alternatives) => alternatives,
        Err(unread) => {
            found.push(format!(
                "{workspace}: the licence of {name} could not be read: {}",
                atomos_error::said(&unread)
            ));
            return None;
        }
    };
    if chosen(&alternatives, false).is_some() {
        return Some((licence.to_owned(), alternatives));
    }
    found.push(refusal(workspace, name, licence, &alternatives));
    None
}

/// The crate of the Shell's `package`, under `licence`, the licence of code
/// it adopts ([`adoptable_by_shell`]), held to what makes it that code's
/// licence (the coordinator's ruling of 2026-12-31): an `ATTRIBUTION.md`
/// beside its manifest; a library, no program -- the Library GPL asks that
/// a work based on the library be a library itself (its section 2(a)), and
/// a program of the Shell's is fish's, GPL-2.0-only --; and an upstream its
/// origin declares code of (C-ORIGIN-1) under that same licence, the code
/// it adopts. Each that fails into `found`.
fn adopted_in_shell(
    workspace: &str,
    package: &Package,
    licence: &str,
    beside: &Beside,
    found: &mut Vec<String>,
) {
    let name = &package.name;
    if !beside.attributed.contains(&package.manifest_path) {
        found.push(format!(
            "{workspace}: {name} is licensed {licence}, a crate of the atomos Shell under the licence of code it adopts, and has no ATTRIBUTION.md beside its manifest naming what it adopts ({BOUNDARY}, {KEPT})"
        ));
    }
    if package.is_program() {
        found.push(format!(
            "{workspace}: {name} is licensed {licence}, a crate of the atomos Shell under the licence of code it adopts, and builds a program: only a library of the Shell's keeps the licence of code it adopts, a program's crate is {SHELL} ({BOUNDARY}, {KEPT})"
        ));
    }
    let declared = beside
        .upstreams
        .get(&package.manifest_path)
        .into_iter()
        .flatten()
        .any(|(_, upstream)| {
            alternatives(upstream).is_ok_and(|read| {
                read.len() == 1
                    && read
                        .iter()
                        .all(|alternative| alternative.len() == 1 && alternative.contains(licence))
            })
        });
    if !declared {
        found.push(format!(
            "{workspace}: {name} is licensed {licence}, a crate of the atomos Shell under the licence of code it adopts, and its origin declares no upstream under {licence}: declare the upstream whose code it adopts, with that licence, in its [package.metadata.atomos.origin] (C-ORIGIN-1), or license it {SHELL} ({BOUNDARY}, {KEPT})"
        ));
    }
}

/// Why no program can take `licence`, the licence of the package `name`,
/// read into `alternatives`, with the way out.
fn refusal(workspace: &str, name: &str, licence: &str, alternatives: &Alternatives) -> String {
    let ids: BTreeSet<&str> = alternatives.iter().flatten().map(String::as_str).collect();
    let incompatible: Vec<&str> = ids
        .iter()
        .copied()
        .filter(|id| classed(id).is_some_and(|licence| licence.class == Class::Incompatible))
        .collect();
    let excepted: Vec<&str> = ids
        .iter()
        .copied()
        .filter(|id| {
            classed(id).is_none()
                && id
                    .split_once(" WITH ")
                    .is_some_and(|(base, _)| classed(base).is_some())
        })
        .collect();
    if !incompatible.is_empty() {
        format!(
            "{workspace}: {name} is licensed {licence:?}, and {} can be joined neither with atomos's Apache-2.0 nor with the GPL, version 3: take a release of it under a licence that joins them (for GPL-2.0-only, GPL-2.0-or-later), another crate, or its authors' grant of one ({LINKED})",
            incompatible.join(", ")
        )
    } else if !excepted.is_empty() {
        format!(
            "{workspace}: {name} is licensed {licence:?}, whose exception the table does not class: class {} in atomos-ci's deps::licences and list it in deny.toml, or take another crate ({OPEN})",
            excepted.join(", ")
        )
    } else {
        format!(
            "{workspace}: {name} is licensed {licence:?}, of which no alternative is an open licence the table classes: take a crate whose source is open, or, where its licence is open, class it in atomos-ci's deps::licences and list it in deny.toml ({OPEN})"
        )
    }
}

/// The shared part `package` ([`SHARED`]) held permissive in its whole
/// graph: every package it links along its normal dependencies, and every
/// procedural macro whose code it or they compile ([`writing`]), has an
/// alternative a shared part may carry ([`sharable`]), and every upstream
/// its origin declares code of (`beside`) offers MIT; each that does not
/// into `found`. A package whose licence could not be read, `read` lacks:
/// it is said already.
fn shared(
    workspace: &str,
    metadata: &Metadata,
    package: &Package,
    read: &BTreeMap<&str, Read>,
    beside: &Beside,
    found: &mut Vec<String>,
) {
    let name = &package.name;
    let reached = linked(metadata, &package.id);
    let macros = writing(metadata, &reached);
    let judged = reached
        .iter()
        .filter(|id| **id != package.id)
        .map(|id| (*id, "links"))
        .chain(
            macros
                .iter()
                .map(|id| (*id, "compiles code written by the procedural macro")),
        );
    for (id, how) in judged {
        let Some((licence, alternatives)) = read.get(id) else {
            continue;
        };
        if sharable(alternatives) {
            continue;
        }
        let dependency = metadata
            .package(id)
            .map_or_else(|| id.to_owned(), |dependency| dependency.name.clone());
        let way = if metadata.is_member(id) {
            format!(
                "offer {dependency} under {SHARED} too, its every file's origin read first ({ORIGIN_READ}), or take it out of {name}'s graph"
            )
        } else {
            format!("take another crate for {dependency}, or take it out of {name}'s graph")
        };
        found.push(format!(
            "{workspace}: {name}, a shared part offered under {SHARED}, {how} {dependency}, licensed {licence:?}, of which no alternative is permissive licences the GPL, version 2, takes in, so that {name} would not be permissive in its whole graph: {way} ({OFFERED})"
        ));
    }
    for (upstream, licence) in beside
        .upstreams
        .get(&package.manifest_path)
        .into_iter()
        .flatten()
    {
        if !alternatives(licence).is_ok_and(|alternatives| offers_mit(&alternatives)) {
            found.push(format!(
                "{workspace}: {name}, a shared part offered under {SHARED}, holds code of {upstream}, licensed {licence:?}, which does not offer MIT: an origin whose terms do not offer it is the coordinator's to judge before the part is offered, and until then the part stays {ATOMOS} ({ORIGIN_READ})"
            ));
        }
    }
}

/// The procedural macros the packages `reached` call along their normal
/// dependencies: each is compiled for the compiler and is in no program,
/// but the code it writes is compiled into the package that calls it.
fn writing<'a>(metadata: &'a Metadata, reached: &BTreeSet<&'a str>) -> BTreeSet<&'a str> {
    metadata
        .resolve
        .nodes
        .iter()
        .filter(|node| reached.contains(node.id.as_str()))
        .flat_map(|node| &node.deps)
        .filter(|edge| {
            edge.dep_kinds
                .iter()
                .any(|declared| declared.kind.is_none())
        })
        .filter(|edge| {
            metadata
                .package(&edge.pkg)
                .is_some_and(Package::is_procedural_macro)
        })
        .map(|edge| edge.pkg.as_str())
        .collect()
}

/// Every package the program `root` links, `root` with them: along normal
/// dependencies, of which a procedural macro is compiled for the compiler
/// and is in no program.
fn linked<'a>(metadata: &'a Metadata, root: &'a str) -> BTreeSet<&'a str> {
    let mut reached = BTreeSet::from([root]);
    let mut waiting = vec![root];
    while let Some(id) = waiting.pop() {
        let edges = metadata
            .resolve
            .nodes
            .iter()
            .filter(|node| node.id == id)
            .flat_map(|node| &node.deps);
        for edge in edges {
            let normal = edge
                .dep_kinds
                .iter()
                .any(|declared| declared.kind.is_none());
            let compiled = metadata
                .package(&edge.pkg)
                .is_some_and(Package::is_procedural_macro);
            if normal && !compiled && reached.insert(edge.pkg.as_str()) {
                waiting.push(edge.pkg.as_str());
            }
        }
    }
    reached
}

/// Every edge of `metadata` between a member of atomos's and one of the
/// Shell's, either way and of any kind, into `found`; a path between the
/// two runs through such an edge, since no package outside the workspace
/// depends on a member. Two edges from the Shell pass: one to a shared
/// part ([`SHARED`]), of any kind, and one to a test part ([`TEST_PARTS`])
/// declared as a development dependency alone. atomos links nothing of the
/// Shell, and the Shell of atomos's only its shared parts, offered under
/// MIT beside Apache-2.0 and held permissive in their whole graph
/// (D-20261223-0532, as D-20261230-0011-4 amends it); its tests build on
/// atomos's test parts as any crate's may, since a development dependency
/// is linked into the crate's tests, benchmarks and examples alone, none of
/// which an image ships, and a test binary is conveyed to nobody (the
/// coordinator's ruling D-20261230-0340). An edge from the Shell to a test
/// part that is no development edge alone is found with its own way out:
/// declare the test part under `[dev-dependencies]` alone.
fn boundary(workspace: &str, metadata: &Metadata, found: &mut Vec<String>) {
    for node in metadata
        .resolve
        .nodes
        .iter()
        .filter(|node| metadata.is_member(&node.id))
    {
        let Some(from) = metadata.package(&node.id) else {
            continue;
        };
        for edge in node
            .deps
            .iter()
            .filter(|edge| metadata.is_member(&edge.pkg))
        {
            let Some(to) = metadata.package(&edge.pkg) else {
                continue;
            };
            let (dependent, dependency) = (from.name.as_str(), to.name.as_str());
            let shared = to.license.as_deref() == Some(SHARED);
            let test_part = TEST_PARTS.contains(&dependency);
            let developing = test_part && !edge.is_built_in();
            let admitted = is_shell(dependent) && (shared || developing);
            if is_shell(dependent) == is_shell(dependency) || admitted {
                continue;
            }
            if is_shell(dependent) && test_part {
                found.push(format!(
                    "{workspace}: {dependent} depends on {dependency} as more than a development dependency, across the atomos Shell's licence boundary: the Shell's tests take atomos's test parts by a development edge alone, which links them into its tests, benchmarks and examples alone, none of which an image ships, and a test binary is conveyed to nobody; declare {dependency} under [dev-dependencies] alone ({BOUNDARY}, {UNCONVEYED})"
                ));
            } else {
                found.push(format!(
                    "{workspace}: {dependent} depends on {dependency}, across the atomos Shell's licence boundary: no crate of atomos links one of the Shell's, and the Shell of atomos's only its shared parts, offered under {SHARED}, and, for its tests, atomos's test parts, {}, as development dependencies alone; share what else both need as data or across a process ({BOUNDARY}, {OFFERED}, {UNCONVEYED})",
                    TEST_PARTS.join(" and ")
                ));
            }
        }
    }
}

/// The program of the Shell `package` held to its licence: every package it
/// links outside the workspace has an alternative of its licence that
/// GPL-2.0-only takes in, each one that has none into `found`. (A member it
/// links is the Shell's own or a shared part, whose own graph REQ-DEP-286
/// holds: [`boundary`] says any other.)
fn shell_program(
    workspace: &str,
    metadata: &Metadata,
    package: &Package,
    read: &BTreeMap<&str, Read>,
    found: &mut Vec<String>,
) {
    for id in linked(metadata, &package.id) {
        if metadata.is_member(id) {
            continue;
        }
        let Some((licence, alternatives)) = read.get(id) else {
            continue;
        };
        let joins = alternatives
            .iter()
            .any(|alternative| alternative.iter().all(|licence| joins_shell(licence)));
        if !joins {
            let name = metadata
                .package(id)
                .map_or_else(|| id.to_owned(), |linked| linked.name.clone());
            found.push(format!(
                "{workspace}: {} links {name}, licensed {licence:?}, of which no alternative joins {SHELL}, the Shell's (Apache-2.0 joins no GPL before version 3): take another crate for it ({BOUNDARY})",
                package.name
            ));
        }
    }
}

/// A program of a graph, with every package's licence read.
struct Program<'a> {
    /// The graph's name.
    workspace: &'a str,
    /// The graph.
    metadata: &'a Metadata,
    /// The member that builds the program.
    package: &'a Package,
    /// Each package's licence, read, by its ID.
    read: &'a BTreeMap<&'a str, Read>,
}

impl Program<'_> {
    /// Each package the program links, with the alternative of its licence
    /// it takes -- in a program conveyed under the GPL (`under_gpl`) one
    /// that joins it --, by its name; the program's own crate under the
    /// name `""`.
    fn parts(
        &self,
        reached: &BTreeSet<&str>,
        under_gpl: bool,
    ) -> BTreeMap<String, BTreeSet<String>> {
        reached
            .iter()
            .filter_map(|id| {
                let (_, alternatives) = self.read.get(id)?;
                let alternative = chosen(alternatives, under_gpl)?;
                let name = if *id == self.package.id {
                    String::new()
                } else {
                    self.metadata
                        .package(id)
                        .map_or_else(|| (*id).to_owned(), |linked| linked.name.clone())
                };
                Some((name, alternative.clone()))
            })
            .collect()
    }

    /// The licence the program is conveyed under and the copyleft code it
    /// links beyond its crate's licence, where it links any; each fault
    /// into `found`, each package the GPL cannot take in into `conflicts`.
    fn computed(
        &self,
        found: &mut Vec<String>,
        conflicts: &mut BTreeMap<Conflict, BTreeSet<String>>,
    ) -> Option<Computed> {
        let package = self.package;
        let own = package.license.as_deref().unwrap_or_default();
        let (_, own_alternatives) = self.read.get(package.id.as_str())?;
        let own_names: BTreeSet<&String> = own_alternatives.iter().flatten().collect();
        let reached = linked(self.metadata, &package.id);
        let strong_of = |parts: &BTreeMap<String, BTreeSet<String>>| -> BTreeSet<String> {
            parts
                .values()
                .flatten()
                .filter(|id| classed(id).is_some_and(|licence| licence.class == Class::Strong))
                .cloned()
                .collect()
        };
        let mut parts = self.parts(&reached, false);
        let mut strong = strong_of(&parts);
        if !strong.is_empty() {
            // Under the GPL each package takes an alternative that joins
            // it, which may itself be strong copyleft of another kind.
            let read = reached
                .iter()
                .filter_map(|id| Some((id, self.read.get(id)?)));
            for (id, (licence, alternatives)) in read {
                if chosen(alternatives, true).is_none() {
                    let name = self
                        .metadata
                        .package(id)
                        .map_or_else(|| (*id).to_owned(), |linked| linked.name.clone());
                    conflicts
                        .entry((self.workspace.to_owned(), name, licence.clone()))
                        .or_default()
                        .insert(package.name.clone());
                }
            }
            parts = self.parts(&reached, true);
            strong = strong_of(&parts);
        }
        let expected = (!strong.is_empty())
            .then(|| conveyed(&strong))
            .filter(|under| !own_names.contains(under));
        let copyleft: BTreeMap<String, String> = parts
            .iter()
            .filter(|(name, _)| !name.is_empty())
            .filter_map(|(name, alternative)| {
                let beyond: Vec<&str> = alternative
                    .iter()
                    .filter(|id| {
                        !own_names.contains(id)
                            && classed(id).is_some_and(|licence| licence.class != Class::Permissive)
                    })
                    .map(String::as_str)
                    .collect();
                (!beyond.is_empty()).then(|| (name.clone(), beyond.join(" AND ")))
            })
            .collect();
        self.declared(expected.as_deref(), &copyleft, found);
        (!copyleft.is_empty()).then(|| Computed {
            program: package.name.clone(),
            own: own.to_owned(),
            conveyed: expected.unwrap_or_else(|| own.to_owned()),
            copyleft,
        })
    }

    /// The program's declaration held to `expected`, the licence it is
    /// conveyed under where it is not its crate's own, which the strong
    /// copyleft of `copyleft` makes it; each fault into `found`.
    fn declared(
        &self,
        expected: Option<&str>,
        copyleft: &BTreeMap<String, String>,
        found: &mut Vec<String>,
    ) {
        let package = self.package;
        let workspace = self.workspace;
        let own = package.license.as_deref().unwrap_or_default();
        match (expected, package.conveyed()) {
            (Some(expected), Some(declared)) if expected == declared => {}
            (Some(expected), declared) => {
                let through: Vec<String> = copyleft
                    .iter()
                    .filter(|(_, licence)| {
                        licence
                            .split(" AND ")
                            .any(|id| classed(id).is_some_and(|licence| licence.class == Class::Strong))
                    })
                    .map(|(name, licence)| format!("{name} ({licence})"))
                    .collect();
                found.push(format!(
                    "{workspace}: {} links {} and is conveyed under {expected}, not {own}: declare `licence = \"{expected}\"` in its [package.metadata.atomos]{} ({LINKED})",
                    package.name,
                    through.join(", "),
                    declared.map_or_else(String::new, |declared| format!(", for {declared}"))
                ));
            }
            (None, Some(declared)) => found.push(format!(
                "{workspace}: {} declares its licence {declared}, and is conveyed under its crate's own, {own}: take the declaration out ({LINKED})",
                package.name
            )),
            (None, None) => {}
        }
    }
}

/// The members of `workspaces` of the atomos Shell under a licence of code
/// they adopt ([`adoptable_by_shell`]): each such licence any is under, in
/// the table's order, with its members by name, in order.
#[must_use]
pub fn adopted_by_shell(workspaces: &[(&str, &Metadata)]) -> Vec<(&'static str, Vec<String>)> {
    LICENCES
        .iter()
        .filter(|row| adoptable_by_shell(row.id))
        .map(|row| {
            let under: Vec<String> = members_under(workspaces, row.id)
                .into_iter()
                .filter(|name| is_shell(name))
                .collect();
            (row.id, under)
        })
        .filter(|(_, under)| !under.is_empty())
        .collect()
}

/// The members of `workspaces` licensed `licence` -- [`DESKTOP`], the
/// ports', [`SHARED`], the shared parts', or [`SHELL`], the atomos
/// Shell's --, by name, in order.
#[must_use]
pub fn members_under(workspaces: &[(&str, &Metadata)], licence: &str) -> Vec<String> {
    let mut found: Vec<String> = workspaces
        .iter()
        .flat_map(|(_, metadata)| {
            metadata
                .packages
                .iter()
                .filter(|package| {
                    metadata.is_member(&package.id) && package.license.as_deref() == Some(licence)
                })
                .map(|package| package.name.clone())
        })
        .collect();
    found.sort();
    found
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use proptest::prelude::*;

    use super::{
        ADOPTED, ATOMOS, BOTH, Beside, Class, Computed, DESKTOP, Held, LICENCES, Policy, SHARED,
        SHELL, Unread, adoptable_by_shell, adopted_by_shell, alternatives, chosen, classed,
        conveyed, held, is_shell, joins_shell, listed, members_under, sharable,
    };
    use crate::deps::metadata::{
        Declared, Edge, Facts, Metadata, Node, Package, Resolve, Target, Tools,
    };

    /// A package of a case: its name, its licence, its one target's kind
    /// (`bin`, `lib` or `proc-macro`), and the licence its program declares.
    type Of<'a> = (&'a str, &'a str, &'a str, Option<&'a str>);

    /// An edge of a case: dependent, dependency, and the kind declared --
    /// `None` for `[dependencies]`.
    type To<'a> = (&'a str, &'a str, Option<&'a str>);

    /// A graph of `packages`, `edges` and `members`: each package's ID its
    /// name.
    fn graph(packages: &[Of<'_>], edges: &[To<'_>], members: &[&str]) -> Metadata {
        Metadata {
            packages: packages
                .iter()
                .map(|(name, licence, kind, declared)| Package {
                    id: (*name).to_owned(),
                    name: (*name).to_owned(),
                    version: "1.0.0".to_owned(),
                    source: None,
                    manifest_path: format!("/{name}/Cargo.toml"),
                    license: Some((*licence).to_owned()),
                    license_file: None,
                    authors: Vec::new(),
                    description: None,
                    homepage: None,
                    repository: None,
                    rust_version: None,
                    readme: None,
                    categories: Vec::new(),
                    links: None,
                    dependencies: Vec::new(),
                    targets: vec![Target {
                        name: (*name).to_owned(),
                        kind: vec![(*kind).to_owned()],
                        src_path: format!("/{name}/src/main.rs"),
                        required_features: Vec::new(),
                        test: true,
                        doctest: false,
                    }],
                    features: BTreeMap::new(),
                    metadata: Some(Tools {
                        atomos: Some(Facts {
                            licence: declared.map(str::to_owned),
                        }),
                    }),
                })
                .collect(),
            workspace_members: members.iter().map(|name| (*name).to_owned()).collect(),
            resolve: Resolve {
                nodes: packages
                    .iter()
                    .map(|(name, ..)| Node {
                        id: (*name).to_owned(),
                        deps: resolved(name, edges),
                        features: Vec::new(),
                    })
                    .collect(),
            },
        }
    }

    /// The edges of `edges` from the package `parent`, as Cargo resolves
    /// them: one edge for each package depended on, with every kind it is
    /// declared under, in the order the case first names each.
    fn resolved(parent: &str, edges: &[To<'_>]) -> Vec<Edge> {
        let mut resolved: Vec<Edge> = Vec::new();
        for (_, child, kind) in edges.iter().filter(|(dependent, ..)| *dependent == parent) {
            let declared = Declared {
                kind: kind.map(str::to_owned),
            };
            match resolved.iter_mut().find(|edge| edge.pkg == *child) {
                Some(edge) => edge.dep_kinds.push(declared),
                None => resolved.push(Edge {
                    pkg: (*child).to_owned(),
                    name: (*child).to_owned(),
                    dep_kinds: vec![declared],
                }),
            }
        }
        resolved
    }

    /// The policy as `deny.toml` says it: the table's list, no exception,
    /// no expression clarified.
    fn policy() -> Policy {
        Policy {
            allowed: listed().map(str::to_owned).collect(),
            ..Policy::default()
        }
    }

    fn set(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    /// What lies beside `members`' manifests: each one's `ATTRIBUTION.md`,
    /// and no upstream.
    fn attributed(members: &[&str]) -> Beside {
        Beside {
            attributed: members
                .iter()
                .map(|name| format!("/{name}/Cargo.toml"))
                .collect(),
            ..Beside::default()
        }
    }

    /// The rule over one graph against `policy`, every member attributed.
    fn under(policy: &Policy, packages: &[Of<'_>], edges: &[To<'_>], members: &[&str]) -> Held {
        let metadata = graph(packages, edges, members);
        held(&[("case", &metadata)], policy, &attributed(members))
    }

    /// The rule over one graph, as `deny.toml` says it.
    fn over(packages: &[Of<'_>], edges: &[To<'_>], members: &[&str]) -> Held {
        under(&policy(), packages, edges, members)
    }

    /// A case: what it is, the packages, the edges, the members, the
    /// findings, and the programs that link copyleft code beyond their
    /// crate's licence, each with the licence it is conveyed under.
    type Case<'a> = (
        &'a str,
        &'a [Of<'a>],
        &'a [To<'a>],
        &'a [&'a str],
        &'a [&'a str],
        &'a [(&'a str, &'a str)],
    );

    /// The finding of a package that states no expression.
    const BARE: &str = "case: bare states no SPDX licence in its manifest, and no program's licence can be computed over it: state its licence files' expression in deny.toml's [[licenses.clarify]] (D-20261223-0809-6)";

    /// The partition of the licences a program of atomos's links, by
    /// class, and of what the rule says of each (CONTRIBUTING §11).
    const CASES: &[Case<'static>] = &[
        (
            "permissive: a program on MIT and BSD code stays Apache-2.0",
            &[
                ("tool", ATOMOS, "bin", None),
                ("a", "MIT", "lib", None),
                ("b", "BSD-3-Clause AND BSD-2-Clause", "lib", None),
            ],
            &[("tool", "a", None), ("a", "b", None)],
            &["tool"],
            &[],
            &[],
        ),
        (
            "bzip2's licence, the owner's own example",
            &[
                ("tool", ATOMOS, "bin", None),
                ("bz", "bzip2-1.0.6", "lib", None),
            ],
            &[("tool", "bz", None)],
            &["tool"],
            &[],
            &[],
        ),
        (
            "weak copyleft: LGPL, MPL and EPL code leave the program its licence",
            &[
                ("tool", ATOMOS, "bin", None),
                ("lib", "LGPL-2.1-or-later", "lib", None),
                ("mpl", "MPL-2.0", "lib", None),
                ("epl", "EPL-2.0", "lib", None),
            ],
            &[
                ("tool", "lib", None),
                ("tool", "mpl", None),
                ("tool", "epl", None),
            ],
            &["tool"],
            &[],
            &[("tool", ATOMOS)],
        ),
        (
            "strong copyleft declared: the program is conveyed under the GPL",
            &[
                ("tool", ATOMOS, "bin", Some("GPL-3.0-or-later")),
                ("gpl", "GPL-2.0-or-later", "lib", None),
            ],
            &[("tool", "gpl", None)],
            &["tool"],
            &[],
            &[("tool", "GPL-3.0-or-later")],
        ),
        (
            "strong copyleft through a library of atomos's, undeclared",
            &[
                ("tool", ATOMOS, "bin", None),
                ("kit", ATOMOS, "lib", None),
                ("gpl", "GPL-3.0-only", "lib", None),
            ],
            &[("tool", "kit", None), ("kit", "gpl", None)],
            &["tool", "kit"],
            &[
                "case: tool links gpl (GPL-3.0-only) and is conveyed under GPL-3.0-only, not Apache-2.0: declare `licence = \"GPL-3.0-only\"` in its [package.metadata.atomos] (D-20261224-1329-2)",
            ],
            &[("tool", "GPL-3.0-only")],
        ),
        (
            "strong copyleft declared otherwise",
            &[
                ("tool", ATOMOS, "bin", Some("GPL-3.0-or-later")),
                ("agpl", "AGPL-3.0-or-later", "lib", None),
            ],
            &[("tool", "agpl", None)],
            &["tool"],
            &[
                "case: tool links agpl (AGPL-3.0-or-later) and is conveyed under AGPL-3.0-or-later, not Apache-2.0: declare `licence = \"AGPL-3.0-or-later\"` in its [package.metadata.atomos], for GPL-3.0-or-later (D-20261224-1329-2)",
            ],
            &[("tool", "AGPL-3.0-or-later")],
        ),
        (
            "a declaration nothing linked calls for",
            &[
                ("tool", ATOMOS, "bin", Some("GPL-3.0-or-later")),
                ("a", "MIT", "lib", None),
            ],
            &[("tool", "a", None)],
            &["tool"],
            &[
                "case: tool declares its licence GPL-3.0-or-later, and is conveyed under its crate's own, Apache-2.0: take the declaration out (D-20261224-1329-2)",
            ],
            &[],
        ),
        (
            "a port links GPL code and keeps its own licence, undeclared",
            &[
                ("app", DESKTOP, "bin", None),
                ("kit", ATOMOS, "lib", None),
                ("model", DESKTOP, "lib", None),
            ],
            &[("app", "kit", None), ("app", "model", None)],
            &["app", "kit", "model"],
            &[],
            &[],
        ),
        (
            "no source: a licence no table classes",
            &[
                ("tool", ATOMOS, "bin", None),
                ("shut", "LicenseRef-Proprietary", "lib", None),
            ],
            &[("tool", "shut", None)],
            &["tool"],
            &[
                "case: shut is licensed \"LicenseRef-Proprietary\", of which no alternative is an open licence the table classes: take a crate whose source is open, or, where its licence is open, class it in atomos-ci's deps::licences and list it in deny.toml (D-20261223-0809-6)",
            ],
            &[],
        ),
        (
            "GPL-2.0-only, refused by name with the way out",
            &[
                ("tool", ATOMOS, "bin", None),
                ("old", "GPL-2.0-only", "lib", None),
            ],
            &[("tool", "old", None)],
            &["tool"],
            &[
                "case: old is licensed \"GPL-2.0-only\", and GPL-2.0-only can be joined neither with atomos's Apache-2.0 nor with the GPL, version 3: take a release of it under a licence that joins them (for GPL-2.0-only, GPL-2.0-or-later), another crate, or its authors' grant of one (D-20261224-1329-2)",
            ],
            &[],
        ),
        (
            "a dual licence whose other side is taken",
            &[
                ("tool", ATOMOS, "bin", None),
                ("either", "MIT OR GPL-2.0-only", "lib", None),
            ],
            &[("tool", "either", None)],
            &["tool"],
            &[],
            &[],
        ),
        (
            "the GPL cannot take EPL-2.0 in, said once for two programs",
            &[
                ("app", DESKTOP, "bin", None),
                ("other", DESKTOP, "bin", None),
                ("epl", "EPL-2.0", "lib", None),
                ("bare", "", "lib", None),
            ],
            &[
                ("app", "epl", None),
                ("other", "epl", None),
                ("app", "bare", None),
            ],
            &["app", "other"],
            &[
                BARE,
                "case: epl, licensed \"EPL-2.0\", is linked into app, other, conveyed under the GPL, version 3, which cannot take it in: take another crate for epl, or for what makes each program GPL (D-20261224-1329-2)",
            ],
            &[],
        ),
        (
            "under the GPL, a dual licence takes the side that joins it",
            &[
                ("tool", ATOMOS, "bin", Some("AGPL-3.0-only")),
                ("gpl", "GPL-3.0-or-later", "lib", None),
                ("either", "EPL-2.0 OR AGPL-3.0-only", "lib", None),
            ],
            &[("tool", "gpl", None), ("tool", "either", None)],
            &["tool"],
            &[],
            &[("tool", "AGPL-3.0-only")],
        ),
        (
            "a procedural macro and the tests' and build's dependencies are in no program",
            &[
                ("tool", ATOMOS, "bin", None),
                ("derive", "GPL-3.0-or-later", "proc-macro", None),
                ("tested", "GPL-3.0-or-later", "lib", None),
                ("built", "GPL-3.0-or-later", "lib", None),
                ("under", "GPL-3.0-or-later", "lib", None),
            ],
            &[
                ("tool", "derive", None),
                ("derive", "under", None),
                ("tool", "tested", Some("dev")),
                ("tool", "built", Some("build")),
            ],
            &["tool"],
            &[],
            &[],
        ),
        (
            "a member under a licence of its own choosing",
            &[("tool", "MIT", "bin", None)],
            &[],
            &["tool"],
            &[
                "case: tool is licensed \"MIT\", none of Apache-2.0, GPL-3.0-or-later, Apache-2.0 AND GPL-3.0-or-later, MPL-2.0, MIT OR Apache-2.0: what atomos writes is Apache-2.0, a port of GNOME GPL-3.0-or-later, an adoption of code under MPL-2.0, a shared part a program under another licence links MIT OR Apache-2.0 (CONTRIBUTING section 11, decisions 0103 and 0415, D-20261230-0011-4)",
            ],
            &[],
        ),
        (
            "the fuzz targets, under both, on a port",
            &[("fuzz", BOTH, "bin", None), ("model", DESKTOP, "lib", None)],
            &[("fuzz", "model", None)],
            &["fuzz", "model"],
            &[],
            &[],
        ),
        (
            "a licence that is no expression, and one that names none",
            &[
                ("tool", ATOMOS, "bin", None),
                ("odd", "MIT AND (", "lib", None),
                ("bare", "", "lib", None),
            ],
            &[("tool", "odd", None), ("tool", "bare", None)],
            &["tool"],
            &[
                "case: the licence of odd could not be read: \"MIT AND (\" ends before its end",
                BARE,
            ],
            &[],
        ),
        (
            "CC-BY-SA-4.0 reaches the program, which takes the GPL, version 3, alone",
            &[
                ("tool", ATOMOS, "bin", Some("GPL-3.0-only")),
                ("sa", "CC-BY-SA-4.0", "lib", None),
            ],
            &[("tool", "sa", None)],
            &["tool"],
            &[],
            &[("tool", "GPL-3.0-only")],
        ),
        (
            "CC-BY-SA-3.0 joins neither licence of atomos's",
            &[
                ("tool", ATOMOS, "bin", None),
                ("sa", "CC-BY-SA-3.0", "lib", None),
            ],
            &[("tool", "sa", None)],
            &["tool"],
            &[
                "case: sa is licensed \"CC-BY-SA-3.0\", and CC-BY-SA-3.0 can be joined neither with atomos's Apache-2.0 nor with the GPL, version 3: take a release of it under a licence that joins them (for GPL-2.0-only, GPL-2.0-or-later), another crate, or its authors' grant of one (D-20261224-1329-2)",
            ],
            &[],
        ),
        (
            "the list's deprecated GNU identifiers, and identifiers in another case",
            &[
                ("tool", ATOMOS, "bin", None),
                ("old", "GPL-2.0", "lib", None),
                ("lower", "mit", "lib", None),
            ],
            &[("tool", "old", None), ("tool", "lower", None)],
            &["tool"],
            &[
                "case: old is licensed \"GPL-2.0\", and GPL-2.0-only can be joined neither with atomos's Apache-2.0 nor with the GPL, version 3: take a release of it under a licence that joins them (for GPL-2.0-only, GPL-2.0-or-later), another crate, or its authors' grant of one (D-20261224-1329-2)",
            ],
            &[],
        ),
        (
            "a licence none can carry, refused where no program links it",
            &[
                ("tool", ATOMOS, "bin", None),
                ("generator", "GPL-2.0-only", "lib", None),
            ],
            &[("tool", "generator", Some("build"))],
            &["tool"],
            &[
                "case: generator is licensed \"GPL-2.0-only\", and GPL-2.0-only can be joined neither with atomos's Apache-2.0 nor with the GPL, version 3: take a release of it under a licence that joins them (for GPL-2.0-only, GPL-2.0-or-later), another crate, or its authors' grant of one (D-20261224-1329-2)",
            ],
            &[],
        ),
        (
            "strong copyleft written in another case",
            &[
                ("tool", ATOMOS, "bin", None),
                ("agpl", "agpl-3.0-or-later", "lib", None),
            ],
            &[("tool", "agpl", None)],
            &["tool"],
            &[
                "case: tool links agpl (AGPL-3.0-or-later) and is conveyed under AGPL-3.0-or-later, not Apache-2.0: declare `licence = \"AGPL-3.0-or-later\"` in its [package.metadata.atomos] (D-20261224-1329-2)",
            ],
            &[("tool", "AGPL-3.0-or-later")],
        ),
        (
            "a deprecated GNU identifier written in another case",
            &[
                ("tool", ATOMOS, "bin", None),
                ("old", "gpl-2.0", "lib", None),
            ],
            &[("tool", "old", None)],
            &["tool"],
            &[
                "case: old is licensed \"gpl-2.0\", and GPL-2.0-only can be joined neither with atomos's Apache-2.0 nor with the GPL, version 3: take a release of it under a licence that joins them (for GPL-2.0-only, GPL-2.0-or-later), another crate, or its authors' grant of one (D-20261224-1329-2)",
            ],
            &[],
        ),
        (
            "strong copyleft alternatives, the GPL asking the least taken",
            &[
                ("tool", ATOMOS, "bin", Some("GPL-3.0-or-later")),
                ("either", "AGPL-3.0-only OR GPL-3.0-or-later", "lib", None),
            ],
            &[("tool", "either", None)],
            &["tool"],
            &[],
            &[("tool", "GPL-3.0-or-later")],
        ),
        (
            "an exception the table does not class",
            &[
                ("tool", ATOMOS, "bin", None),
                (
                    "cp",
                    "GPL-2.0-or-later WITH Classpath-exception-2.0",
                    "lib",
                    None,
                ),
            ],
            &[("tool", "cp", None)],
            &["tool"],
            &[
                "case: cp is licensed \"GPL-2.0-or-later WITH Classpath-exception-2.0\", whose exception the table does not class: class GPL-2.0-or-later WITH Classpath-exception-2.0 in atomos-ci's deps::licences and list it in deny.toml, or take another crate (D-20261223-0809-6)",
            ],
            &[],
        ),
        (
            "a shared part permissive in its whole graph: another shared part, MIT among alternatives, the LLVM exception, Unicode's data, a derive offered too; its build script's generator and a test's kit beside it",
            &[
                ("tool", ATOMOS, "bin", None),
                ("part", SHARED, "lib", None),
                ("beneath", SHARED, "lib", None),
                ("declarations", "MIT OR Apache-2.0", "lib", None),
                (
                    "adopted",
                    "Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT",
                    "lib",
                    None,
                ),
                ("data", "Unicode-3.0", "lib", None),
                ("derive", SHARED, "proc-macro", None),
                ("generator", ATOMOS, "lib", None),
                ("kit", ATOMOS, "lib", None),
            ],
            &[
                ("tool", "part", None),
                ("part", "beneath", None),
                ("beneath", "declarations", None),
                ("part", "adopted", None),
                ("part", "data", None),
                ("part", "derive", None),
                ("part", "generator", Some("build")),
                ("part", "kit", Some("dev")),
            ],
            &["tool", "part", "beneath", "kit", "derive", "generator"],
            &[],
            &[],
        ),
        (
            "a shared part whose code a procedural macro of atomos's under Apache-2.0 alone writes, called by a crate it links",
            &[
                ("part", SHARED, "lib", None),
                ("dual", "MIT OR Apache-2.0", "lib", None),
                ("derive", ATOMOS, "proc-macro", None),
            ],
            &[("part", "dual", None), ("dual", "derive", None)],
            &["part", "derive"],
            &[
                "case: part, a shared part offered under MIT OR Apache-2.0, compiles code written by the procedural macro derive, licensed \"Apache-2.0\", of which no alternative is permissive licences the GPL, version 2, takes in, so that part would not be permissive in its whole graph: offer derive under MIT OR Apache-2.0 too, its every file's origin read first (D-20261230-0011-3), or take it out of part's graph (D-20261230-0011-4)",
            ],
            &[],
        ),
        (
            "a shared part linking a member of atomos's under Apache-2.0 alone",
            &[("part", SHARED, "lib", None), ("kit", ATOMOS, "lib", None)],
            &[("part", "kit", None)],
            &["part", "kit"],
            &[
                "case: part, a shared part offered under MIT OR Apache-2.0, links kit, licensed \"Apache-2.0\", of which no alternative is permissive licences the GPL, version 2, takes in, so that part would not be permissive in its whole graph: offer kit under MIT OR Apache-2.0 too, its every file's origin read first (D-20261230-0011-3), or take it out of part's graph (D-20261230-0011-4)",
            ],
            &[],
        ),
        (
            "a shared part reaching, through a crate MIT in itself, code under Apache-2.0 alone, CC-BY-4.0, the LGPL and Apache-2.0 with the LLVM exception alone",
            &[
                ("part", SHARED, "lib", None),
                ("dual", "MIT OR Apache-2.0", "lib", None),
                ("apache", "Apache-2.0", "lib", None),
                ("icons", "CC-BY-4.0", "lib", None),
                ("lgpl", "LGPL-2.1-or-later", "lib", None),
                ("llvm", "Apache-2.0 WITH LLVM-exception", "lib", None),
            ],
            &[
                ("part", "dual", None),
                ("dual", "apache", None),
                ("dual", "icons", None),
                ("dual", "lgpl", None),
                ("dual", "llvm", None),
            ],
            &["part"],
            &[
                "case: part, a shared part offered under MIT OR Apache-2.0, links apache, licensed \"Apache-2.0\", of which no alternative is permissive licences the GPL, version 2, takes in, so that part would not be permissive in its whole graph: take another crate for apache, or take it out of part's graph (D-20261230-0011-4)",
                "case: part, a shared part offered under MIT OR Apache-2.0, links icons, licensed \"CC-BY-4.0\", of which no alternative is permissive licences the GPL, version 2, takes in, so that part would not be permissive in its whole graph: take another crate for icons, or take it out of part's graph (D-20261230-0011-4)",
                "case: part, a shared part offered under MIT OR Apache-2.0, links lgpl, licensed \"LGPL-2.1-or-later\", of which no alternative is permissive licences the GPL, version 2, takes in, so that part would not be permissive in its whole graph: take another crate for lgpl, or take it out of part's graph (D-20261230-0011-4)",
                "case: part, a shared part offered under MIT OR Apache-2.0, links llvm, licensed \"Apache-2.0 WITH LLVM-exception\", of which no alternative is permissive licences the GPL, version 2, takes in, so that part would not be permissive in its whole graph: take another crate for llvm, or take it out of part's graph (D-20261230-0011-4)",
            ],
            &[],
        ),
        (
            "the Shell: its crates GPL-2.0-only by name, on code under MIT, an alternative of MIT OR Apache-2.0",
            &[
                ("atomos-aosh", SHELL, "bin", None),
                ("atomos-aosh-part", SHELL, "lib", None),
                ("dual", "MIT OR Apache-2.0", "lib", None),
                ("lgpl", "LGPL-2.1-or-later", "lib", None),
            ],
            &[
                ("atomos-aosh", "atomos-aosh-part", None),
                ("atomos-aosh-part", "dual", None),
                ("atomos-aosh", "lgpl", None),
            ],
            &["atomos-aosh", "atomos-aosh-part"],
            &[],
            &[],
        ),
        (
            "GPL-2.0-only for a crate that is not the Shell's",
            &[("tool", SHELL, "bin", None)],
            &[],
            &["tool"],
            &[
                "case: tool is licensed \"GPL-2.0-only\", none of Apache-2.0, GPL-3.0-or-later, Apache-2.0 AND GPL-3.0-or-later, MPL-2.0, MIT OR Apache-2.0: what atomos writes is Apache-2.0, a port of GNOME GPL-3.0-or-later, an adoption of code under MPL-2.0, a shared part a program under another licence links MIT OR Apache-2.0 (CONTRIBUTING section 11, decisions 0103 and 0415, D-20261230-0011-4)",
            ],
            &[],
        ),
        (
            "the Library GPL for a crate that is not the Shell's",
            &[("tool", "LGPL-2.0-or-later", "lib", None)],
            &[],
            &["tool"],
            &[
                "case: tool is licensed \"LGPL-2.0-or-later\", none of Apache-2.0, GPL-3.0-or-later, Apache-2.0 AND GPL-3.0-or-later, MPL-2.0, MIT OR Apache-2.0: what atomos writes is Apache-2.0, a port of GNOME GPL-3.0-or-later, an adoption of code under MPL-2.0, a shared part a program under another licence links MIT OR Apache-2.0 (CONTRIBUTING section 11, decisions 0103 and 0415, D-20261230-0011-4)",
            ],
            &[],
        ),
        (
            "a program of atomos's linking code of crates.io under the Library GPL, which leaves it its licence",
            &[
                ("tool", ATOMOS, "bin", None),
                ("library", "LGPL-2.0-only", "lib", None),
            ],
            &[("tool", "library", None)],
            &["tool"],
            &[],
            &[("tool", ATOMOS)],
        ),
        (
            "the Shell linking code under Apache-2.0 alone",
            &[
                ("atomos-aosh", SHELL, "bin", None),
                ("apache", ATOMOS, "lib", None),
            ],
            &[("atomos-aosh", "apache", None)],
            &["atomos-aosh"],
            &[
                "case: atomos-aosh links apache, licensed \"Apache-2.0\", of which no alternative joins GPL-2.0-only, the Shell's (Apache-2.0 joins no GPL before version 3): take another crate for it (D-20261223-0532)",
            ],
            &[],
        ),
        (
            "a test of atomos's depending on a crate of the Shell",
            &[
                ("tool", ATOMOS, "bin", None),
                ("atomos-aosh-part", SHELL, "lib", None),
            ],
            &[("tool", "atomos-aosh-part", Some("dev"))],
            &["tool", "atomos-aosh-part"],
            &[
                "case: tool depends on atomos-aosh-part, across the atomos Shell's licence boundary: no crate of atomos links one of the Shell's, and the Shell of atomos's only its shared parts, offered under MIT OR Apache-2.0, and, for its tests, atomos's test parts, atomos-test-harness and atomos-testkit, as development dependencies alone; share what else both need as data or across a process (D-20261223-0532, D-20261230-0011-4, D-20261230-0340)",
            ],
            &[],
        ),
        (
            "the Shell's build script depending on a crate of atomos's",
            &[
                ("atomos-aosh", SHELL, "bin", None),
                ("kit", ATOMOS, "lib", None),
            ],
            &[("atomos-aosh", "kit", Some("build"))],
            &["atomos-aosh", "kit"],
            &[
                "case: atomos-aosh depends on kit, across the atomos Shell's licence boundary: no crate of atomos links one of the Shell's, and the Shell of atomos's only its shared parts, offered under MIT OR Apache-2.0, and, for its tests, atomos's test parts, atomos-test-harness and atomos-testkit, as development dependencies alone; share what else both need as data or across a process (D-20261223-0532, D-20261230-0011-4, D-20261230-0340)",
            ],
            &[],
        ),
        (
            "the Shell's tests on atomos's test parts, by development edges alone",
            &[
                ("atomos-aosh", SHELL, "bin", None),
                ("atomos-aosh-part", SHELL, "lib", None),
                ("atomos-testkit", ATOMOS, "lib", None),
                ("atomos-test-harness", ATOMOS, "lib", None),
            ],
            &[
                ("atomos-aosh", "atomos-aosh-part", None),
                ("atomos-aosh", "atomos-testkit", Some("dev")),
                ("atomos-aosh-part", "atomos-test-harness", Some("dev")),
            ],
            &[
                "atomos-aosh",
                "atomos-aosh-part",
                "atomos-testkit",
                "atomos-test-harness",
            ],
            &[],
            &[],
        ),
        (
            "the Shell linking atomos's test kit by a normal edge",
            &[
                ("atomos-aosh", SHELL, "bin", None),
                ("atomos-testkit", ATOMOS, "lib", None),
            ],
            &[("atomos-aosh", "atomos-testkit", None)],
            &["atomos-aosh", "atomos-testkit"],
            &[
                "case: atomos-aosh depends on atomos-testkit as more than a development dependency, across the atomos Shell's licence boundary: the Shell's tests take atomos's test parts by a development edge alone, which links them into its tests, benchmarks and examples alone, none of which an image ships, and a test binary is conveyed to nobody; declare atomos-testkit under [dev-dependencies] alone (D-20261223-0532, D-20261230-0340)",
            ],
            &[],
        ),
        (
            "the Shell's build script depending on atomos's test harness",
            &[
                ("atomos-aosh", SHELL, "bin", None),
                ("atomos-test-harness", ATOMOS, "lib", None),
            ],
            &[("atomos-aosh", "atomos-test-harness", Some("build"))],
            &["atomos-aosh", "atomos-test-harness"],
            &[
                "case: atomos-aosh depends on atomos-test-harness as more than a development dependency, across the atomos Shell's licence boundary: the Shell's tests take atomos's test parts by a development edge alone, which links them into its tests, benchmarks and examples alone, none of which an image ships, and a test binary is conveyed to nobody; declare atomos-test-harness under [dev-dependencies] alone (D-20261223-0532, D-20261230-0340)",
            ],
            &[],
        ),
        (
            "the Shell depending on atomos's test kit as a normal and a development dependency at once",
            &[
                ("atomos-aosh", SHELL, "bin", None),
                ("atomos-testkit", ATOMOS, "lib", None),
            ],
            &[
                ("atomos-aosh", "atomos-testkit", Some("dev")),
                ("atomos-aosh", "atomos-testkit", None),
            ],
            &["atomos-aosh", "atomos-testkit"],
            &[
                "case: atomos-aosh depends on atomos-testkit as more than a development dependency, across the atomos Shell's licence boundary: the Shell's tests take atomos's test parts by a development edge alone, which links them into its tests, benchmarks and examples alone, none of which an image ships, and a test binary is conveyed to nobody; declare atomos-testkit under [dev-dependencies] alone (D-20261223-0532, D-20261230-0340)",
            ],
            &[],
        ),
        (
            "the Shell's tests on a crate of atomos's that is no test part",
            &[
                ("atomos-aosh-part", SHELL, "lib", None),
                ("kit", ATOMOS, "lib", None),
            ],
            &[("atomos-aosh-part", "kit", Some("dev"))],
            &["atomos-aosh-part", "kit"],
            &[
                "case: atomos-aosh-part depends on kit, across the atomos Shell's licence boundary: no crate of atomos links one of the Shell's, and the Shell of atomos's only its shared parts, offered under MIT OR Apache-2.0, and, for its tests, atomos's test parts, atomos-test-harness and atomos-testkit, as development dependencies alone; share what else both need as data or across a process (D-20261223-0532, D-20261230-0011-4, D-20261230-0340)",
            ],
            &[],
        ),
        (
            "a crate of atomos's depending on a crate of the Shell's under a shared part's licence",
            &[
                ("tool", ATOMOS, "bin", None),
                ("atomos-aosh-part", SHARED, "lib", None),
            ],
            &[("tool", "atomos-aosh-part", None)],
            &["tool", "atomos-aosh-part"],
            &[
                "case: atomos-aosh-part is licensed \"MIT OR Apache-2.0\": a crate of the atomos Shell is GPL-2.0-only, fish's licence, which the Shell keeps (D-20261223-0532), or, for code it adopts, that code's licence where it is weak copyleft the GPL, version 2, takes in: one of LGPL-2.0-only, LGPL-2.0-or-later, LGPL-2.1-only, LGPL-2.1-or-later, MPL-2.0 (the coordinator's ruling of 2026-12-31)",
                "case: tool depends on atomos-aosh-part, across the atomos Shell's licence boundary: no crate of atomos links one of the Shell's, and the Shell of atomos's only its shared parts, offered under MIT OR Apache-2.0, and, for its tests, atomos's test parts, atomos-test-harness and atomos-testkit, as development dependencies alone; share what else both need as data or across a process (D-20261223-0532, D-20261230-0011-4, D-20261230-0340)",
            ],
            &[],
        ),
        (
            "the Shell linking a shared part of atomos's, MIT beside Apache-2.0",
            &[
                ("atomos-aosh", SHELL, "bin", None),
                ("part", SHARED, "lib", None),
            ],
            &[("atomos-aosh", "part", None)],
            &["atomos-aosh", "part"],
            &[],
            &[],
        ),
    ];

    /// The partition of the licences a crate of the atomos Shell may be
    /// under, each crate attributed and its origin declaring an upstream
    /// under its own licence: fish's, the licence of code it adopts, and
    /// every other kind of licence (REQ-DEP-298).
    const SHELL_CASES: &[Case<'static>] = &[
        (
            "a crate of the Shell under MIT, a permissive licence, neither fish's nor weak copyleft",
            &[("atomos-aosh-part", "MIT", "lib", None)],
            &[],
            &["atomos-aosh-part"],
            &[
                "case: atomos-aosh-part is licensed \"MIT\": a crate of the atomos Shell is GPL-2.0-only, fish's licence, which the Shell keeps (D-20261223-0532), or, for code it adopts, that code's licence where it is weak copyleft the GPL, version 2, takes in: one of LGPL-2.0-only, LGPL-2.0-or-later, LGPL-2.1-only, LGPL-2.1-or-later, MPL-2.0 (the coordinator's ruling of 2026-12-31)",
            ],
            &[],
        ),
        (
            "a crate of the Shell under Apache-2.0, which the GPL, version 2, does not take in",
            &[("atomos-aosh-part", "Apache-2.0", "lib", None)],
            &[],
            &["atomos-aosh-part"],
            &[
                "case: atomos-aosh-part is licensed \"Apache-2.0\": a crate of the atomos Shell is GPL-2.0-only, fish's licence, which the Shell keeps (D-20261223-0532), or, for code it adopts, that code's licence where it is weak copyleft the GPL, version 2, takes in: one of LGPL-2.0-only, LGPL-2.0-or-later, LGPL-2.1-only, LGPL-2.1-or-later, MPL-2.0 (the coordinator's ruling of 2026-12-31)",
            ],
            &[],
        ),
        (
            "a crate of the Shell under the Lesser GPL, version 3, weak copyleft the GPL, version 2, does not take in",
            &[("atomos-aosh-part", "LGPL-3.0-or-later", "lib", None)],
            &[],
            &["atomos-aosh-part"],
            &[
                "case: atomos-aosh-part is licensed \"LGPL-3.0-or-later\": a crate of the atomos Shell is GPL-2.0-only, fish's licence, which the Shell keeps (D-20261223-0532), or, for code it adopts, that code's licence where it is weak copyleft the GPL, version 2, takes in: one of LGPL-2.0-only, LGPL-2.0-or-later, LGPL-2.1-only, LGPL-2.1-or-later, MPL-2.0 (the coordinator's ruling of 2026-12-31)",
            ],
            &[],
        ),
        (
            "a crate of the Shell under GPL-2.0-or-later, strong copyleft, not the Shell's own",
            &[("atomos-aosh-part", "GPL-2.0-or-later", "lib", None)],
            &[],
            &["atomos-aosh-part"],
            &[
                "case: atomos-aosh-part is licensed \"GPL-2.0-or-later\": a crate of the atomos Shell is GPL-2.0-only, fish's licence, which the Shell keeps (D-20261223-0532), or, for code it adopts, that code's licence where it is weak copyleft the GPL, version 2, takes in: one of LGPL-2.0-only, LGPL-2.0-or-later, LGPL-2.1-only, LGPL-2.1-or-later, MPL-2.0 (the coordinator's ruling of 2026-12-31)",
            ],
            &[],
        ),
        (
            "a crate of the Shell under the Library GPL with an alternative, an expression of two",
            &[("atomos-aosh-part", "LGPL-2.0-or-later OR MIT", "lib", None)],
            &[],
            &["atomos-aosh-part"],
            &[
                "case: atomos-aosh-part is licensed \"LGPL-2.0-or-later OR MIT\": a crate of the atomos Shell is GPL-2.0-only, fish's licence, which the Shell keeps (D-20261223-0532), or, for code it adopts, that code's licence where it is weak copyleft the GPL, version 2, takes in: one of LGPL-2.0-only, LGPL-2.0-or-later, LGPL-2.1-only, LGPL-2.1-or-later, MPL-2.0 (the coordinator's ruling of 2026-12-31)",
            ],
            &[],
        ),
        (
            "a crate of the Shell under the Library GPL written in another case than the table's",
            &[("atomos-aosh-part", "lgpl-2.0-or-later", "lib", None)],
            &[],
            &["atomos-aosh-part"],
            &[
                "case: atomos-aosh-part is licensed \"lgpl-2.0-or-later\": a crate of the atomos Shell is GPL-2.0-only, fish's licence, which the Shell keeps (D-20261223-0532), or, for code it adopts, that code's licence where it is weak copyleft the GPL, version 2, takes in: one of LGPL-2.0-only, LGPL-2.0-or-later, LGPL-2.1-only, LGPL-2.1-or-later, MPL-2.0 (the coordinator's ruling of 2026-12-31)",
            ],
            &[],
        ),
        (
            "the Shell: a crate of it under the Library GPL of GNU's code it adopts, linked by its program, which stays GPL-2.0-only",
            &[
                ("atomos-aosh", SHELL, "bin", None),
                ("atomos-aosh-options", "LGPL-2.0-or-later", "lib", None),
                ("atomos-aosh-lesser", "LGPL-2.1-only", "lib", None),
            ],
            &[
                ("atomos-aosh", "atomos-aosh-options", None),
                ("atomos-aosh", "atomos-aosh-lesser", None),
            ],
            &["atomos-aosh", "atomos-aosh-options", "atomos-aosh-lesser"],
            &[],
            &[],
        ),
    ];

    /// What lies beside `members`' manifests where each adopts code under
    /// its own licence: its `ATTRIBUTION.md`, and an upstream `up` its
    /// origin declares under the licence it is under.
    fn adopting(packages: &[Of<'_>], members: &[&str]) -> Beside {
        let mut beside = attributed(members);
        for (name, licence, ..) in packages.iter().filter(|(name, ..)| members.contains(name)) {
            beside.upstreams.insert(
                format!("/{name}/Cargo.toml"),
                vec![("up".to_owned(), (*licence).to_owned())],
            );
        }
        beside
    }

    /// Verifies: REQ-DEP-298. Technique: partition. Oracle: reference (the
    /// Free Software Foundation's list of GPL-compatible licences: the GPL,
    /// version 2, takes in the Library GPL, version 2, and the Lesser GPL,
    /// version 2.1, by their section 3, and MPL-2.0 by its secondary
    /// licences, and not Apache-2.0 nor the Lesser GPL, version 3) and
    /// specification (D-20261223-0532: the Shell is GPL-2.0-only, fish's
    /// licence; the coordinator's ruling of 2026-12-31: a crate of it keeps
    /// the weak copyleft licence of code it adopts, stated alone).
    /// A crate of the Shell's is fish's licence or that of code it adopts,
    /// and any other licence on it is found.
    #[test]
    fn a_crate_of_the_shell_is_under_fish_s_licence_or_that_of_code_it_adopts() {
        for (what, packages, edges, members, findings, linking) in SHELL_CASES {
            let metadata = graph(packages, edges, members);
            let held = held(
                &[("case", &metadata)],
                &policy(),
                &adopting(packages, members),
            );
            assert_eq!(held.found, *findings, "{what}");
            let conveyed: Vec<(&str, &str)> = held
                .linking
                .iter()
                .map(|computed| (computed.program.as_str(), computed.conveyed.as_str()))
                .collect();
            assert_eq!(conveyed, *linking, "{what}");
        }
    }

    #[test]
    fn each_class_of_licence_is_taken_or_refused_as_section_11_says() {
        // Requirement: REQ-DEP-24 and REQ-CI-529 -- any open licence is
        // taken, a program's licence follows what it links, and two that
        // cannot be joined are refused by name with the way out
        // (D-20261223-0809-6, D-20261224-1329-2). Technique: equivalence
        // partitions, a case for each class -- permissive, bzip2's, weak
        // and strong copyleft, no source, incompatible -- and each way a
        // program meets the GPL. Oracle: the findings and licences written
        // by hand.
        for (what, packages, edges, members, findings, linking) in CASES {
            let held = over(packages, edges, members);
            assert_eq!(held.found, *findings, "{what}");
            let conveyed: Vec<(&str, &str)> = held
                .linking
                .iter()
                .map(|computed| (computed.program.as_str(), computed.conveyed.as_str()))
                .collect();
            assert_eq!(conveyed, *linking, "{what}");
        }
    }

    #[test]
    fn a_program_conveyed_under_the_gpl_names_what_makes_it_so() {
        // Requirement: the report shows which programs change their
        // licence, and by what, and which link weak copyleft (REQ-DEP-24).
        // Technique: one example. Oracle: the computed licence and the
        // report's words written by hand.
        let held = over(
            &[
                ("tool", ATOMOS, "bin", Some("GPL-3.0-or-later")),
                ("kit", ATOMOS, "lib", None),
                ("gpl", "GPL-3.0-or-later", "lib", None),
                ("lgpl", "LGPL-3.0-only", "lib", None),
            ],
            &[
                ("tool", "kit", None),
                ("kit", "gpl", None),
                ("kit", "lgpl", None),
            ],
            &["tool", "kit"],
        );
        assert_eq!(held.found, Vec::<String>::new());
        let computed = Computed {
            program: "tool".to_owned(),
            own: ATOMOS.to_owned(),
            conveyed: "GPL-3.0-or-later".to_owned(),
            copyleft: BTreeMap::from([
                ("gpl".to_owned(), "GPL-3.0-or-later".to_owned()),
                ("lgpl".to_owned(), "LGPL-3.0-only".to_owned()),
            ]),
        };
        assert_eq!(held.linking, std::slice::from_ref(&computed));
        assert!(computed.is_changed());
        assert_eq!(
            computed.said(),
            "tool conveyed under GPL-3.0-or-later, not Apache-2.0, by gpl (GPL-3.0-or-later), lgpl (LGPL-3.0-only)"
        );
    }

    #[test]
    fn a_package_that_states_no_expression_is_read_as_deny_toml_clarifies_it() {
        // Requirement: a crate whose manifest names only its licence files
        // is computed over by the expression deny.toml's
        // [[licenses.clarify]] states (REQ-DEP-24). Technique: one example,
        // weak copyleft, whose source the offer carries. Oracle: the
        // report's words written by hand.
        let mut clarified = policy();
        clarified
            .clarified
            .insert("bare".to_owned(), "LGPL-3.0-only".to_owned());
        let held = under(
            &clarified,
            &[("tool", ATOMOS, "bin", None), ("bare", "", "lib", None)],
            &[("tool", "bare", None)],
            &["tool"],
        );
        assert_eq!(held.found, Vec::<String>::new());
        let said: Vec<String> = held.linking.iter().map(Computed::said).collect();
        assert_eq!(
            said,
            [
                "tool under its crate's Apache-2.0, the source of bare (LGPL-3.0-only) offered with it"
            ]
        );
    }

    #[test]
    fn a_gpl_member_without_its_attribution_is_said() {
        // Requirement: a port says where it comes from (decision 0103).
        // Technique: one breaker. Oracle: the finding written by hand.
        let metadata = graph(&[("app", DESKTOP, "lib", None)], &[], &["app"]);
        let held = held(&[("case", &metadata)], &policy(), &Beside::default());
        assert_eq!(
            held.found,
            [
                "case: app is licensed GPL-3.0-or-later and has no ATTRIBUTION.md beside its manifest naming what it ports (decision 0103)"
            ]
        );
    }

    /// Verifies: REQ-CI-529. Technique: partition. Oracle: specification
    /// (CONTRIBUTING section 11 and decision 0415: a crate adopted from code
    /// under MPL-2.0 keeps it, and says what it adopts).
    /// A member under MPL-2.0 is admitted with its attribution, and said
    /// without it.
    #[test]
    fn an_mpl_member_is_admitted_with_its_attribution_and_said_without_it() {
        let metadata = graph(&[("query", ADOPTED, "lib", None)], &[], &["query"]);
        assert_eq!(
            held(&[("case", &metadata)], &policy(), &attributed(&["query"])).found,
            Vec::<String>::new()
        );
        assert_eq!(
            held(&[("case", &metadata)], &policy(), &Beside::default()).found,
            [
                "case: query is licensed MPL-2.0 and has no ATTRIBUTION.md beside its manifest naming what it adopts (decision 0415)"
            ]
        );
    }

    /// Verifies: REQ-DEP-286. Technique: partition -- an upstream offering
    /// MIT among others, MIT alone, a permissive licence that is not MIT,
    /// MIT only beside another licence, an expression that cannot be read;
    /// and the part with and without its attribution. Oracle: specification
    /// (D-20261230-0011-3: rustix's terms allow MIT, any other origin is
    /// the coordinator's to judge).
    /// A shared part's origin offers MIT, and its attribution lies beside
    /// it.
    #[test]
    fn a_shared_part_s_origin_offers_mit_and_its_attribution_says_so() {
        let metadata = graph(&[("part", SHARED, "lib", None)], &[], &["part"]);
        let with = |upstreams: &[(&str, &str)]| {
            let mut beside = attributed(&["part"]);
            beside.upstreams.insert(
                "/part/Cargo.toml".to_owned(),
                upstreams
                    .iter()
                    .map(|(name, licence)| ((*name).to_owned(), (*licence).to_owned()))
                    .collect(),
            );
            held(&[("case", &metadata)], &policy(), &beside).found
        };
        assert_eq!(
            with(&[
                (
                    "rustix",
                    "Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT"
                ),
                ("calloop", "MIT"),
            ]),
            Vec::<String>::new()
        );
        let refused = |upstream: &str, licence: &str| {
            format!(
                "case: part, a shared part offered under MIT OR Apache-2.0, holds code of {upstream}, licensed {licence:?}, which does not offer MIT: an origin whose terms do not offer it is the coordinator's to judge before the part is offered, and until then the part stays Apache-2.0 (D-20261230-0011-3)"
            )
        };
        assert_eq!(
            with(&[
                ("bsd", "BSD-3-Clause"),
                ("both", "MIT AND Apache-2.0"),
                ("unread", "MIT OR"),
            ]),
            [
                refused("bsd", "BSD-3-Clause"),
                refused("both", "MIT AND Apache-2.0"),
                refused("unread", "MIT OR"),
            ]
        );
        assert_eq!(
            held(&[("case", &metadata)], &policy(), &Beside::default()).found,
            [
                "case: part is licensed MIT OR Apache-2.0 and has no ATTRIBUTION.md beside its manifest saying its every file's origin, read before the offer under MIT, and the notices that travel with it (D-20261230-0011-3)"
            ]
        );
        assert_eq!(
            members_under(&[("case", &metadata)], SHARED),
            ["part".to_owned()]
        );
        assert_eq!(
            members_under(&[("case", &metadata)], DESKTOP),
            Vec::<String>::new()
        );
    }

    /// Verifies: REQ-DEP-286. Technique: the table's column against its
    /// oracle, and partition of expressions. Oracle: reference (the Free
    /// Software Foundation's list of licences compatible with the GPL,
    /// version 2; MPL-2.0's secondary licences; Apache-2.0's patent terms,
    /// which version 2 does not take, and the LLVM exception, which sets
    /// them aside only where a court finds a conflict, left out as unclear).
    /// The licences a shared part may carry are the permissive ones the
    /// GPL, version 2, takes in.
    #[test]
    fn a_shared_part_carries_only_permissive_licences_the_gpl_version_2_takes_in() {
        let gpl2: Vec<&str> = LICENCES
            .iter()
            .filter(|licence| licence.joins_gpl2)
            .map(|licence| licence.id)
            .collect();
        assert_eq!(
            gpl2,
            [
                "0BSD",
                "BSD-2-Clause",
                "BSD-3-Clause",
                "BSL-1.0",
                "bzip2-1.0.6",
                "CC0-1.0",
                "ISC",
                "MIT",
                "MIT-0",
                "NCSA",
                "Unicode-3.0",
                "Unicode-DFS-2016",
                "Unlicense",
                "Zlib",
                "LGPL-2.0-only",
                "LGPL-2.0-or-later",
                "LGPL-2.1-only",
                "LGPL-2.1-or-later",
                "MPL-2.0",
                "GPL-2.0-or-later",
                "GPL-2.0-only",
            ]
        );
        let read = |expression: &str| alternatives(expression).expect("an expression");
        for (expression, carried) in [
            ("MIT OR Apache-2.0", true),
            ("Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT", true),
            ("Apache-2.0 WITH LLVM-exception", false),
            ("(MIT OR Apache-2.0) AND Unicode-3.0", true),
            ("Apache-2.0", false),
            ("Apache-2.0 AND MIT", false),
            ("CC-BY-4.0", false),
            ("MPL-2.0", false),
            ("GPL-2.0-only", false),
            ("SSPL-1.0 OR Zlib", true),
            ("SSPL-1.0", false),
        ] {
            assert_eq!(sharable(&read(expression)), carried, "{expression}");
        }
    }

    #[test]
    fn deny_toml_lists_exactly_the_licences_a_program_can_carry() {
        // Requirement: deny.toml's list is the table's, and excepts no
        // crate (REQ-CI-529). Technique: one breaker of each kind and the
        // list as the table says it. Oracle: the findings written by hand.
        assert_eq!(policy().departures(), Vec::<String>::new());
        let mut broken = policy();
        broken.allowed.remove("MPL-2.0");
        broken.allowed.insert("GPL-2.0-only".to_owned());
        broken.allowed.insert("SSPL-1.0".to_owned());
        broken
            .exceptions
            .insert("mdbook-core".to_owned(), set(&["MPL-2.0"]));
        // The Shell's crates are excepted for their licence alone, by name.
        broken
            .exceptions
            .insert("atomos-aosh-part".to_owned(), set(&[SHELL]));
        broken
            .exceptions
            .insert("atomos-aosh".to_owned(), set(&[SHELL, "MPL-2.0"]));
        broken
            .exceptions
            .insert("aosh-like".to_owned(), set(&[SHELL]));
        assert_eq!(
            broken.departures(),
            [
                "deny.toml's [licenses] does not list MPL-2.0, an open licence, weak copyleft: list it (D-20261223-0809-6)",
                "deny.toml's [licenses] lists GPL-2.0-only, which no program of atomos's can carry: Apache-2.0 and the GPL, version 3, are each joined with it by none (D-20261224-1329-2)",
                "deny.toml's [licenses] lists SSPL-1.0, which the licence table does not class: class it in atomos-ci's deps::licences, or take it off (D-20261223-0809-6)",
                "deny.toml's [licenses] excepts aosh-like from its list: the list is the whole policy, every open licence on it, but for the atomos Shell's crates, each for GPL-2.0-only alone (D-20261223-0532); take the exception out (D-20261223-0809-6)",
                "deny.toml's [licenses] excepts atomos-aosh from its list: the list is the whole policy, every open licence on it, but for the atomos Shell's crates, each for GPL-2.0-only alone (D-20261223-0532); take the exception out (D-20261223-0809-6)",
                "deny.toml's [licenses] excepts mdbook-core from its list: the list is the whole policy, every open licence on it, but for the atomos Shell's crates, each for GPL-2.0-only alone (D-20261223-0532); take the exception out (D-20261223-0809-6)",
            ]
        );
        // The departures come first among the rule's findings.
        let metadata = graph(&[("tool", "MIT", "bin", None)], &[], &["tool"]);
        let found = held(&[("case", &metadata)], &broken, &Beside::default()).found;
        let mut wanted = broken.departures();
        wanted.push(
            "case: tool is licensed \"MIT\", none of Apache-2.0, GPL-3.0-or-later, Apache-2.0 AND GPL-3.0-or-later, MPL-2.0, MIT OR Apache-2.0: what atomos writes is Apache-2.0, a port of GNOME GPL-3.0-or-later, an adoption of code under MPL-2.0, a shared part a program under another licence links MIT OR Apache-2.0 (CONTRIBUTING section 11, decisions 0103 and 0415, D-20261230-0011-4)"
                .to_owned(),
        );
        assert_eq!(found, wanted);
    }

    #[test]
    fn the_shell_is_named_and_joins_only_what_gpl_2_0_only_takes_in() {
        // Requirement: GPL-2.0-only is admitted for the atomos Shell's
        // crates by name alone, and a program of the Shell links only what
        // its licence takes in (the coordinator's ruling of 2026-12-29, 3;
        // D-20261223-0532). Technique: boundary values of the name, and the
        // joining list's invariants. Oracle: the names written by hand, the
        // licence table's classes and the FSF's list as the docs say it.
        for (name, shell) in [
            ("atomos-aosh", true),
            ("atomos-aosh-sys", true),
            ("atomos-aosh-pcre2", true),
            ("atomos-aoshx", false),
            ("aosh", false),
            ("atomos-ash", false),
            ("atomos-output", false),
        ] {
            assert_eq!(is_shell(name), shell, "{name}");
        }
        assert!(!joins_shell(ATOMOS));
        assert!(!joins_shell("Apache-2.0 WITH LLVM-exception"));
        assert!(!joins_shell("CC-BY-4.0"));
        assert!(joins_shell(SHELL));
        assert!(joins_shell("MIT"));
        // Every licence it takes is one the table classes; the Shell's own
        // is the one incompatible with atomos's that it takes.
        for licence in LICENCES.iter().filter(|licence| joins_shell(licence.id)) {
            assert!(
                licence.class != Class::Incompatible || licence.id == SHELL,
                "{}",
                licence.id
            );
        }
    }

    /// Verifies: REQ-DEP-298, REQ-CI-529. Technique: partition. Oracle:
    /// specification (the coordinator's ruling of 2026-12-31 under
    /// D-20261223-0532: a library of the Shell's is GPL-2.0-only, or under
    /// the licence of code it adopts where that is weak copyleft the GPL,
    /// version 2, takes in, attributed, its upstream declared under that
    /// licence) and reference (the Free Software
    /// Foundation's list of GPL-compatible licences: the Library GPL,
    /// version 2, compatible with the GPL by its section 3).
    /// A library of the Shell's keeps the Library GPL of GNU's code it
    /// adopts, attributed, its origin declaring that code's upstream under
    /// it, and the Shell's program stays GPL-2.0-only; without its
    /// attribution, without such an upstream, or as a program it is found.
    #[test]
    fn a_crate_of_the_shell_keeps_the_library_gpl_of_code_it_adopts() {
        for id in ["LGPL-2.0-only", "LGPL-2.0-or-later"] {
            let licence =
                classed(id).map(|licence| (licence.class, licence.joins_gpl, licence.joins_gpl2));
            assert_eq!(licence, Some((Class::Weak, true, true)), "{id}");
        }
        let adoptable: Vec<&str> = LICENCES
            .iter()
            .map(|licence| licence.id)
            .filter(|id| adoptable_by_shell(id))
            .collect();
        assert_eq!(
            adoptable,
            [
                "LGPL-2.0-only",
                "LGPL-2.0-or-later",
                "LGPL-2.1-only",
                "LGPL-2.1-or-later",
                "MPL-2.0",
            ]
        );
        assert!(!adoptable_by_shell(SHELL));
        let packages: &[Of<'_>] = &[
            ("atomos-aosh", SHELL, "bin", None),
            ("atomos-aosh-options", "LGPL-2.0-or-later", "lib", None),
            ("atomos-aosh-tree", ADOPTED, "lib", None),
            ("query", ADOPTED, "lib", None),
        ];
        let edges: &[To<'_>] = &[
            ("atomos-aosh", "atomos-aosh-options", None),
            ("atomos-aosh", "atomos-aosh-tree", None),
        ];
        let every = [
            "atomos-aosh",
            "atomos-aosh-options",
            "atomos-aosh-tree",
            "query",
        ];
        let metadata = graph(packages, edges, &every);
        let workspaces = [("case", &metadata)];
        let adopted = adopting(packages, &every);
        assert_eq!(held(&workspaces, &policy(), &adopted), Held::default());
        assert_eq!(members_under(&workspaces, SHELL), ["atomos-aosh"]);
        assert_eq!(
            adopted_by_shell(&workspaces),
            [
                ("LGPL-2.0-or-later", vec!["atomos-aosh-options".to_owned()]),
                ("MPL-2.0", vec!["atomos-aosh-tree".to_owned()]),
            ]
        );
        // The upstream's licence in cargo's old form is the same licence.
        let mut old_form = adopted.clone();
        old_form.upstreams.insert(
            "/atomos-aosh-options/Cargo.toml".to_owned(),
            vec![("getopt".to_owned(), "LGPL-2.0+".to_owned())],
        );
        assert_eq!(held(&workspaces, &policy(), &old_form), Held::default());
        // Breakers: without its attribution; with no upstream; with only
        // an upstream under another licence -- fish's own code relicensed.
        let mut unattributed = adopted.clone();
        unattributed
            .attributed
            .remove("/atomos-aosh-options/Cargo.toml");
        let mut undeclared = adopted.clone();
        undeclared
            .upstreams
            .remove("/atomos-aosh-options/Cargo.toml");
        let mut fish_s = adopted.clone();
        fish_s.upstreams.insert(
            "/atomos-aosh-options/Cargo.toml".to_owned(),
            vec![
                ("fish".to_owned(), SHELL.to_owned()),
                ("either".to_owned(), "LGPL-2.0-or-later OR MIT".to_owned()),
            ],
        );
        let unread = "case: atomos-aosh-options is licensed LGPL-2.0-or-later, a crate of the atomos Shell under the licence of code it adopts, and its origin declares no upstream under LGPL-2.0-or-later: declare the upstream whose code it adopts, with that licence, in its [package.metadata.atomos.origin] (C-ORIGIN-1), or license it GPL-2.0-only (D-20261223-0532, the coordinator's ruling of 2026-12-31)";
        for (beside, finding) in [
            (
                unattributed,
                "case: atomos-aosh-options is licensed LGPL-2.0-or-later, a crate of the atomos Shell under the licence of code it adopts, and has no ATTRIBUTION.md beside its manifest naming what it adopts (D-20261223-0532, the coordinator's ruling of 2026-12-31)",
            ),
            (undeclared, unread),
            (fish_s, unread),
        ] {
            assert_eq!(held(&workspaces, &policy(), &beside).found, [finding]);
        }
        // Breaker: the program's own crate under the adopted licence.
        let program: &[Of<'_>] = &[("atomos-aosh", "LGPL-2.0-or-later", "bin", None)];
        let shell = graph(program, &[], &["atomos-aosh"]);
        assert_eq!(
            held(
                &[("case", &shell)],
                &policy(),
                &adopting(program, &["atomos-aosh"])
            )
            .found,
            [
                "case: atomos-aosh is licensed LGPL-2.0-or-later, a crate of the atomos Shell under the licence of code it adopts, and builds a program: only a library of the Shell's keeps the licence of code it adopts, a program's crate is GPL-2.0-only (D-20261223-0532, the coordinator's ruling of 2026-12-31)"
            ]
        );
        // A crate of the Shell's under fish's own licence needs none.
        let fish = graph(
            &[("atomos-aosh", SHELL, "bin", None)],
            &[],
            &["atomos-aosh"],
        );
        assert_eq!(
            held(&[("case", &fish)], &policy(), &Beside::default()),
            Held::default()
        );
        assert_eq!(
            adopted_by_shell(&[("case", &fish)]),
            Vec::<(&str, Vec<String>)>::new()
        );
    }

    #[test]
    fn deny_toml_s_policy_is_read() {
        let config: toml::Table = "[licenses]\nallow = [\"MIT\", 1]\nexceptions = [{ crate = \"a\", allow = [\"MPL-2.0\"] }, { allow = [] }]\nclarify = [{ crate = \"b\", expression = \"MIT\" }, { crate = \"c\" }]\n"
            .parse()
            .expect("TOML");
        let policy = Policy::of(&config);
        assert_eq!(policy.allowed, set(&["MIT"]));
        assert_eq!(
            policy.exceptions,
            BTreeMap::from([
                ("a".to_owned(), set(&["MPL-2.0"])),
                ("an entry that names no crate".to_owned(), set(&[])),
            ])
        );
        assert_eq!(
            policy.clarified,
            BTreeMap::from([("b".to_owned(), "MIT".to_owned())])
        );
        assert_eq!(Policy::of(&toml::Table::new()), Policy::default());
    }

    #[test]
    fn the_table_classes_each_licence_once_in_its_order() {
        // Requirement: one class for each identifier, and the list
        // deny.toml holds is every class a program can carry. Technique:
        // the table's invariants. Oracle: the classes' order, and the
        // identifiers sorted as the table writes them.
        let ids: Vec<&str> = LICENCES.iter().map(|licence| licence.id).collect();
        let unique: BTreeSet<&str> = ids.iter().copied().collect();
        assert_eq!(unique.len(), ids.len());
        for pair in LICENCES.windows(2) {
            assert!(
                (pair[0].class, pair[0].id.to_lowercase())
                    < (pair[1].class, pair[1].id.to_lowercase()),
                "{} before {}",
                pair[0].id,
                pair[1].id
            );
        }
        assert_eq!(listed().count(), LICENCES.len() - 2);
        assert_eq!(
            classed("gpl-2.0-ONLY").map(|licence| licence.class),
            Some(Class::Incompatible)
        );
        assert_eq!(
            classed("bzip2-1.0.6").map(|licence| licence.class),
            Some(Class::Permissive)
        );
        assert!(classed("SSPL-1.0").is_none());
        let words = [
            Class::Permissive,
            Class::Weak,
            Class::Strong,
            Class::Incompatible,
        ]
        .map(Class::word);
        assert_eq!(
            words,
            [
                "permissive",
                "weak copyleft",
                "strong copyleft",
                "incompatible"
            ]
        );
    }

    #[test]
    fn the_gpl_a_program_is_conveyed_under_joins_its_parts() {
        // Requirement: the licence that follows from what a program links
        // (D-20261224-1329-2). Technique: decision table over Affero and
        // "only". Oracle: the GPL family's rules of combination.
        for (strong, under) in [
            (&["GPL-2.0-or-later"][..], "GPL-3.0-or-later"),
            (&["GPL-3.0-or-later", "GPL-3.0-only"], "GPL-3.0-only"),
            (
                &["AGPL-3.0-or-later", "GPL-3.0-or-later"],
                "AGPL-3.0-or-later",
            ),
            (&["AGPL-3.0-or-later", "GPL-3.0-only"], "AGPL-3.0-only"),
            (&["CC-BY-SA-4.0", "GPL-2.0-or-later"], "GPL-3.0-only"),
        ] {
            assert_eq!(conveyed(&set(strong)), under, "{strong:?}");
        }
    }

    /// Verifies: REQ-DEP-24. Technique: partition (an identifier the table
    /// classes, in another case, a deprecated GNU form, and one it does not
    /// class). Oracle: specification -- the table's spelling, what it does
    /// not class as written; the expression read by the one reader,
    /// `atomos_conformance::spdx`, whose own tests hold its syntax.
    #[test]
    fn an_identifier_the_table_classes_is_spelled_as_the_table_writes_it() {
        // An identifier the table classes is read as the table writes it,
        // whatever its case; one it does not is passed on as written.
        assert_eq!(
            alternatives(
                "agpl-3.0-or-later OR gpl-2.0 OR mit OR apache-2.0 WITH llvm-exception OR lgpl-2.1+ OR LicenseRef-x"
            ),
            Ok([
                "AGPL-3.0-or-later",
                "GPL-2.0-only",
                "MIT",
                "Apache-2.0 WITH LLVM-exception",
                "LGPL-2.1-or-later",
                "LicenseRef-x",
            ]
            .iter()
            .map(|id| set(&[id]))
            .collect())
        );
    }

    #[test]
    fn the_alternative_of_the_least_reach_is_taken() {
        // Requirement: a program takes the alternative that asks the least
        // of it, and under the GPL one that joins it. Technique: decision
        // table. Oracle: the classes' order.
        let read = |text: &str| alternatives(text).expect("an expression");
        assert_eq!(
            chosen(&read("GPL-3.0-only OR LGPL-3.0-only OR MIT"), false),
            Some(&set(&["MIT"]))
        );
        assert_eq!(
            chosen(&read("(MIT AND ISC) OR Zlib"), false),
            Some(&set(&["Zlib"]))
        );
        assert_eq!(
            chosen(&read("EPL-2.0 OR GPL-2.0-or-later"), false),
            Some(&set(&["EPL-2.0"]))
        );
        assert_eq!(
            chosen(&read("EPL-2.0 OR GPL-2.0-or-later"), true),
            Some(&set(&["GPL-2.0-or-later"]))
        );
        // Of strong copyleft alternatives, the one whose GPL asks the
        // least: the GPL before the Affero GPL, -or-later before -only.
        assert_eq!(
            chosen(&read("AGPL-3.0-only OR GPL-3.0-or-later"), false),
            Some(&set(&["GPL-3.0-or-later"]))
        );
        assert_eq!(
            chosen(&read("GPL-3.0-only OR GPL-2.0-or-later"), true),
            Some(&set(&["GPL-2.0-or-later"]))
        );
        assert_eq!(
            chosen(&read("AGPL-3.0-only OR AGPL-3.0-or-later"), false),
            Some(&set(&["AGPL-3.0-or-later"]))
        );
        assert_eq!(chosen(&read("GPL-2.0-only OR SSPL-1.0"), false), None);
        assert_eq!(chosen(&read("CDDL-1.0"), true), None);
    }

    /// Licence identifiers for the properties: the first two permissive.
    const NAMES: [&str; 4] = ["MIT", "Apache-2.0", "GPL-2.0-only", "SSPL-1.0"];

    /// An expression over [`NAMES`], and whether a program can take it.
    fn expression() -> impl Strategy<Value = (String, bool)> {
        let leaf = (0..NAMES.len()).prop_map(|index| (NAMES[index].to_owned(), index < 2));
        leaf.prop_recursive(4, 16, 2, |inner| {
            prop_oneof![
                (inner.clone(), inner.clone())
                    .prop_map(|((a, x), (b, y))| (format!("({a} AND {b})"), x && y)),
                (inner.clone(), inner)
                    .prop_map(|((a, x), (b, y))| (format!("({a} OR {b})"), x || y)),
            ]
        })
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn an_expression_is_taken_as_its_boolean_reading(case in expression()) {
            // Oracle: the expression's Boolean value over the licences a
            // program can carry, computed as it was built.
            let (text, truth) = case;
            match alternatives(&text) {
                // Wider than a crate's licence: refused, as it says.
                Err(Unread::Many(said)) => prop_assert_eq!(said, text),
                read => {
                    let read = read.expect("an expression");
                    prop_assert_eq!(chosen(&read, false).is_some(), truth);
                }
            }
        }
    }
}
