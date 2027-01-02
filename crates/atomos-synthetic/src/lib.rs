// SPDX-License-Identifier: Apache-2.0

//! The synthetic heavy user project (decision 0279 section 4, STD-PERF-03):
//! a project as large as a heavy user's, of a size said by one number, its
//! scale, so that what atomos spends on it is measured as the project grows
//! -- the steps it plans, the processor time it takes -- and the exponent
//! of that growth is held as a row of the table of budgets
//! (`ci/budgets.tsv`). A leaf on the checksums' leaf alone, so that the
//! CI's bench writes it (`cargo xtask build synthetic`) and atomos's own
//! tests plan it.
//!
//! [`project`] is a pure function of the scale: no random generator, no
//! clock, no file read, so that the same scale is the same tree on every
//! machine, and its golden test holds the tree's fingerprint. Each unit of
//! scale is sixteen machines in four kinds, [`KINDS`], one of each to a
//! group:
//!
//! - `files`: a file server, its share of the project's files;
//! - `services`: its share of the project's units, each a service of the
//!   operator's;
//! - `desk`: a class of desks, any number of PCs alike;
//! - `runner`: a virtual machine.
//!
//! Each machine ships its share of [`FILES`] files and the first
//! [`COMMANDS`] of every sixteen run a command of their own as a variable
//! -- the opaque commands, whose output atomos cannot know before it runs
//! them. The project raises no finding to acknowledge: an acknowledgement
//! names its finding's digest, which only `atomos validate` gives and no
//! generator copies (roadmap M0.288). What the brief asks besides, the
//! generator writes none of yet (roadmap M0.323): container images, source
//! recipes the size of OpenZFS, base components fetched finished from the
//! central store (record 0300), every module enabled once -- a pool among
//! them, whose machine a hub must pull or a finding acknowledge.
//!
//! Beside it, the schema's reference project grown by [`DESKS`] classes
//! of desks ([`desks_added`]): the second project the bench counts
//! `atomos validate`'s instructions over, so that what a machine more
//! costs is weighed where the reference's seven weigh it a seventh
//! (`cargo xtask budget verify validate-instructions-reference`,
//! archreview-r153 R153-3 (b)), and atomos's own tests validate it.
//!
//! The project at a scale, the same tree each time, and a quantity measured
//! on it judged by its growth:
//!
//! ```
//! use atomos_synthetic::{Growth, MACHINES, fingerprint, growth, project};
//!
//! let tree = project(1);
//! assert!(tree.contains_key("atomos.project.yaml"));
//! let machines = tree.keys().filter(|path| path.ends_with(".atomos.yaml"));
//! assert_eq!(machines.count(), MACHINES);
//! assert_eq!(fingerprint(&project(1)), fingerprint(&tree));
//!
//! // Steps that double as the scale doubles grow as the project does;
//! // steps that quadruple grow faster than a bound of 1 allows.
//! let doubling = [(1.0, 300.0), (2.0, 600.0), (4.0, 1200.0)];
//! assert!(matches!(growth(&doubling, 1.0), Growth::Within(_)));
//! let quadrupling = [(1.0, 300.0), (2.0, 1200.0), (4.0, 4800.0)];
//! assert!(matches!(growth(&quadrupling, 1.0), Growth::Beyond(_)));
//! ```

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::num::NonZeroU32;

use atomos_checksum::fnv;

/// The kinds of machine, a group of each to a unit of scale.
pub const KINDS: [&str; 4] = ["files", "services", "desk", "runner"];

/// The groups of [`KINDS`] to a unit of scale.
pub const GROUPS: usize = 4;

/// The machines of a unit of scale.
pub const MACHINES: usize = GROUPS * KINDS.len();

/// The files a unit of scale ships, shared alike by its machines.
pub const FILES: usize = 2_000;

/// The units a unit of scale runs, shared alike by its `services`
/// machines.
pub const UNITS: usize = 300;

/// The opaque commands a unit of scale runs: the variables of its first
/// machines.
pub const COMMANDS: usize = 10;

/// The largest scale: 1,024 machines.
pub const LARGEST: usize = 64;

/// A machine of the project: its name and its kind.
struct Machine {
    /// Its name, its host name.
    name: String,
    /// One of [`KINDS`].
    kind: &'static str,
    /// Its place among the project's machines, from 0.
    index: usize,
}

/// The project at `scale`, from 1 to [`LARGEST`]: every file of it by its
/// path relative to the project, with its text.
#[must_use]
pub fn project(scale: usize) -> BTreeMap<String, String> {
    let machines: Vec<Machine> = (0..GROUPS * scale)
        .flat_map(|group| {
            KINDS.iter().enumerate().map(move |(at, kind)| Machine {
                name: format!("{kind}-{group:03}"),
                kind,
                index: group * KINDS.len() + at,
            })
        })
        .collect();
    let mut tree = BTreeMap::new();
    tree.insert("atomos.project.yaml".to_owned(), project_file(&machines));
    for machine in &machines {
        let shipped = FILES / MACHINES;
        for each in 0..shipped {
            tree.insert(
                format!("payload/{}/f{each:03}", machine.name),
                format!(
                    "{} {each}: {}\n",
                    machine.name,
                    "payload ".repeat(each % 7 + 1)
                ),
            );
        }
        tree.insert(
            format!("{}.atomos.yaml", machine.name),
            machine_file(machine, shipped),
        );
    }
    tree
}

/// The project's own file.
fn project_file(machines: &[Machine]) -> String {
    let mut text = String::from(
        "# The synthetic heavy user project, written by cargo xtask build synthetic:\n\
         # see crates/atomos-synthetic.\n\
         name: synthetic\n\
         description: A synthetic project, its size measured\n\
         domain: synthetic.example.com\n\
         sites:\n  - name: site\n    timezone: UTC\n    people: 4\n\
         organisation: Synthetic Example\n\
         title: A synthetic heavy user's machines, their size measured\n\
         language: en\n\
         networks:\n  - name: lan\n    internet: outbound\n\
         time:\n  servers: [ptbtime1.ptb.de, ptbtime4.ptb.de, sth1.nts.netnod.se, sth2.nts.netnod.se]\n\
         retention:\n  security_evidence: 90d\n\
         plane: services-000\n\
         machines:\n",
    );
    for machine in machines {
        let instances = if machine.kind == "desk" {
            "many"
        } else {
            "one"
        };
        let _ = write!(
            text,
            "  - name: {}\n    instances: {instances}\n",
            machine.name
        );
    }
    text
}

/// A machine's file: its kind's keys, its files, and its command where it
/// runs one.
fn machine_file(machine: &Machine, shipped: usize) -> String {
    let mut text = String::new();
    let commanded = machine.index % MACHINES < COMMANDS;
    if commanded {
        let _ = write!(
            text,
            "variables:\n  - name: revision\n    command: [/usr/bin/printf, \"%s\", \"{}\"]\n",
            machine.index
        );
    }
    let revision = if commanded { " ${revision}" } else { "" };
    let _ = write!(
        text,
        "description: \"The {} {}{revision}\"\nnetworks:\n  - network: lan\n    socket: pci-0000:00:03.0\n    tagged: false\n",
        machine.kind, machine.name
    );
    text.push_str(kind_keys(machine.kind));
    if machine.kind == "services" {
        text.push_str("services:\n");
        for unit in 0..UNITS / GROUPS {
            let _ = write!(
                text,
                "  - name: unit-{unit:03}\n    command: [/usr/bin/sleep, infinity]\n"
            );
        }
    }
    text.push_str("files:\n");
    for each in 0..shipped {
        let _ = write!(
            text,
            "  - from: ./payload/{name}/f{each:03}\n    to: /opt/synthetic/f{each:03}\n",
            name = machine.name
        );
    }
    text
}

/// What a machine of `kind` says besides its files and units.
fn kind_keys(kind: &str) -> &'static str {
    match kind {
        "desk" => {
            "hardware: [intel_graphics, audio]\npackages: [firefox-esr]\n\
             target: installation\nkeyboard: us\nlocale: C.UTF-8\n\
             sleep: allowed\n"
        }
        "runner" => "target: vm\nkeyboard: us\nlocale: C.UTF-8\nsleep: allowed\n",
        // It runs services, so it never sleeps, which follows and is not
        // written (Q-518).
        "services" => "target: installation\nkeyboard: us\nlocale: C.UTF-8\n",
        _ => "target: installation\nkeyboard: us\nlocale: C.UTF-8\nsleep: allowed\n",
    }
}

/// The tree's fingerprint: FNV-1a of 64 bits, the workspace's one
/// ([`atomos_checksum::fnv`], a leaf on nothing like this crate), over
/// every path and text in order, each ended by a zero byte -- no
/// cryptographic hash, but a golden test's: any change to the tree changes
/// it.
#[must_use]
pub fn fingerprint(tree: &BTreeMap<String, String>) -> u64 {
    tree.iter().fold(fnv::START, |hash, (path, text)| {
        let hash = fnv::hash(&[0], fnv::hash(path.as_bytes(), hash));
        fnv::hash(&[0], fnv::hash(text.as_bytes(), hash))
    })
}

/// The steps the plans `atomos validate --plan` printed hold together: the
/// sum of every machine's `Build steps <n>` line (the command reference, `atomos
/// validate`).
#[must_use]
pub fn steps_planned(printed: &str) -> usize {
    printed
        .lines()
        .filter_map(|line| {
            line.trim_matches(|character: char| {
                character == '\u{2502}' || character.is_whitespace()
            })
            .strip_prefix("Build steps")?
            .split_whitespace()
            .next()?
            .parse::<usize>()
            .ok()
        })
        .sum()
}

/// The exponent of a quantity's growth with the scale: the slope of the
/// least-squares line through the points' logarithms, each a scale and
/// the quantity measured at it; none for fewer than two distinct scales or
/// a point not above nought.
#[must_use]
pub fn exponent(points: &[(f64, f64)]) -> Option<f64> {
    if points
        .iter()
        .any(|&(scale, quantity)| scale <= 0.0 || quantity <= 0.0)
    {
        return None;
    }
    let logs: Vec<(f64, f64)> = points
        .iter()
        .map(|&(scale, quantity)| (scale.ln(), quantity.ln()))
        .collect();
    let count: f64 = logs.iter().map(|_| 1.0).sum();
    let mean_x = logs.iter().map(|point| point.0).sum::<f64>() / count;
    let mean_y = logs.iter().map(|point| point.1).sum::<f64>() / count;
    let spread: f64 = logs.iter().map(|point| (point.0 - mean_x).powi(2)).sum();
    (spread > 0.0).then(|| {
        logs.iter()
            .map(|point| (point.0 - mean_x) * (point.1 - mean_y))
            .sum::<f64>()
            / spread
    })
}

/// How a quantity grew with the scale, judged against a row's bound on
/// its exponent ([`growth`]).
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Growth {
    /// Its exponent, within the bound.
    Within(f64),
    /// Its exponent, beyond the bound: the gate fails.
    Beyond(f64),
    /// No exponent: fewer than two scales, or a point not above nought
    /// ([`exponent`]). The gate fails, having measured nothing.
    Unfitted,
}

/// How the quantity measured at `points` grew against `bound`, the
/// largest exponent the row of `ci/budgets.tsv` allows (`<= 1` for the
/// steps planned: they grow no faster than the project). The exponent is
/// judged as the table writes a bound, to the thousandth: a fit of
/// exactly proportional counts that is 1 within the floating point's
/// last digit is 1.
#[must_use]
pub fn growth(points: &[(f64, f64)], bound: f64) -> Growth {
    match exponent(points) {
        None => Growth::Unfitted,
        Some(fitted) if (fitted * 1000.0).round() <= (bound * 1000.0).round() => {
            Growth::Within(fitted)
        }
        Some(fitted) => Growth::Beyond(fitted),
    }
}

/// The classes of desks the bench adds to the schema's reference project
/// for its second count, the cost of a machine weighed (archreview-r153
/// R153-3 (b); [`desks_added`]), never none: the count shares their
/// cost among them. A literal no zero, which fails to compile here.
pub const DESKS: NonZeroU32 = match NonZeroU32::new(64) {
    Some(desks) => desks,
    None => panic!("the bench adds desks"),
};

/// The machine entry of the schema's reference project whose copies
/// [`desks_added`] adds: a class of desks, `instances: many`.
pub const DESK: &str = "desk";

/// A project's file grown by [`desks_added`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grown {
    /// The project's file, grown.
    pub text: String,
    /// The machines it lists, those added among them.
    pub machines: usize,
}

atomos_error::error! {
    /// Why a project's file was not grown by [`desks_added`].
    #[derive(Debug, Clone, PartialEq)]
    pub enum Ungrown {
        /// The file does not read as a project's list of machines.
        #[error("it does not read as a project's machines")]
        Unread(#[from] atomos_yaml::Error),
        /// Its `machines:` lists no entry [`DESK`].
        #[error("its `machines:` lists no machine `{DESK}`")]
        Undesked,
        /// Its entry [`DESK`] is no item of a block list, `- name: desk` on
        /// a line of its own.
        #[error("its machine `{DESK}` is no item of a list written as a block, `- name: {DESK}`")]
        Unblocked,
    }
}

/// A project's file, as far as [`desks_added`] reads it.
#[derive(serde::Deserialize)]
struct Listing {
    /// Its machines, each with where it is written.
    machines: Vec<atomos_yaml::Spanned<Entry>>,
}

/// A machine's entry, as far as its copies take it.
#[derive(serde::Deserialize)]
struct Entry {
    /// Its name.
    name: String,
    /// The file of its configuration, where it names one.
    file: Option<String>,
    /// Its site.
    site: Option<String>,
    /// Whether it is one machine or a class of many.
    instances: Option<String>,
}

/// The project's file `text` with `added` copies of its machine entry
/// [`DESK`] written before that entry, named `desk1` and on, each with the
/// entry's `site` and `instances` and its file -- `desk.atomos.yaml`
/// where the entry names none -- so that each is a class of desks like
/// the first: the project the bench counts beside the reference, whose
/// machines cost what a heavy user's do. The file is read by atomos's one
/// reader of its YAML, `atomos-yaml`, which says where the entry is
/// written; the copies go in at the start of its line, each key under the
/// one before, and every other byte of the text stays as it was.
///
/// # Errors
///
/// [`Ungrown`]: the text not read as a project's machines, its
/// `machines:` listing no entry [`DESK`] -- which no count may stand in
/// for -- or that entry not an item of a block list.
pub fn desks_added(text: &str, added: u32) -> Result<Grown, Ungrown> {
    let listing: Listing = atomos_yaml::read(text)?;
    let desk = listing
        .machines
        .iter()
        .find(|entry| entry.value.name == DESK)
        .ok_or(Ungrown::Undesked)?;
    // Where its first key is written, and the line's start before it.
    let at = desk.defined.offset();
    let line = text[..at].rfind('\n').map_or(0, |feed| feed + 1);
    let item = &text[line..at];
    if item.trim() != "-" {
        return Err(Ungrown::Unblocked);
    }
    let under = " ".repeat(item.len());
    let entry = &desk.value;
    let file = entry
        .file
        .clone()
        .unwrap_or_else(|| format!("{DESK}.atomos.yaml"));
    let mut grown = text[..line].to_owned();
    for copy in 1..=added {
        let _ = writeln!(grown, "{item}name: {DESK}{copy}\n{under}file: {file}");
        for (key, value) in [("site", &entry.site), ("instances", &entry.instances)] {
            if let Some(value) = value {
                let _ = writeln!(grown, "{under}{key}: {value}");
            }
        }
    }
    grown += &text[line..];
    Ok(Grown {
        text: grown,
        machines: listing.machines.len() + (1..=added).count(),
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use proptest::prelude::*;

    use super::{
        COMMANDS, FILES, GROUPS, Grown, Growth, KINDS, MACHINES, UNITS, Ungrown, desks_added,
        exponent, fingerprint, growth, project, steps_planned,
    };

    /// A project's file of three machines, a class of desks among them,
    /// a comment and a blank line in its list, and a `- name: desk` of
    /// another list.
    const LISTED: &str = "\
name: p
machines:
  # The gateway.
  - name: gw
    site: a
  - name: desk
    site: a
    instances: many

  - name: lab
    instances: many
# The sites.
sites:
  - name: desk
";

    /// Verifies: REQ-CI-6228. Technique: example-based. Oracle: the file
    /// written by hand -- the copies before the entry, each its keys and
    /// the entry's file, the rest of the text as it was -- and the
    /// machines listed counted by hand, three and two.
    #[test]
    fn the_desks_are_added_before_the_desk_entry_as_its_copies() {
        assert_eq!(
            desks_added(LISTED, 2),
            Ok(Grown {
                text: "\
name: p
machines:
  # The gateway.
  - name: gw
    site: a
  - name: desk1
    file: desk.atomos.yaml
    site: a
    instances: many
  - name: desk2
    file: desk.atomos.yaml
    site: a
    instances: many
  - name: desk
    site: a
    instances: many

  - name: lab
    instances: many
# The sites.
sites:
  - name: desk
"
                .to_owned(),
                machines: 5,
            })
        );
        // An entry that names its file and no site keeps it, its first key
        // another, its list not indented, its dash spaced wide.
        assert_eq!(
            desks_added("machines:\n-   file: d.atomos.yaml\n    name: desk\n", 1),
            Ok(Grown {
                text: "machines:\n-   name: desk1\n    file: d.atomos.yaml\n\
                       -   file: d.atomos.yaml\n    name: desk\n"
                    .to_owned(),
                machines: 2,
            })
        );
        assert_eq!(
            desks_added(LISTED, 0).map(|grown| (grown.text == LISTED, grown.machines)),
            Ok((true, 3))
        );
    }

    /// Verifies: REQ-CI-6228. Technique: fault injection, the breaker of
    /// the second count: a project whose `machines:` lists no class
    /// `desk` -- written in another list alone --, one of no list of
    /// machines, one not read, and one whose entry is written in brackets.
    /// Oracle: the rule that no count stands in for a project not grown:
    /// each refused with its reason, never the text as it was.
    #[test]
    fn a_project_listing_no_desk_entry_is_not_grown() {
        let unlisted = LISTED.replace("  - name: desk\n    site", "  - name: desks\n    site");
        assert_eq!(desks_added(&unlisted, 64), Err(Ungrown::Undesked));
        assert_eq!(
            desks_added("machines: [{name: desk}]\n", 64),
            Err(Ungrown::Unblocked)
        );
        for text in [
            LISTED.replace("machines:", "computers:"),
            "machines: 3\n".to_owned(),
        ] {
            assert!(
                matches!(desks_added(&text, 64), Err(Ungrown::Unread(_))),
                "{text}"
            );
        }
        assert_eq!(
            Ungrown::Undesked.to_string(),
            "its `machines:` lists no machine `desk`"
        );
        assert_eq!(
            Ungrown::Unblocked.to_string(),
            "its machine `desk` is no item of a list written as a block, `- name: desk`"
        );
        assert_eq!(
            desks_added("machines: 3\n", 1).map_err(|why| why.to_string()),
            Err("it does not read as a project's machines".to_owned())
        );
    }

    // Technique: fault injection, the breaker of the count gate on the
    // plan's growth (ci/budgets.tsv, its row synthetic-steps-exponent:
    // <= 1): a plan that grows faster than its project, a step more a
    // machine at every doubling, and one measured at one scale. Oracle:
    // the gate's bound, the steps no faster than the scale (decision 0279
    // section 4); the floating point's last digit not counted against it.
    #[test]
    fn a_plan_growing_faster_than_its_project_fails_the_gate() {
        assert!(matches!(
            growth(&[(1.0, 2644.0), (2.0, 5288.0 + 32.0)], 1.0),
            Growth::Beyond(fitted) if fitted > 1.0
        ));
        assert_eq!(growth(&[(1.0, 2644.0)], 1.0), Growth::Unfitted);
        assert!(matches!(
            growth(&[(1.0, 2644.0), (2.0, 5288.0 * (1.0 + f64::EPSILON))], 1.0),
            Growth::Within(_)
        ));
        assert!(matches!(
            growth(&[(1.0, 2644.0), (2.0, 5288.0)], 1.0),
            Growth::Within(fitted) if (fitted - 1.0).abs() < 1e-12
        ));
    }

    /// Counts the lines of the tree's machine files that start with
    /// `prefix`.
    fn counted(tree: &BTreeMap<String, String>, prefix: &str) -> usize {
        tree.iter()
            .filter(|(path, _)| path.ends_with(".atomos.yaml"))
            .flat_map(|(_, text)| text.lines())
            .filter(|line| line.starts_with(prefix))
            .count()
    }

    // Technique: golden master. Oracle: the fingerprint of the tree at
    // scale 1, written when it was made -- a change to the generator is a
    // change to this line, said in its commit.
    #[test]
    fn the_tree_at_scale_one_is_the_golden_one() {
        assert_eq!(
            format!("{:016x}", fingerprint(&project(1))),
            "206b759de0c9eebb"
        );
    }

    // Technique: specification-based, one case per scale measured. Oracle:
    // the brief's counts -- sixteen machines in four kinds, 2,000 files,
    // 300 units, ten commands -- times the scale; no acknowledgement, whose
    // digest only validate gives (M0.288).
    #[test]
    fn each_scale_holds_its_counts() {
        for scale in [1, 2, 4, 8] {
            let tree = project(scale);
            let machines = tree
                .keys()
                .filter(|path| path.ends_with(".atomos.yaml"))
                .count();
            assert_eq!(machines, MACHINES * scale, "scale {scale}");
            for kind in KINDS {
                let named = format!("  - name: {kind}-");
                assert_eq!(
                    tree["atomos.project.yaml"]
                        .lines()
                        .filter(|line| line.starts_with(&named))
                        .count(),
                    GROUPS * scale,
                    "{kind} at scale {scale}"
                );
            }
            assert_eq!(counted(&tree, "  - from: ./payload/"), FILES * scale);
            assert_eq!(
                tree.keys()
                    .filter(|path| path.starts_with("payload/"))
                    .count(),
                FILES * scale
            );
            assert_eq!(counted(&tree, "  - name: unit-"), UNITS * scale);
            assert_eq!(
                counted(&tree, "    command: [/usr/bin/printf"),
                COMMANDS * scale
            );
            assert_eq!(counted(&tree, "acknowledge:"), 0);
        }
    }

    // Technique: example-based, the plan's frame as validate prints it,
    // and lines that only look like it. Oracle: the command reference, `Build steps`
    // once a machine.
    #[test]
    fn the_steps_of_every_plan_printed_are_summed() {
        let printed = "Validate ./a.atomos.yaml \u{b7} 6 steps\n\
                       \u{2502} Build steps   145                     \u{2502}\n\
                       \u{2502} 1.   apt   [..]   5 min   Lay the root \u{2502}\n\
                       \u{2502} Build steps   20                      \u{2502}\n\
                       \u{2502} Build steps   many                    \u{2502}\n\
                       Build steps\n";
        assert_eq!(steps_planned(printed), 165);
        assert_eq!(steps_planned(""), 0);
    }

    // Technique: boundary values -- one scale, a scale of nought, a
    // quantity of nought. Oracle: a slope needs two distinct points above
    // nought.
    #[test]
    fn an_exponent_needs_two_scales_above_nought() {
        assert_eq!(exponent(&[(1.0, 5.0)]), None);
        assert_eq!(exponent(&[(1.0, 5.0), (1.0, 7.0)]), None);
        assert_eq!(exponent(&[(0.0, 5.0), (2.0, 7.0)]), None);
        assert_eq!(exponent(&[(1.0, 0.0), (2.0, 7.0)]), None);
        let doubled = exponent(&[(1.0, 2644.0), (2.0, 5288.0)]);
        assert!(
            doubled.is_some_and(|fitted| (fitted - 1.0).abs() < 1e-12),
            "{doubled:?}"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Property: a power law's points give back its exponent. Oracle:
        /// q = c s^k, whose logarithms lie on a line of slope k.
        #[test]
        fn a_power_law_gives_back_its_exponent(k in atomos_testkit::floats::within(-3.0_f64..3.0), c in atomos_testkit::floats::within(0.01_f64..1000.0)) {
            let points: Vec<(f64, f64)> = [1.0, 2.0, 4.0, 8.0]
                .iter()
                .map(|&scale: &f64| (scale, c * scale.powf(k)))
                .collect();
            let fitted = exponent(&points).unwrap_or(f64::NAN);
            prop_assert!((fitted - k).abs() < 1e-9, "{fitted} against {k}");
        }

        /// Property: a pure function that grows by adding -- the same
        /// scale twice is the same tree, and a larger scale holds every
        /// machine of the smaller as it was. Oracle: the generator's
        /// contract.
        #[test]
        fn a_scale_is_the_same_tree_every_time_and_grows_by_adding(small in 1_usize..3) {
            let (once, again, large) = (project(small), project(small), project(small + 1));
            prop_assert_eq!(&once, &again);
            for (path, text) in &once {
                if path != "atomos.project.yaml" {
                    prop_assert_eq!(large.get(path), Some(text), "{}", path);
                }
            }
        }
    }
}
