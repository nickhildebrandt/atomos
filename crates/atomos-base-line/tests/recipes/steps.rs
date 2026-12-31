// SPDX-License-Identifier: Apache-2.0

//! The plan of each recipe, the line's own and generated ones, held to the
//! recipes page's table of a plan's steps by kind: the table read, a row's
//! grammar matched against a plan's steps, every kind of build named.

use atomos_base_line::BASE;
use atomos_recipe::plan::{Plan, Step, plan};
use atomos_recipe::{Recipe, read};
use proptest::prelude::*;

use super::{HERE, forms};

/// A step's kind, as the recipes page's table of a plan's steps names it
/// (`docs/build/recipes.md`, "A plan's steps, by kind"): every kind of
/// [`Step`], so that a kind the plan gains is named here before it
/// compiles.
fn kind_of(step: &Step) -> &'static str {
    match step {
        Step::Run { .. } => "run",
        Step::Capture { .. } => "capture",
        Step::Hold { .. } => "hold",
        Step::Unpack { .. } => "unpack",
        Step::Remove { .. } => "remove",
        Step::Accepts { .. } => "accepts",
        Step::Create { .. } => "create",
        Step::Certificate { .. } => "certificate",
        Step::Configure { .. } => "configure",
        Step::Write { .. } => "write",
        Step::Install { .. } => "install",
        Step::Tree { .. } => "tree",
        Step::Substitute { .. } => "substitute",
        Step::Link { .. } => "link",
        Step::SeparateDebug => "separate-debug",
    }
}

/// One item of a kind's row in the recipes page's table: a step's kind or
/// a group of items, and how often it comes -- at least and at most.
#[derive(Debug)]
struct Item {
    /// The step's kind, or the group.
    what: Either,
    /// At least, and at most (none: no bound).
    times: (usize, Option<usize>),
}

/// A step's kind, or a group of items in parentheses.
#[derive(Debug)]
enum Either {
    Kind(String),
    Group(Vec<Item>),
}

impl Item {
    /// The item a word of the table writes: `run`, `run?`, `unpack*`,
    /// `run+`, `(create* run)?`.
    fn written(word: &str) -> Self {
        let (body, times) = match word.chars().last() {
            Some('?') => (&word[..word.len() - 1], (0, Some(1))),
            Some('*') => (&word[..word.len() - 1], (0, None)),
            Some('+') => (&word[..word.len() - 1], (1, None)),
            _ => (word, (1, Some(1))),
        };
        let what = match body
            .strip_prefix('(')
            .and_then(|body| body.strip_suffix(')'))
        {
            Some(group) => Either::Group(group.split(' ').map(Self::written).collect()),
            None => Either::Kind(body.to_owned()),
        };
        Self { what, times }
    }

    /// Each length of a beginning of `steps` that the item takes once.
    fn once(&self, steps: &[&str]) -> Vec<usize> {
        match &self.what {
            Either::Kind(kind) => {
                if steps.first() == Some(&kind.as_str()) {
                    vec![1]
                } else {
                    Vec::new()
                }
            }
            Either::Group(items) => (0..=steps.len())
                .filter(|&length| sequence(items, &steps[..length]))
                .collect(),
        }
    }
}

/// Whether `steps` are the sequence `items` write, whole.
fn sequence(items: &[Item], steps: &[&str]) -> bool {
    let Some((item, rest)) = items.split_first() else {
        return steps.is_empty();
    };
    let (least, most) = item.times;
    // Where the item may have ended after `count` times.
    let mut ends = vec![0_usize];
    let mut count = 0;
    loop {
        if count >= least && ends.iter().any(|&end| sequence(rest, &steps[end..])) {
            return true;
        }
        if Some(count) == most {
            return false;
        }
        let mut next: Vec<usize> = (ends.iter())
            .flat_map(|&end| {
                item.once(&steps[end..])
                    .into_iter()
                    .map(move |taken| end + taken)
            })
            .collect();
        next.sort_unstable();
        next.dedup();
        if next.is_empty() {
            return false;
        }
        if next == ends {
            // The item takes nothing more: as often again as it must, it
            // ends where it ends now.
            return ends.iter().any(|&end| sequence(rest, &steps[end..]));
        }
        ends = next;
        count += 1;
    }
}

/// The recipes page's table of a plan's steps, by kind: each build
/// system's kind with its row's items.
fn steps_by_kind() -> std::collections::BTreeMap<String, Vec<Item>> {
    let page =
        std::fs::read_to_string(std::path::Path::new(HERE).join("../../docs/build/recipes.md"))
            .expect("the recipes' page");
    let (_, table) = page
        .split_once("### A plan's steps, by kind\n")
        .expect("the page's table of a plan's steps");
    table
        .lines()
        .skip_while(|line| !line.starts_with("| Kind |"))
        .skip(2)
        .take_while(|line| line.starts_with("| `"))
        .map(|line| {
            let cells: Vec<&str> = line.split(" | ").collect();
            let kind = cells[0].trim_start_matches("| ").trim_matches('`');
            let items = (cells[1].trim_end_matches(" |").split("` `"))
                .map(|word| Item::written(word.trim_matches('`')))
                .collect();
            (kind.to_owned(), items)
        })
        .collect()
}

/// The steps of `recipe`'s plan for an image, each by its kind. The plan
/// is taken apart whole, every field named and none passed over by `..`:
/// a part a plan gains -- a list of steps beside its build's, as the
/// release's own tests once had -- is named here before this compiles
/// (REQ-BUILD-738, held by this construction and the plans' golden).
fn kinds(recipe: &Recipe) -> Vec<&'static str> {
    let Plan {
        environment: _,
        steps,
        outputs: _,
        effective: _,
    } = plan(recipe, &BASE);
    steps.iter().map(kind_of).collect()
}

/// Verifies: REQ-BUILD-735. Technique: exhaustive -- every recipe of
/// `data/recipes`, the line's and the toolchain's, each planned for an
/// image. Oracle: specification -- the recipes page's table of a plan's
/// steps by kind: each recipe's plan is its kind's row, in its order
/// (D-20261225-0414-8), and the table names every kind of build. The test
/// holds the order of the steps by their kinds; that none of them runs the
/// release's own tests is REQ-BUILD-738's, held by the construction -- the
/// reader's `deny_unknown_fields`, and `Plan`'s fields and `Step`'s
/// variants named whole here ([`kinds`], [`kind_of`]) -- and by the plans'
/// golden, which shows every step's command.
#[test]
fn every_recipe_s_plan_is_its_kind_s_build_steps_alone() {
    let rows = steps_by_kind();
    let named: Vec<&str> = rows.keys().map(String::as_str).collect();
    assert_eq!(
        named,
        [
            "autotools",
            "cargo",
            "cmake",
            "configure",
            "gn",
            "go",
            "headers",
            "kernel",
            "make",
            "makefile",
            "meson"
        ]
    );
    let mut seen = std::collections::BTreeSet::new();
    let line = atomos_base_line::recipes().expect("the line's recipes");
    let toolchain = atomos_base_line::toolchain_recipes().expect("the toolchain's recipes");
    for recipe in line.iter().chain(&toolchain) {
        let kind = recipe.build.kind();
        let steps = kinds(recipe);
        assert!(
            sequence(&rows[kind], &steps),
            "{}, a {kind} build: {steps:?}",
            recipe.name
        );
        seen.insert(kind);
    }
    // The recipes build by every kind the table names: the kernel's
    // headers are the toolchain's.
    assert_eq!(seen.len(), named.len(), "{seen:?}");
    // The reader of the table is held to it: a step the row does not name,
    // or one it names left out, is no sequence of it.
    let meson = &rows["meson"];
    assert!(sequence(
        meson,
        &["run", "hold", "run", "run", "separate-debug"]
    ));
    assert!(!sequence(
        meson,
        &["run", "hold", "run", "run", "run", "separate-debug"]
    ));
    assert!(!sequence(meson, &["run", "run", "run", "separate-debug"]));
    let autotools = &rows["autotools"];
    let plain = ["run", "hold", "run", "run", "separate-debug"];
    assert!(sequence(autotools, &plain));
    assert!(sequence(
        autotools,
        &[["create", "run"].as_slice(), &plain].concat()
    ));
    assert!(!sequence(
        autotools,
        &[["create"].as_slice(), &plain].concat()
    ));
    // A group that may take nothing, wanted at least once, takes nothing.
    let any_runs = [Item::written("(run*)+")];
    assert!(sequence(&any_runs, &[]));
    assert!(sequence(&any_runs, &["run", "run"]));
    assert!(!sequence(&any_runs, &["hold"]));
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-BUILD-735. Technique: property -- recipes generated
    /// with the new forms (a makefile's directory and targets; configure's
    /// older autoconf, its build apart, Dickey's script, a bootstrap).
    /// Oracle: specification -- the recipes page's table of a plan's steps
    /// by kind: the plan of each is its kind's row, in its order. That no
    /// step runs the release's own tests this does not judge: it is
    /// REQ-BUILD-738's, held by the construction and the plans' golden.
    #[test]
    fn a_generated_recipe_s_plan_is_its_kind_s_build_steps_alone(generated in forms()) {
        let recipe = read("formed", &generated.recipe()).map_err(|refused| {
            TestCaseError::fail(format!("{}\n{}", generated.recipe(), atomos_error::said(&refused)))
        })?;
        let kind = recipe.build.kind();
        let steps = kinds(&recipe);
        prop_assert!(sequence(&steps_by_kind()[kind], &steps), "{kind}: {steps:?}");
    }
}
