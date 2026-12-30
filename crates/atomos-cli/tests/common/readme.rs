// SPDX-License-Identifier: Apache-2.0

//! The README held to the tree it describes (CONTRIBUTING §8, the owner's
//! of 2026-12-17: the front door of the repository kept current, always),
//! and the steps it shows a new Debian 13 machine, as one script: what
//! `tests/readme.rs` holds and what the rehearsal on a new machine runs
//! (`tests/rehearsal.rs`), so that the two read one README one way.
//!
//! Its blocks and its inline code are read by the one reader of a Markdown
//! page's, `common::manual` (pulldown-cmark with mdBook's options). What
//! it holds, each a [`Property`]:
//!
//! - **Every fence starts at its line's first column**, so that every
//!   reader of the page reads the same blocks.
//! - **The steps a new machine runs are there, in order.** A step is a `sh`
//!   block directly under the line `<!-- debian-13: <step> -->`, and the
//!   README has exactly the steps of [`STEPS`], each once, in that order.
//! - **The source is fetched from where the workspace says it is.** A `git
//!   clone` names the workspace's `repository` with `.git`: the rehearsal
//!   hands the machine the commit under test under exactly that address.
//! - **The status is the roadmap's.** Every row of the table under
//!   `## Status` is `| <capability> | <status> <!-- roadmap: <id> ... --> |`:
//!   each id a row of docs/planning/roadmap.md, and the status what their
//!   share done makes it -- `Available` where every one is complete,
//!   `Planned` where none is begun, `In progress` otherwise.
//!
//! The paths it names and its links are the `docs` stage's rules C-DOCS-5
//! and C-DOCS-6, as every hand-written page's; the commands of its steps,
//! the one build among them, are `tests/readme.rs`'s.

use std::collections::BTreeMap;
use std::path::Path;

use super::command_lines::{commands_of, lines_run};
use super::manual::{Block, blocks_of};

/// The steps a new Debian 13 machine runs, in the README's order: the
/// source fetched, the host set up, the programs built, the package made
/// and installed.
pub(crate) const STEPS: [&str; 4] = ["source", "host", "build", "package"];

/// The README's name, which every finding begins with.
const README: &str = "README.md";

/// The roadmap's path, which a finding of the status table names.
const ROADMAP: &str = "docs/planning/roadmap.md";

/// What the comment above a step's block says, before the step.
const MARK: &str = "debian-13:";

/// The heading of the status table's section.
const STATUS_HEADING: &str = "## Status";

/// The statuses a row of the status table may say.
const STATUSES: [&str; 3] = ["Available", "In progress", "Planned"];

/// What the README is held to besides its own text: the tree it describes.
pub(crate) struct Tree<'a> {
    /// The workspace's `repository`, `[workspace.package]`'s: where a clone
    /// fetches from, with `.git`.
    pub(crate) repository: &'a str,
    /// Every roadmap row's id and its share done, as [`roadmap_shares`]
    /// reads it.
    pub(crate) roadmap: &'a BTreeMap<String, Option<f64>>,
}

/// What a finding is of: each property the README is held to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Property {
    /// Every fence at its line's first column.
    Fences,
    /// The steps a new machine runs, each a `sh` block under its mark.
    Steps,
    /// The clone from the workspace's repository.
    Source,
    /// The status table the roadmap's.
    Status,
}

/// One thing wrong with the README, and the property it breaks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Finding {
    /// The property it breaks.
    pub(crate) property: Property,
    /// What is wrong, `README.md:<line>: <what>`.
    pub(crate) said: String,
}

/// What a reading of the README found, and how much it read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Inspection {
    /// Every finding, in the order of [`Property`].
    pub(crate) findings: Vec<Finding>,
    /// The steps it read.
    pub(crate) steps: usize,
    /// The rows of the status table it read.
    pub(crate) rows: usize,
}

impl Inspection {
    /// What the findings of `property` say, in order.
    pub(crate) fn of(&self, property: Property) -> Vec<&str> {
        self.findings
            .iter()
            .filter(|finding| finding.property == property)
            .map(|finding| finding.said.as_str())
            .collect()
    }

    /// What every finding says, in order.
    pub(crate) fn said(&self) -> Vec<&str> {
        self.findings
            .iter()
            .map(|finding| finding.said.as_str())
            .collect()
    }
}

/// A line `<!-- debian-13: <step> -->` of the README, and the block
/// directly under it, where there is one.
struct Marked {
    /// Its line, counted from the first.
    line: usize,
    /// The step it names.
    step: String,
    /// The block whose fence is on the next line.
    block: Option<Block>,
}

/// The step a line marks: `<!-- debian-13: <step> -->`, the step of
/// lower-case letters and hyphens.
fn step_marked(line: &str) -> Option<&str> {
    line.strip_prefix("<!-- ")?
        .strip_prefix(MARK)?
        .strip_prefix(' ')?
        .strip_suffix(" -->")
        .filter(|step| {
            !step.is_empty()
                && step
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'-')
        })
}

/// Whether a block is marked as a step: the comment above it says
/// [`MARK`].
fn is_marked(block: &Block) -> bool {
    block
        .said_above
        .as_deref()
        .is_some_and(|said| said.starts_with(MARK))
}

/// Every line of `readme` that marks a step, with the marked block whose
/// fence is on the next line.
fn marked(readme: &str, blocks: &[Block]) -> Vec<Marked> {
    readme
        .lines()
        .enumerate()
        .filter_map(|(index, line)| {
            let step = step_marked(line)?;
            let block = blocks
                .iter()
                .find(|block| block.line() == index + 2 && is_marked(block))
                .cloned();
            Some(Marked {
                line: index + 1,
                step: step.to_owned(),
                block,
            })
        })
        .collect()
}

/// The steps' blocks, in the README's order, as one script for bash: each
/// after the line `printf '%s\n' '### step: <step>'`, which a run of it
/// says before the step begins, so that the last such line it said names
/// the step that failed.
pub(crate) fn script(readme: &str) -> String {
    let blocks = blocks_of(Path::new(README), readme);
    let mut lines: Vec<String> = Vec::new();
    for marked in marked(readme, &blocks) {
        let Some(block) = marked.block else {
            continue;
        };
        lines.push(format!("printf '%s\\n' '### step: {}'", marked.step));
        lines.extend(block.text.lines().map(str::to_owned));
    }
    let mut script = lines.join("\n");
    script.push('\n');
    script
}

/// Every roadmap row's id and its share done, from `roadmap`'s rows
/// `| M<n>.<n> | ... | <done> | <source> |`, read from the right, since an
/// item's text may hold a ` | ` of its own: none where the share is no
/// number from 0 to 100.
pub(crate) fn roadmap_shares(roadmap: &str) -> BTreeMap<String, Option<f64>> {
    let mut shares = BTreeMap::new();
    for line in roadmap.lines() {
        let Some(id) = line
            .strip_prefix("| ")
            .and_then(|rest| rest.split_once(" |"))
            .map(|(id, _)| id)
            .filter(|id| is_roadmap_id(id))
        else {
            continue;
        };
        let cells: Vec<&str> = line
            .trim_end()
            .trim_end_matches('|')
            .trim_end()
            .split(" | ")
            .collect();
        let share = cells
            .len()
            .checked_sub(2)
            .and_then(|index| cells[index].trim().parse::<f64>().ok())
            .filter(|share| (0.0..=100.0).contains(share));
        shares.insert(id.to_owned(), share);
    }
    shares
}

/// Whether `id` is a roadmap row's: `M<digits>.<digits>`.
fn is_roadmap_id(id: &str) -> bool {
    id.strip_prefix('M')
        .and_then(|rest| rest.split_once('.'))
        .is_some_and(|(milestone, item)| {
            [milestone, item].iter().all(|number| {
                !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
            })
        })
}

/// The status the shares done of a row's roadmap items make it.
fn status_of(shares: &[f64]) -> &'static str {
    if shares.iter().all(|share| *share >= 100.0) {
        "Available"
    } else if shares.iter().all(|share| *share <= 0.0) {
        "Planned"
    } else {
        "In progress"
    }
}

/// The first line of a block's text: the line after its fence, or an
/// indented block's own first.
fn first_line(block: &Block) -> usize {
    block.line() + usize::from(block.fenced)
}

/// Every fence that does not start at its line's first column.
fn fences(lines: &[&str], blocks: &[Block], found: &mut Vec<Finding>) {
    for block in blocks.iter().filter(|block| block.fenced) {
        let fence = lines.get(block.line() - 1).copied().unwrap_or_default();
        if !fence.starts_with("```") && !fence.starts_with("~~~") {
            found.push(Finding {
                property: Property::Fences,
                said: format!(
                    "{README}:{}: a fence starts at the line's first column, so that every \
                     reader reads the same blocks",
                    block.line()
                ),
            });
        }
    }
}

/// Every comment naming [`MARK`] that is no mark, every mark not directly
/// above a `sh` block, and steps other than [`STEPS`]; and how many steps
/// it read.
fn steps(lines: &[&str], marks: &[Marked], found: &mut Vec<Finding>) -> usize {
    for (index, line) in lines.iter().enumerate() {
        if line.trim_start().starts_with("<!--")
            && line.contains(MARK)
            && step_marked(line).is_none()
        {
            found.push(Finding {
                property: Property::Steps,
                said: format!(
                    "{README}:{}: a step's mark is the line `<!-- {MARK} <step> -->`, its step \
                     of lower-case letters and hyphens",
                    index + 1
                ),
            });
        }
    }
    for mark in marks {
        let sh = mark
            .block
            .as_ref()
            .is_some_and(|block| block.fenced && block.info == ["sh"]);
        if !sh {
            found.push(Finding {
                property: Property::Steps,
                said: format!(
                    "{README}:{}: step {} is not directly above a sh block",
                    mark.line, mark.step
                ),
            });
        }
    }
    let read: Vec<&str> = marks.iter().map(|mark| mark.step.as_str()).collect();
    if read != STEPS {
        let said = if read.is_empty() {
            "none".to_owned()
        } else {
            read.join(", ")
        };
        found.push(Finding {
            property: Property::Steps,
            said: format!(
                "{README}: the steps a new Debian 13 runs are {said}, and are {}, each once, in \
                 that order",
                STEPS.join(", ")
            ),
        });
    }
    marks.len()
}

/// Every `git clone` from elsewhere than the workspace's repository.
fn commands(blocks: &[Block], tree: &Tree<'_>, found: &mut Vec<Finding>) {
    for block in blocks {
        let first = first_line(block);
        for (offset, line) in lines_run(&block.text, false) {
            for words in commands_of(&line) {
                let at = first + offset;
                if let [git, clone, rest @ ..] = words.as_slice()
                    && git == "git"
                    && clone == "clone"
                {
                    let address = format!("{}.git", tree.repository);
                    if rest.first() != Some(&address) {
                        found.push(Finding {
                            property: Property::Source,
                            said: format!(
                                "{README}:{at}: `{}` fetches from elsewhere than the \
                                 workspace's repository, {address}",
                                words.join(" ")
                            ),
                        });
                    }
                }
            }
        }
    }
}

/// A status row's status and the roadmap ids it names:
/// `| <capability> | <status> <!-- roadmap: <id> ... --> |`.
fn status_row(line: &str) -> Option<(&str, Vec<&str>)> {
    let (capability, rest) = line.strip_prefix("| ")?.split_once(" | ")?;
    let (status, ids) = rest.strip_suffix(" --> |")?.split_once(" <!-- roadmap: ")?;
    (!capability.is_empty() && !status.is_empty() && !ids.contains('>'))
        .then(|| (status, ids.split_whitespace().collect()))
}

/// What is wrong with one row of the status table, at `line`.
fn row_wrong(line: usize, text: &str, tree: &Tree<'_>) -> Option<String> {
    let Some((status, ids)) = status_row(text) else {
        return Some(format!(
            "{README}:{line}: a status row is `| <capability> | <status> <!-- roadmap: <id> ... \
             --> |`"
        ));
    };
    if !STATUSES.contains(&status) {
        return Some(format!(
            "{README}:{line}: \"{status}\" is no status; one of {}",
            STATUSES.join(", ")
        ));
    }
    if ids.is_empty() || !ids.iter().all(|id| is_roadmap_id(id)) {
        return Some(format!("{README}:{line}: the row names no roadmap item"));
    }
    let unknown: Vec<&str> = ids
        .iter()
        .copied()
        .filter(|id| !tree.roadmap.contains_key(*id))
        .collect();
    if !unknown.is_empty() {
        return Some(format!(
            "{README}:{line}: {} is no row of {ROADMAP}",
            unknown.join(", ")
        ));
    }
    let shares: Vec<Option<f64>> = ids.iter().map(|id| tree.roadmap[*id]).collect();
    let unread: Vec<&str> = ids
        .iter()
        .zip(&shares)
        .filter(|(_, share)| share.is_none())
        .map(|(id, _)| *id)
        .collect();
    if !unread.is_empty() {
        return Some(format!(
            "{README}:{line}: {} has no share done that can be read in {ROADMAP}",
            unread.join(", ")
        ));
    }
    let shares: Vec<f64> = shares.into_iter().flatten().collect();
    let derived = status_of(&shares);
    (derived != status).then(|| {
        let said: Vec<String> = ids
            .iter()
            .zip(&shares)
            .map(|(id, share)| format!("{id} {share} %"))
            .collect();
        format!(
            "{README}:{line}: says {status}, and its roadmap items ({}) make it {derived}",
            said.join(", ")
        )
    })
}

/// Every row of the status table its roadmap rows do not make what it
/// says, and a README without the table; and how many rows it read.
fn status(lines: &[&str], tree: &Tree<'_>, found: &mut Vec<Finding>) -> usize {
    let mut wrong = |said: String| {
        found.push(Finding {
            property: Property::Status,
            said,
        });
    };
    let Some(heading) = lines.iter().position(|line| *line == STATUS_HEADING) else {
        wrong(format!(
            "{README}: no `{STATUS_HEADING}` section, the table of what is built and what is \
             planned"
        ));
        return 0;
    };
    let table: Vec<(usize, &str)> = lines
        .iter()
        .enumerate()
        .skip(heading + 1)
        .skip_while(|(_, line)| !line.starts_with('|'))
        .take_while(|(_, line)| line.starts_with('|'))
        .map(|(index, line)| (index + 1, *line))
        .collect();
    let rows = table.get(2..).unwrap_or_default();
    for (line, text) in rows {
        if let Some(said) = row_wrong(*line, text, tree) {
            wrong(said);
        }
    }
    if rows.is_empty() {
        wrong(format!("{README}: the status table has no row"));
    }
    rows.len()
}

/// What is wrong with `readme`, held to `tree`, each property's findings
/// in the order of [`Property`], and how much it read.
pub(crate) fn findings(readme: &str, tree: &Tree<'_>) -> Inspection {
    let lines: Vec<&str> = readme.lines().collect();
    let blocks = blocks_of(Path::new(README), readme);
    let marks = marked(readme, &blocks);
    let mut found = Vec::new();
    fences(&lines, &blocks, &mut found);
    let steps = steps(&lines, &marks, &mut found);
    commands(&blocks, tree, &mut found);
    let rows = status(&lines, tree, &mut found);
    Inspection {
        findings: found,
        steps,
        rows,
    }
}
