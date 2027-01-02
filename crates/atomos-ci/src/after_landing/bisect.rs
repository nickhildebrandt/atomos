// SPDX-License-Identifier: Apache-2.0

//! The one bisect engine (`cargo xtask __bisect`; the study landingdesign
//! §3.7, decision 0059's bisect "to the block and then to the commit"):
//! the commit that made a test fail on `develop`, found over the landed
//! batches between the last tree it passed on and the first it failed on,
//! and within the batch to its block's commits -- a batch's blocks are
//! separate commits. The release's bisect (01-cirust7), a red's
//! investigation (05-redcause), the automatic roll (05-autoroll) and the
//! performance events' predicates (04-perfbisect) call it with a
//! [`Predicate`] of their own; none keeps a second.
//!
//! **Every probe in a fresh tree** of its commit (`git worktree add
//! --detach`), removed as the probe ends, whatever it ended with
//! ([`Trees`]): no probe meets what another left -- a lock a build
//! changed, a case a property test kept -- and none is left behind (the
//! coordinator's addendum of 2026-12-28 05:19, point 1).
//!
//! **Only a verdict counts** ([`Probed`]): a predicate says red or green
//! only where its own judging ran and decided; a tree that could not be
//! laid, crates that could not be fetched, a build that did not start, a
//! test the tree does not hold, a probe past its bound -- each is
//! `unjudged`, with its reason, and the search passes the commit over as
//! `git bisect skip` does (point 3). A bisect never decides on what it
//! could not judge: where only unjudged commits lie between the last
//! green and the first red, it says them all.
//!
//! **The order of proof** ([`bisect`]):
//!
//! 1. the red end, run as many times as its predicate proves by
//!    ([`Predicate::runs`]: [`RUNS`] for a test; once for what is
//!    deterministic -- a build, the docs, a corpus's replay): a red that
//!    does not come each time there is chance, never bisected, and nothing
//!    is proposed to revert without every run;
//! 2. the green end, run again: failing there now, every time, the red is
//!    the world's -- an advisory snapshot, a toolchain's release, a
//!    service outside -- named as such and mended forward, never reverted;
//! 3. the batches, by their tops, halved; then the culprit batch's commits;
//! 4. the culprit proven: red on its commit and green on the commit before
//!    it, as many times each, on this one machine. Proven, a revert of its
//!    block's commits is written for the queue's head, at most
//!    [`AUTOMATIC_A_DAY`] a day ([`Reverts`]); else it is proposed to the
//!    duty, who never reverts unproven work (landingdesign §3.7). Either
//!    way the revert is prepared as a commit and said; the engine moves no
//!    branch -- QA alone does (the coordinator's ruling of 2026-12-29,
//!    point 5).

use std::path::{Path, PathBuf};

/// How many times an end and a culprit are run for a test: five, the
/// repetitions of a gate's judging (decision 0259 §9,
/// [`crate::verdict::REPETITIONS`]).
pub const RUNS: u32 = crate::verdict::REPETITIONS;

/// How many reverts a day are written for the queue on the engine's proof
/// alone; beyond them each is proposed to the duty (landingdesign §3.7).
pub const AUTOMATIC_A_DAY: usize = 4;

/// What one probe of a commit decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Probed {
    /// The predicate holds: the test fails, of its own verdict.
    Red,
    /// It does not: the test passes.
    Green,
    /// Nothing was judged, and why: a cause outside the predicate's own
    /// verdict.
    Unjudged(String),
}

atomos_error::error! {
    /// Why a tree could not be laid, or a probe's step could not judge: a
    /// cause outside the predicate's own verdict, which leaves the probe
    /// unjudged.
    #[derive(Debug)]
    pub enum Error {
        /// Git refused what it was asked.
        #[error("git {asked} was refused: {said}")]
        Refused {
            /// What Git was asked.
            asked: String,
            /// What it said of why.
            said: String,
        },
        /// A program could not be run to its end.
        #[error(transparent)]
        Program(#[from] atomos_syscall_process::supervision::Error),
        /// The crates of a workspace could not be fetched.
        #[error("the crates of {manifest} could not be fetched, a cause outside the tree: {said}")]
        Unfetched {
            /// The workspace's manifest, from the tree's root.
            manifest: String,
            /// What cargo said of why.
            said: String,
        },
        /// The test's program does not build in the tree.
        #[error("the test's program does not build here (status {status})")]
        Unbuilt {
            /// cargo's status.
            status: i32,
        },
    }
}

/// What a bisect asks of a tree: one judging of it.
pub trait Predicate {
    /// What it judges, as a person reads it.
    fn said(&self) -> String;

    /// The fresh tree `tree` of `commit` judged once.
    fn judge(&mut self, commit: &str, tree: &Path) -> Probed;

    /// How many runs of an end, and of the culprit and the commit before
    /// it, prove it: [`RUNS`], as a test's verdict is repeated; one where
    /// the predicate is deterministic -- a build, the docs, a replay of a
    /// corpus -- whose one run each way decides.
    fn runs(&self) -> u32 {
        RUNS
    }
}

/// Where a probe's tree is laid: a fresh tree of a commit, gone when the
/// probe is done.
pub trait Trees {
    /// A fresh tree of `commit`, and what removes it; or why none could be
    /// laid.
    ///
    /// # Errors
    ///
    /// Why the tree could not be laid: the probe is unjudged.
    fn laid(&mut self, commit: &str) -> Result<PathBuf, Error>;

    /// The tree laid at `tree` removed, whatever is in it.
    fn removed(&mut self, tree: &Path);
}

/// A landed batch: what one move of `develop` brought.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Batch {
    /// Its top: the commit `develop` moved to.
    pub top: String,
    /// Its commits, the oldest first, its top last.
    pub commits: Vec<String>,
    /// Its blocks: each lane and the commits it brought.
    pub blocks: Vec<Block>,
}

/// A block of a batch: one lane's commits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    /// The lane.
    pub lane: String,
    /// Its commits.
    pub commits: Vec<String>,
}

/// What a bisect found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Found {
    /// An end did not decide each time -- the red end not failing every
    /// run, or the green end failing some: chance, never bisected.
    Chance {
        /// The end's commit.
        end: String,
        /// How many of its runs failed.
        reds: u32,
        /// How many ran and were judged.
        runs: u32,
    },
    /// The green end fails now too, each time: the world's red, mended
    /// forward.
    World,
    /// The red end, or the green, could not be judged.
    Unjudged {
        /// The end, and why.
        why: String,
    },
    /// The culprit.
    Culprit(Culprit),
}

impl Found {
    /// The culprit, where one was found.
    #[must_use]
    pub fn culprit(&self) -> Option<&Culprit> {
        match self {
            Self::Culprit(culprit) => Some(culprit),
            _ => None,
        }
    }
}

/// The commit that made the test fail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Culprit {
    /// Its batch's top.
    pub batch: String,
    /// The commits it may be, the oldest first: one, or the unjudged ones
    /// before the first red with it.
    pub commits: Vec<String>,
    /// The commit before them, green.
    pub without: String,
    /// The block of its batch the commits are in, where the batch says
    /// its blocks: its lane and every commit of it.
    pub block: Option<Block>,
    /// How many of its runs were red with it.
    pub red_with: u32,
    /// How many of its runs were green without it.
    pub green_without: u32,
    /// How many runs each way prove it ([`Predicate::runs`]).
    pub runs: u32,
}

impl Culprit {
    /// Whether it is proven: red with it and green without it every time,
    /// and what a revert takes out holds every commit it may be -- one
    /// commit, or several of one block, which is reverted whole. Commits of
    /// two blocks, or of a batch that said none, are never reverted on it:
    /// some of them no probe judged.
    #[must_use]
    pub fn proven(&self) -> bool {
        self.red_with == self.runs
            && self.green_without == self.runs
            && (self.commits.len() == 1 || self.block.is_some())
    }

    /// The commits a revert takes out: its block's, or its own where the
    /// batch said no block.
    #[must_use]
    pub fn reverted(&self) -> &[String] {
        self.block
            .as_ref()
            .map_or(&self.commits, |block| &block.commits)
    }
}

/// A probe: a fresh tree of `commit` laid, judged once, and removed.
fn probe(trees: &mut dyn Trees, predicate: &mut dyn Predicate, commit: &str) -> Probed {
    match trees.laid(commit) {
        Ok(tree) => {
            let probed = predicate.judge(commit, &tree);
            trees.removed(&tree);
            probed
        }
        Err(error) => Probed::Unjudged(format!(
            "no tree of {commit} could be laid: {}",
            atomos_error::said(&error)
        )),
    }
}

/// `commit` probed as many times as `predicate` proves by: how many were
/// red, green, and the first reason one was unjudged.
fn repeated(
    trees: &mut dyn Trees,
    predicate: &mut dyn Predicate,
    commit: &str,
) -> (u32, u32, Option<String>) {
    let (mut reds, mut greens, mut unjudged) = (0, 0, None);
    for _ in 0..predicate.runs() {
        match probe(trees, predicate, commit) {
            Probed::Red => reds += 1,
            Probed::Green => greens += 1,
            Probed::Unjudged(why) => {
                unjudged.get_or_insert(why);
            }
        }
    }
    (reds, greens, unjudged)
}

/// The first red of `commits`, which lie after a green and end in a red,
/// halved: its index, and the indices of the unjudged commits just before
/// it, which the search could not tell from it. The last is red by what
/// the caller knows; a commit unjudged is passed over, the nearest other
/// probed in its place.
fn first_red(
    trees: &mut dyn Trees,
    predicate: &mut dyn Predicate,
    commits: &[String],
) -> (usize, Vec<usize>) {
    // Every index in (green, red] is a candidate; green is -1, red the
    // last.
    let mut green: Option<usize> = None;
    let mut red = commits.len() - 1;
    let mut unjudged: Vec<usize> = Vec::new();
    loop {
        let low = green.map_or(0, |green| green + 1);
        let open: Vec<usize> = (low..red)
            .filter(|index| !unjudged.contains(index))
            .collect();
        if open.is_empty() {
            let before: Vec<usize> = (low..red).collect();
            return (red, before);
        }
        // The middle of what is open, the probe that halves it.
        let index = open[open.len() / 2];
        match probe(trees, predicate, &commits[index]) {
            Probed::Red => red = index,
            Probed::Green => green = Some(index),
            Probed::Unjudged(_) => unjudged.push(index),
        }
    }
}

/// The culprit of a test red on `bad` and green on `good`, over `batches`
/// -- each landed after `good`, the oldest first, the last's top `bad` --
/// judged by `predicate`, each probe in a tree of `trees`.
pub fn bisect(
    trees: &mut dyn Trees,
    predicate: &mut dyn Predicate,
    good: &str,
    batches: &[Batch],
) -> Found {
    let Some(bad) = batches.last().map(|batch| batch.top.clone()) else {
        return Found::Unjudged {
            why: "no batch landed after the green end".to_owned(),
        };
    };
    let runs = predicate.runs();
    let (reds, greens, unjudged) = repeated(trees, predicate, &bad);
    if let Some(why) = unjudged.filter(|_| reds + greens < runs) {
        return Found::Unjudged {
            why: format!("the red end {bad}: {why}"),
        };
    }
    if reds < runs {
        return Found::Chance {
            end: bad,
            reds,
            runs: reds + greens,
        };
    }
    match probe(trees, predicate, good) {
        Probed::Green => {}
        Probed::Unjudged(why) => {
            return Found::Unjudged {
                why: format!("the green end {good}: {why}"),
            };
        }
        Probed::Red => {
            let (reds, greens, _) = repeated(trees, predicate, good);
            return if reds == runs {
                Found::World
            } else {
                Found::Chance {
                    end: good.to_owned(),
                    reds,
                    runs: reds + greens,
                }
            };
        }
    }
    let tops: Vec<String> = batches.iter().map(|batch| batch.top.clone()).collect();
    // The first red batch, and the batches just before it whose tops could
    // not be judged: their commits are searched with its own.
    let (batch, skipped) = first_red(trees, predicate, &tops);
    let from = skipped.first().copied().unwrap_or(batch);
    let before = if from == 0 { good } else { &tops[from - 1] };
    let searched = &batches[from..=batch];
    let mut commits: Vec<String> = Vec::new();
    for each in searched {
        commits.extend(each.commits.iter().cloned());
        if commits.last() != Some(&each.top) {
            commits.push(each.top.clone());
        }
    }
    let (first, skipped) = first_red(trees, predicate, &commits);
    let earliest = skipped.first().copied().unwrap_or(first);
    let candidates: Vec<String> = commits[earliest..=first].to_vec();
    let without = if earliest == 0 {
        before.to_owned()
    } else {
        commits[earliest - 1].clone()
    };
    let (red_with, _, _) = repeated(trees, predicate, &commits[first]);
    let (_, green_without, _) = repeated(trees, predicate, &without);
    let block = searched
        .iter()
        .flat_map(|each| &each.blocks)
        .find(|block| {
            candidates
                .iter()
                .all(|commit| block.commits.contains(commit))
        })
        .cloned();
    let culprit_s = searched
        .iter()
        .find(|each| each.commits.contains(&commits[first]) || each.top == commits[first])
        .map_or_else(|| batches[batch].top.clone(), |each| each.top.clone());
    Found::Culprit(Culprit {
        batch: culprit_s,
        commits: candidates,
        without,
        block,
        red_with,
        green_without,
        runs,
    })
}

/// How a revert entry stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// Proven, and within the day's [`AUTOMATIC_A_DAY`]: for the queue's
    /// head.
    Automatic,
    /// Unproven, or beyond the day's: for the duty to judge.
    Proposed,
}

impl Standing {
    /// Its word.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Automatic => "automatic",
            Self::Proposed => "proposed",
        }
    }

    /// What it means for the revert, as the duty reads it.
    #[must_use]
    pub fn said(self) -> &'static str {
        match self {
            Self::Automatic => "written for the queue's head",
            Self::Proposed => "proposed to the duty",
        }
    }
}

/// The list of reverts the engine wrote, in the record's directory: each
/// culprit's revert, how it stands, and the commit it was prepared as.
#[derive(Debug)]
pub struct Reverts;

impl Reverts {
    /// The table of reverts, in the record's directory.
    pub const TABLE: &'static str = "reverts.tsv";

    /// Its form: when, how it stands, the red it mends, the culprit's
    /// batch and lane, the commits a revert takes out, the commits it may
    /// be, its proof each way, and the revert prepared as a commit (`-`
    /// where it could not be).
    pub const FORM: atomos_tsv::Form<10> = atomos_tsv::Form::new([
        "when", "standing", "red", "batch", "lane", "commits", "culprit", "with", "without",
        "revert",
    ]);

    /// How `culprit` stands, `rows` the table's rows, `now` in seconds
    /// since the epoch: automatic where proven and fewer than
    /// [`AUTOMATIC_A_DAY`] automatic ones were written this day (UTC).
    #[must_use]
    pub fn standing(culprit: &Culprit, rows: &[[String; 10]], now: u64) -> Standing {
        let day = now / 86_400;
        let today = rows
            .iter()
            .filter(|[when, standing, ..]| {
                when.parse::<u64>().is_ok_and(|when| when / 86_400 == day)
                    && standing == Standing::Automatic.word()
            })
            .count();
        if culprit.proven() && today < AUTOMATIC_A_DAY {
            Standing::Automatic
        } else {
            Standing::Proposed
        }
    }

    /// The row of `culprit` of `red`, standing so, at `now`, prepared as
    /// the commit `revert` where it could be.
    #[must_use]
    pub fn row(
        culprit: &Culprit,
        red: &str,
        standing: Standing,
        now: u64,
        revert: Option<&str>,
    ) -> [String; 10] {
        [
            now.to_string(),
            standing.word().to_owned(),
            red.to_owned(),
            culprit.batch.clone(),
            culprit
                .block
                .as_ref()
                .map_or_else(|| "-".to_owned(), |block| block.lane.clone()),
            culprit.reverted().join(" "),
            culprit.commits.join(" "),
            format!("{}/{}", culprit.red_with, culprit.runs),
            format!("{}/{}", culprit.green_without, culprit.runs),
            revert.unwrap_or("-").to_owned(),
        ]
    }
}

/// What a finding is, as a person reads it.
#[must_use]
pub fn said(found: &Found, test: &str) -> String {
    match found {
        Found::Chance { end, reds, runs } => format!(
            "{test}: chance -- it failed {reds} of {runs} runs on {end}; never bisected, nothing \
             proposed to revert without every run red"
        ),
        Found::World => format!(
            "{test}: the world's red -- the green end fails it now too, every run: a change \
             outside the tree (an advisory snapshot, a toolchain's release), mended forward and \
             never reverted"
        ),
        Found::Unjudged { why } => format!("{test}: not judged -- {why}"),
        Found::Culprit(culprit) => format!(
            "{test}: the culprit {} of the batch {}{}, red with it {}/{} and green without it \
             ({}) {}/{}: {}",
            culprit.commits.join(" "),
            culprit.batch,
            culprit
                .block
                .as_ref()
                .map_or_else(String::new, |block| format!(
                    ", the block of {}",
                    block.lane
                )),
            culprit.red_with,
            culprit.runs,
            culprit.without,
            culprit.green_without,
            culprit.runs,
            if culprit.proven() {
                "proven"
            } else {
                "unproven: proposed to the duty, never reverted on this"
            }
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};

    use super::{
        AUTOMATIC_A_DAY, Batch, Block, Culprit, Error, Found, Predicate, Probed, RUNS, Reverts,
        Standing, Trees, bisect, said,
    };

    /// Trees that are their commits' names, each laid counted.
    #[derive(Default)]
    struct Named {
        laid: Vec<String>,
        removed: usize,
        refused: Vec<String>,
    }

    impl Trees for Named {
        fn laid(&mut self, commit: &str) -> Result<PathBuf, Error> {
            if self.refused.iter().any(|refused| refused == commit) {
                return Err(Error::Refused {
                    asked: "worktree add".to_owned(),
                    said: "refused".to_owned(),
                });
            }
            self.laid.push(commit.to_owned());
            Ok(PathBuf::from(commit))
        }

        fn removed(&mut self, _: &Path) {
            self.removed += 1;
        }
    }

    /// A test that fails from the commit at `from` on, by the order of
    /// `order`; commits in `unbuilt` are unjudged; `world` makes every
    /// commit red; `flaky` makes the first probe of each commit green, and
    /// `green_red_once` the green end's first probe red; `runs` is how
    /// often a commit is run each way.
    struct Planted {
        order: BTreeMap<String, usize>,
        from: usize,
        unbuilt: Vec<String>,
        world: bool,
        flaky: bool,
        green_red_once: bool,
        runs: u32,
        probed: BTreeMap<String, u32>,
    }

    impl Predicate for Planted {
        fn said(&self) -> String {
            "the planted test fails".to_owned()
        }

        fn judge(&mut self, commit: &str, tree: &Path) -> Probed {
            assert_eq!(tree, Path::new(commit), "a tree of its own commit");
            let times = self.probed.entry(commit.to_owned()).or_default();
            *times += 1;
            if self.unbuilt.iter().any(|unbuilt| unbuilt == commit) {
                return Probed::Unjudged("the tree does not build".to_owned());
            }
            if self.flaky && *times == 1 {
                return Probed::Green;
            }
            if self.green_red_once && commit == "g" && *times == 1 {
                return Probed::Red;
            }
            if self.world || self.order[commit] >= self.from {
                Probed::Red
            } else {
                Probed::Green
            }
        }

        fn runs(&self) -> u32 {
            self.runs
        }
    }

    /// Eight batches of eight commits after `g`, each batch two blocks of
    /// four: `c<batch>-<commit>`.
    fn history() -> (Vec<Batch>, BTreeMap<String, usize>) {
        let mut order = BTreeMap::from([("g".to_owned(), 0)]);
        let mut batches = Vec::new();
        for batch in 0..8 {
            let commits: Vec<String> = (0..8).map(|commit| format!("c{batch}-{commit}")).collect();
            for (index, commit) in commits.iter().enumerate() {
                order.insert(commit.clone(), 1 + batch * 8 + index);
            }
            batches.push(Batch {
                top: commits[7].clone(),
                blocks: vec![
                    Block {
                        lane: format!("lane{batch}a"),
                        commits: commits[..4].to_vec(),
                    },
                    Block {
                        lane: format!("lane{batch}b"),
                        commits: commits[4..].to_vec(),
                    },
                ],
                commits,
            });
        }
        (batches, order)
    }

    fn planted(order: BTreeMap<String, usize>, culprit: &str) -> Planted {
        Planted {
            from: order[culprit],
            order,
            unbuilt: Vec::new(),
            world: false,
            flaky: false,
            green_red_once: false,
            runs: RUNS,
            probed: BTreeMap::new(),
        }
    }

    /// Verifies: the study landingdesign §3.7 -- the culprit bisected over
    /// the landed batches and within the batch to its block's commits,
    /// proven by red with it and green without it five times each.
    /// Technique: a planted culprit inside the third of eight batches of
    /// eight, every commit in a fresh tree removed after. Oracle: the
    /// planted commit, its block, and the count of probes a halving takes
    /// (the ends' five and one, three over the tops, three within the
    /// batch, and the proof's ten).
    #[test]
    fn a_planted_culprit_inside_the_third_batch_is_found_and_proven() {
        let (batches, order) = history();
        let mut trees = Named::default();
        let mut predicate = planted(order, "c2-5");
        let found = bisect(&mut trees, &mut predicate, "g", &batches);
        let culprit = found.culprit().expect("a culprit");
        assert_eq!(culprit.commits, ["c2-5"]);
        assert_eq!(culprit.without, "c2-4");
        assert_eq!(culprit.batch, "c2-7");
        assert_eq!(
            culprit.block.as_ref().map(|block| block.lane.as_str()),
            Some("lane2b")
        );
        assert_eq!(culprit.reverted(), ["c2-4", "c2-5", "c2-6", "c2-7"]);
        assert!(culprit.proven());
        assert_eq!(trees.laid.len(), trees.removed);
        assert_eq!(trees.laid.len(), 5 + 1 + 3 + 3 + 2 * RUNS as usize);
        assert!(said(&found, "a/lib/t").contains("proven"));
        // A deterministic red -- a build, the docs, a replay -- is run once
        // each way: the ends' one and one, the halvings, and the proof's
        // two (the coordinator's ruling of 2026-12-29, point 5).
        let (batches, order) = history();
        let mut trees = Named::default();
        let mut predicate = planted(order, "c2-5");
        predicate.runs = 1;
        let found = bisect(&mut trees, &mut predicate, "g", &batches);
        let culprit = found.culprit().expect("a culprit");
        assert_eq!(
            (culprit.commits.as_slice(), culprit.runs),
            (["c2-5".to_owned()].as_slice(), 1)
        );
        assert!(culprit.proven());
        assert_eq!(trees.laid.len(), 1 + 1 + 3 + 3 + 2);
        assert!(said(&found, "job:docs/rules").contains("red with it 1/1"));
    }

    /// Verifies: a culprit that is a batch's first commit, or the first
    /// batch's, is found against the green before it. Technique: boundary
    /// of the batches and of a batch's commits. Oracle: the planted
    /// commit.
    #[test]
    fn a_culprit_at_either_edge_is_found() {
        // A batch whose commits leave its top out: the top searched last.
        let (mut batches, order) = history();
        batches[7].commits.pop();
        let found = bisect(
            &mut Named::default(),
            &mut planted(order, "c7-7"),
            "g",
            &batches,
        );
        assert_eq!(
            found.culprit().map(|culprit| culprit.commits.clone()),
            Some(vec!["c7-7".to_owned()])
        );
        for (culprit, without) in [("c0-0", "g"), ("c5-0", "c4-7"), ("c7-7", "c7-6")] {
            let (batches, order) = history();
            let found = bisect(
                &mut Named::default(),
                &mut planted(order, culprit),
                "g",
                &batches,
            );
            let found = found.culprit().expect("a culprit");
            assert_eq!(
                (found.commits[0].as_str(), found.without.as_str()),
                (culprit, without)
            );
        }
    }

    /// Verifies: no revert is proposed without the five runs -- a test
    /// that does not fail each time on the red end is chance, never
    /// bisected; a red the green end shows now too is the world's.
    /// Technique: state transition of the order of proof (its first two
    /// steps). Oracle: landingdesign §3.7 and the brief's tests (a
    /// flaky test, a red of the world).
    #[test]
    fn a_flaky_test_and_a_red_of_the_world_are_never_bisected() {
        let (batches, order) = history();
        let mut flaky = planted(order.clone(), "c2-5");
        flaky.flaky = true;
        let found = bisect(&mut Named::default(), &mut flaky, "g", &batches);
        assert_eq!(
            found,
            Found::Chance {
                end: "c7-7".to_owned(),
                reds: RUNS - 1,
                runs: RUNS
            }
        );
        assert_eq!(flaky.probed.len(), 1, "only the red end is run");
        assert!(said(&found, "a/lib/t").contains("never bisected"));
        let mut world = planted(order.clone(), "c2-5");
        world.world = true;
        assert_eq!(world.said(), "the planted test fails");
        let found = bisect(&mut Named::default(), &mut world, "g", &batches);
        assert_eq!(found, Found::World);
        assert_eq!(found.culprit(), None);
        assert_eq!(world.probed.len(), 2, "only the two ends are run");
        assert!(said(&found, "a/lib/t").contains("never reverted"));
        // The green end failing some of its runs: chance there.
        let mut green = planted(order, "c2-5");
        green.green_red_once = true;
        let found = bisect(&mut Named::default(), &mut green, "g", &batches);
        assert_eq!(
            found,
            Found::Chance {
                end: "g".to_owned(),
                reds: 0,
                runs: RUNS
            }
        );
        assert!(said(&found, "a/lib/t").contains("runs on g"));
    }

    /// Verifies: only a verdict counts -- an unjudged commit is passed
    /// over and named with the culprit where it cannot be told from it,
    /// and an end that cannot be judged decides nothing. Technique: error
    /// guessing (commits that do not build, a tree that cannot be laid).
    /// Oracle: the coordinator's addendum of 2026-12-28 05:19, points 1
    /// and 3.
    #[test]
    fn an_unjudged_commit_is_passed_over_and_never_decides() {
        let (batches, order) = history();
        let mut predicate = planted(order.clone(), "c2-5");
        predicate.unbuilt = vec!["c2-4".to_owned()];
        let found = bisect(&mut Named::default(), &mut predicate, "g", &batches);
        let culprit = found.culprit().expect("a culprit");
        // The commit before it could not be judged: it cannot be told from
        // the culprit, and is named with it; the green without them both
        // is the one before.
        assert_eq!(culprit.commits, ["c2-4", "c2-5"]);
        assert_eq!(culprit.without, "c2-3");
        assert_eq!(
            culprit.block.as_ref().map(|block| block.lane.as_str()),
            Some("lane2b")
        );
        assert!(culprit.proven());
        // Unjudged commits just before the culprit stay among it.
        let mut predicate = planted(order.clone(), "c2-5");
        predicate.unbuilt = vec!["c2-3".to_owned(), "c2-4".to_owned()];
        predicate.from = order["c2-3"];
        let found = bisect(&mut Named::default(), &mut predicate, "g", &batches);
        let culprit = found.culprit().expect("a culprit");
        assert_eq!(culprit.commits, ["c2-3", "c2-4", "c2-5"]);
        assert_eq!(culprit.without, "c2-2");
        assert_eq!(
            culprit.block.as_ref().map(|block| block.lane.as_str()),
            None,
            "the candidates span two blocks"
        );
        assert_eq!(culprit.reverted(), ["c2-3", "c2-4", "c2-5"]);
        assert!(
            !culprit.proven(),
            "commits of two blocks are never reverted on it"
        );
        assert!(said(&found, "a/lib/t").contains("unproven"));
        // A batch whose top cannot be judged: its commits are searched with
        // the red batch's, never passed over as green.
        let mut predicate = planted(order.clone(), "c1-5");
        predicate.unbuilt = vec!["c1-7".to_owned()];
        let found = bisect(&mut Named::default(), &mut predicate, "g", &batches);
        let culprit = found.culprit().expect("a culprit");
        assert_eq!(
            (
                culprit.commits.as_slice(),
                culprit.without.as_str(),
                culprit.batch.as_str()
            ),
            (["c1-5".to_owned()].as_slice(), "c1-4", "c1-7")
        );
        assert!(culprit.proven());
        // An end that cannot be laid decides nothing.
        let mut trees = Named {
            refused: vec!["g".to_owned()],
            ..Named::default()
        };
        let found = bisect(&mut trees, &mut planted(order, "c2-5"), "g", &batches);
        assert!(matches!(&found, Found::Unjudged { why } if why.starts_with("the green end g")));
        assert!(said(&found, "a/lib/t").contains("not judged"));
        assert!(matches!(
            bisect(
                &mut Named::default(),
                &mut planted(history().1, "c2-5"),
                "g",
                &[]
            ),
            Found::Unjudged { .. }
        ));
    }

    /// Verifies: at most four reverts a day on the engine's proof alone,
    /// and an unproven culprit is always proposed. Technique: boundary at
    /// the fourth of a day and the day's turn; partition of proven and
    /// unproven. Oracle: landingdesign §3.7.
    #[test]
    fn at_most_four_automatic_reverts_a_day() {
        let culprit = Culprit {
            batch: "c2-7".to_owned(),
            commits: vec!["c2-5".to_owned()],
            without: "c2-4".to_owned(),
            block: None,
            red_with: RUNS,
            green_without: RUNS,
            runs: RUNS,
        };
        let day = 20_000 * 86_400;
        let mut table = Vec::new();
        for written in 0..AUTOMATIC_A_DAY {
            assert_eq!(
                Reverts::standing(&culprit, &table, day + 10),
                Standing::Automatic,
                "{written}"
            );
            table.push(Reverts::row(
                &culprit,
                "a/lib/t",
                Standing::Automatic,
                day + 1,
                None,
            ));
        }
        assert_eq!(
            Reverts::standing(&culprit, &table, day + 10),
            Standing::Proposed
        );
        assert_eq!(
            Reverts::row(
                &culprit,
                "a/lib/t",
                Standing::Proposed,
                day + 10,
                Some("r1")
            )[1..2],
            ["proposed".to_owned()]
        );
        assert_eq!(
            [Standing::Automatic, Standing::Proposed].map(Standing::said),
            ["written for the queue's head", "proposed to the duty"]
        );
        assert_eq!(
            Reverts::standing(&culprit, &table, day + 86_400),
            Standing::Automatic
        );
        let unproven = Culprit {
            green_without: RUNS - 1,
            ..culprit.clone()
        };
        assert_eq!(Reverts::standing(&unproven, &[], day), Standing::Proposed);
        assert_eq!(
            Reverts::FORM
                .write(
                    Reverts::row(&culprit, "a/lib/t", Standing::Automatic, 5, Some("r1"))
                        .each_ref()
                        .map(String::as_str)
                )
                .expect("written"),
            "5\tautomatic\ta/lib/t\tc2-7\t-\tc2-5\tc2-5\t5/5\t5/5\tr1"
        );
    }
}
