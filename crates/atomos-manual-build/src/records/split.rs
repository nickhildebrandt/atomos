// SPDX-License-Identifier: Apache-2.0

//! Two records of a test split: every second of what the test's time
//! differs by in exactly one of new, slower, quicker, gone and unexplained
//! (the module above says each), which add up to it by construction.
//!
//! A holder of claims ([`Part::within`]) is split by its claims where both
//! records broke it into them, and else as one part, whole: a record whose
//! consoles could not be read -- a green gate's, which brings none home --
//! is compared holder by holder, never claim against holder.

use std::fmt::Write as _;

use atomos_test_record::qemu::timeline::{SHORTEST, UNSAID_SPREAD};

use super::parts::{Part, Parts, Ran, Waited};

/// The least a named part must grow or shrink by to be slower or quicker: a
/// tenth of a second, the resolution a history keeps a time in.
pub(crate) const NOTICED: f64 = 0.1;

/// A part of both records and its seconds in each: the landed run's, this
/// run's.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Both {
    /// What it was.
    pub(crate) name: String,
    /// Its seconds in the landed run.
    pub(crate) landed: f64,
    /// Its seconds in this run.
    pub(crate) now: f64,
}

/// What a test's time differs by from the landed run's, and where it went.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Split {
    /// The test's seconds in the landed run.
    pub(crate) landed: f64,
    /// Its seconds in this run.
    pub(crate) now: f64,
    /// The named parts only this run has, each and its seconds, the
    /// largest first.
    pub(crate) new: Vec<(String, f64)>,
    /// The named parts of both that grew beyond their noise, the most grown
    /// first.
    pub(crate) slower: Vec<Both>,
    /// The named parts of both that shrank beyond their noise, the most
    /// shrunk first.
    pub(crate) quicker: Vec<Both>,
    /// The named parts only the landed run has, the largest first.
    pub(crate) gone: Vec<(String, f64)>,
    /// What the rests differ by, and the named parts within their noise.
    pub(crate) unexplained: f64,
    /// Where the landed run ran, and its load.
    pub(crate) landed_ran: Ran,
    /// Where this run ran, and its load.
    pub(crate) now_ran: Ran,
    /// What of either record could not be read.
    pub(crate) unread: Vec<String>,
}

impl Split {
    /// What its parts that are new add up to.
    #[must_use]
    pub(crate) fn new_seconds(&self) -> f64 {
        self.new.iter().map(|(_, seconds)| seconds).sum()
    }

    /// What its slower parts grew by together.
    #[must_use]
    pub(crate) fn slower_seconds(&self) -> f64 {
        self.slower.iter().map(|both| both.now - both.landed).sum()
    }

    /// What its quicker parts shrank by together, and its gone parts took:
    /// what this run was spared.
    #[must_use]
    pub(crate) fn spared_seconds(&self) -> f64 {
        self.quicker
            .iter()
            .map(|both| both.landed - both.now)
            .chain(self.gone.iter().map(|(_, seconds)| *seconds))
            .sum()
    }

    /// Its one line: what the time differs by and its split, and the first
    /// of what could not be read, where anything could not, with how many
    /// more.
    #[must_use]
    pub(crate) fn summary(&self) -> String {
        let mut summary = format!(
            "{:.1} s landed, {:.1} s now, {:+.1} s: new {:+.1} s, slower {:+.1} s, quicker or \
             gone {:+.1} s, unexplained {:+.1} s",
            self.landed,
            self.now,
            self.now - self.landed,
            self.new_seconds(),
            self.slower_seconds(),
            -self.spared_seconds(),
            self.unexplained
        );
        if let Some(first) = self.unread.first() {
            let _ = write!(summary, "; unread: {first}");
            if self.unread.len() > 1 {
                let _ = write!(summary, ", and {} more", self.unread.len() - 1);
            }
        }
        summary
    }

    /// The split in full: its summary, then each kind's parts by name, every
    /// one, where each run ran and the load it met, and what could not be
    /// read.
    #[must_use]
    pub(crate) fn said(&self) -> String {
        let mut said = self.summary();
        let mut kind = |title: &str, lines: Vec<String>| {
            if lines.is_empty() {
                return;
            }
            let _ = write!(said, "\n  {title}:");
            for line in lines {
                let _ = write!(said, "\n    {line}");
            }
        };
        let alone = |parts: &[(String, f64)]| {
            parts
                .iter()
                .map(|(name, seconds)| format!("{name}: {seconds:.1} s"))
                .collect()
        };
        let both = |parts: &[Both]| {
            parts
                .iter()
                .map(|both| {
                    format!(
                        "{}: {:.1} s to {:.1} s, {:+.1} s",
                        both.name,
                        both.landed,
                        both.now,
                        both.now - both.landed
                    )
                })
                .collect()
        };
        kind("new", alone(&self.new));
        kind("slower", both(&self.slower));
        kind("quicker", both(&self.quicker));
        kind("gone", alone(&self.gone));
        let _ = write!(
            said,
            "\n  where: landed {}; now {}",
            ran_said(&self.landed_ran, self.landed),
            ran_said(&self.now_ran, self.now)
        );
        for line in &self.unread {
            let _ = write!(said, "\n  unread: {line}");
        }
        said
    }
}

/// Where a run ran and what it met over its `took` seconds, said.
fn ran_said(ran: &Ran, took: f64) -> String {
    let host = ran.host.as_deref().unwrap_or("an unnamed host");
    let processors = ran.processors.map_or_else(String::new, |processors| {
        format!(", {processors} processors")
    });
    // A test whole of no time is taken as the judge takes a time of
    // nought.
    let took = took.max(SHORTEST);
    let share = |waited: Option<f64>| {
        waited.map_or_else(
            || "unread".to_owned(),
            |waited| format!("{:.1} %", 100.0 * waited / took),
        )
    };
    let waited = |waited: &Waited| {
        format!(
            "a processor {}, the disks {}, memory {}",
            share(waited.processors),
            share(waited.disks),
            share(waited.memory)
        )
    };
    let test = ran.test_waited.as_ref().map_or_else(
        || "; the test in no run's groups".to_owned(),
        |test| format!("; the test's tasks waited for {}", waited(test)),
    );
    format!(
        "on {host}{processors}: its tasks waited for {} of the test's time{test}",
        waited(&ran.host_waited)
    )
}

/// How far `now` lies from `landed`, a named part of both: `Some(true)`
/// grown beyond its noise, `Some(false)` shrunk beyond it, none within it --
/// by [`NOTICED`] at least, and by more than the judge's spread where a
/// machine has said none, in the logarithm.
fn beyond(landed: f64, now: f64) -> Option<bool> {
    let spread = UNSAID_SPREAD;
    let logarithm = |seconds: f64| seconds.max(SHORTEST).ln();
    let away = logarithm(now) - logarithm(landed);
    if now - landed >= NOTICED && away > spread {
        Some(true)
    } else if landed - now >= NOTICED && -away > spread {
        Some(false)
    } else {
        None
    }
}

/// The split of `now`, a test's record in this run, against `landed`, its
/// record in the landed run.
#[must_use]
pub(crate) fn split(landed: &Parts, now: &Parts) -> Split {
    let mut split = Split {
        landed: landed.took,
        now: now.took,
        new: Vec::new(),
        slower: Vec::new(),
        quicker: Vec::new(),
        gone: Vec::new(),
        unexplained: 0.0,
        landed_ran: landed.ran.clone(),
        now_ran: now.ran.clone(),
        unread: landed
            .unread
            .iter()
            .map(|line| format!("landed: {line}"))
            .chain(now.unread.iter().map(|line| format!("now: {line}")))
            .collect(),
    };
    let explained = placed(&mut split, &landed.parts, &now.parts);
    split.unexplained = (now.took - landed.took) - explained;
    let largest = |one: &(String, f64), other: &(String, f64)| other.1.total_cmp(&one.1);
    split.new.sort_by(largest);
    split.gone.sort_by(largest);
    split
        .slower
        .sort_by(|one, other| (other.now - other.landed).total_cmp(&(one.now - one.landed)));
    split
        .quicker
        .sort_by(|one, other| (other.landed - other.now).total_cmp(&(one.landed - one.now)));
    split
}

/// The named parts of `now` and `landed`, one level of a record, each put in
/// its place in `split` -- a holder both broke into its claims by them, a
/// level down -- and what they explain of the difference.
fn placed(split: &mut Split, landed: &[Part], now: &[Part]) -> f64 {
    let mut explained = 0.0;
    for part in now.iter().filter(|part| part.named) {
        match landed.iter().find(|known| known.name == part.name) {
            None => {
                split.new.push((part.name.clone(), part.seconds));
                explained += part.seconds;
            }
            Some(before) if !before.within.is_empty() && !part.within.is_empty() => {
                explained += placed(split, &before.within, &part.within);
            }
            Some(before) => {
                let both = Both {
                    name: part.name.clone(),
                    landed: before.seconds,
                    now: part.seconds,
                };
                match beyond(before.seconds, part.seconds) {
                    Some(true) => {
                        explained += both.now - both.landed;
                        split.slower.push(both);
                    }
                    Some(false) => {
                        explained += both.now - both.landed;
                        split.quicker.push(both);
                    }
                    None => {}
                }
            }
        }
    }
    for part in landed.iter().filter(|part| part.named) {
        if !now.iter().any(|known| known.name == part.name) {
            split.gone.push((part.name.clone(), part.seconds));
            explained -= part.seconds;
        }
    }
    explained
}
