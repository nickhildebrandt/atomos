// SPDX-License-Identifier: Apache-2.0

//! What a daemon says, told a line per claim as each answer arrives and counted
//! across a boot; and the operator's tests left to the prober, asked once each
//! (Q-186).

use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::{Result, bail};
use atomos_output::{Outcome, Output};

use super::breaking::A_TEST;
use super::connections::Windows;
use super::report::{Answer, Broken};
use super::running::WIRES;
use super::{Carried, Told, qemu, report};

/// The step that asks the operator's tests the image leaves to the prober,
/// where a prober runs and the image carries any of the operator's tests.
pub(super) fn operators_step(
    route: &atomos_output::Route,
    carried: &Carried,
    prober: Option<&qemu::Machine<'_>>,
) -> Option<usize> {
    prober
        .filter(|_| report::tests_in(&carried.claims))
        .map(|_| route.add("Ask the prober the operator's tests it asks, once each"))
}

/// The operator's tests the image's daemon left to the prober (Q-186),
/// asked on the prober's line once each -- now that the machine has answered
/// for itself, which is when it has come up: the lines the prober answered
/// them with, each told as it comes, and where the captures of the
/// machine's cards stood around each kept in `windows`.
pub(super) fn asked_once(
    output: &Output,
    prober: &mut qemu::Running,
    image_said: &str,
    (counting, windows): (Option<&Counting>, &mut Windows),
) -> Result<String> {
    let mut telling = Telling::new(output, |line: &str| answer_told(line, "TESTD probed "));
    if let Some(counting) = counting {
        telling = telling.counted(counting);
    }
    let mut said = String::new();
    for id in report::left_to_the_prober(image_said) {
        let line = windows.around(&id, || {
            prober.told(&format!("ask {id}"), A_TEST, |line| {
                report::answered(line, "TESTD probed ").is_some_and(|claim| claim.id == id)
            })
        })?;
        said.push_str(&line);
        said.push('\n');
        telling.heard(&said);
    }
    Ok(said)
}

/// What a daemon says, told a line per claim as each answer arrives (round
/// 14's proposals for the user's side): what holds, what does not and why,
/// what is not built -- or, on a run that breaks them, how each came out of
/// being broken. The summary at the end is the whole of it again.
pub(super) struct Telling<'a, F> {
    output: &'a Output,
    /// What one line of the daemon's tells, if anything.
    told_by: F,
    /// How much of what it said has been read: whole lines, up to here.
    read: usize,
    /// Each claim's answer as it was told, so that a line the journal says
    /// again is told once -- and a claim answered again, differently, is
    /// told again.
    told: BTreeMap<String, (Outcome, String)>,
    /// How many of how many are told, where they are counted.
    counting: Option<&'a Counting>,
}

/// How many claims of how many are told, across every telling of one boot
/// (round 15's 3.2): each the first time it is told.
pub(super) struct Counting {
    told: std::cell::Cell<usize>,
    of: usize,
}

impl Counting {
    /// None told yet of `of`, which is said: each claim as it is answered.
    pub(super) fn said(output: &Output, of: usize) -> Self {
        Self::saying(output, of, "answered")
    }

    /// None told yet of `of`, which is said: each claim as it is `done`.
    pub(super) fn saying(output: &Output, of: usize, done: &str) -> Self {
        output.note(&format!("{of} claims, each said as it is {done}"));
        Self {
            told: std::cell::Cell::new(0),
            of,
        }
    }

    /// `what`, told as the next of how many there are.
    pub(super) fn next(&self, what: &str) -> String {
        self.told.set(self.told.get() + 1);
        format!("{what} {} of {}", self.told.get(), self.of)
    }
}

/// How many claims the machines answer of what `carried` claims (round
/// 15's 3.2): every one but those `left` out and those the run answers
/// itself -- what crossed the wires, and each file the build wrote.
pub(super) fn answered_by_the_machines(
    carried: &Carried,
    left: &BTreeMap<String, String>,
) -> usize {
    carried
        .claims
        .lines()
        .map(|line| line.split('\t').collect::<Vec<_>>())
        .filter(|fields| {
            fields
                .first()
                .is_some_and(|id| !left.contains_key(*id) && *id != WIRES)
                && fields.get(3) != Some(&"artefact")
        })
        .count()
}

impl<'a, F: Fn(&str) -> Option<Told>> Telling<'a, F> {
    /// A telling on `output`, each line of what a daemon says read by `told_by`.
    pub(super) fn new(output: &'a Output, told_by: F) -> Self {
        Self {
            output,
            told_by,
            read: 0,
            told: BTreeMap::new(),
            counting: None,
        }
    }

    /// This, each claim told the first time with how many of how many it is.
    pub(super) fn counted(self, counting: &'a Counting) -> Self {
        Self {
            counting: Some(counting),
            ..self
        }
    }

    /// Tell what is new in `said`, all the daemon has said so far.
    pub(super) fn heard(&mut self, said: &str) {
        let whole = said.rfind('\n').map_or(0, |end| end + 1);
        for line in said.get(self.read..whole).unwrap_or_default().lines() {
            let Some(told) = (self.told_by)(line) else {
                continue;
            };
            let now = (told.outcome, told.why);
            if self.told.get(&told.id) == Some(&now) {
                continue;
            }
            let what = match self.counting {
                Some(counting) if !self.told.contains_key(&told.id) => counting.next(&told.what),
                _ => told.what,
            };
            self.output.outcome(now.0, &what, &now.1);
            self.told.insert(told.id, now);
        }
        self.read = self.read.max(whole);
    }
}

/// What a line of a daemon's answers tells, where it begins with `prefix`:
/// a claim not asked there is told by whoever asks it.
pub(super) fn answer_told(line: &str, prefix: &str) -> Option<Told> {
    let claim = report::answered(line, prefix)?;
    let (outcome, why) = match claim.answer {
        Answer::Held => (Outcome::Held, String::new()),
        Answer::Failed(why) => (Outcome::Failed, why),
        Answer::Unbuilt(why) => (Outcome::Unbuilt, why),
        Answer::Unasked(_) => return None,
    };
    Some(Told {
        what: format!("{} [{}]", claim.id, claim.origin),
        id: claim.id,
        outcome,
        why,
    })
}

/// What a line of the breaking run tells (Q-230): a claim that failed while
/// broken and held again once mended is as it should be.
pub(super) fn broken_told(line: &str) -> Option<Told> {
    let claim = report::broken(line)?;
    let (outcome, why) = match claim.broken {
        Broken::Failed => (Outcome::Held, String::new()),
        Broken::Held(why) | Broken::Unmended(why) => (Outcome::Failed, why),
        Broken::None(why) => (Outcome::Unbuilt, why),
    };
    Some(Told {
        what: format!("{} [{}]", claim.id, claim.origin),
        id: claim.id,
        outcome,
        why,
    })
}

/// Wait until a machine's daemon has said what `done` looks for -- or that it
/// can ask nothing, which ends what it says as surely and is an error. `done`
/// is asked of all it has said each time it has said more.
pub(super) fn last_said(
    running: &mut qemu::Running,
    machine: &str,
    waiting_for: &str,
    patience: Duration,
    prefix: &str,
    mut done: impl FnMut(&str) -> bool,
) -> Result<String> {
    let said = running.until(waiting_for, patience, |said| {
        done(said) || report::could_not(said, prefix).is_some()
    })?;
    match report::could_not(&said, prefix) {
        Some(why) => bail!("{machine} could ask nothing: {why}"),
        None => Ok(said),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    #[test]
    fn each_claim_is_counted_once_as_it_is_first_told() {
        // Round 15's 3.2: each claim told with how many of how many it is,
        // once -- a line the journal says again is no claim more, and a claim
        // answered again, differently, is told again but not counted again.
        let output = atomos_output::Output::new(false);
        let counting = super::Counting::said(&output, 3);
        let mut telling =
            super::Telling::new(&output, |line: &str| super::answer_told(line, "TESTD "))
                .counted(&counting);
        telling.heard("TESTD ok a:one [a:1]\nTESTD ok a:two [a:2]\nTESTD ok a:one [a:1]\n");
        assert_eq!(counting.told.get(), 2);
        telling.heard(
            "TESTD ok a:one [a:1]\nTESTD ok a:two [a:2]\nTESTD ok a:one [a:1]\nTESTD failed \
             a:two [a:2]\tno\nTESTD ok a:three [a:3]\n",
        );
        assert_eq!(counting.told.get(), 3);
    }

    #[test]
    fn each_claim_broken_is_counted_once_wherever_it_was_broken() {
        // The breaking run counts what the prober broke from the networks
        // and what the image broke inside as one: each once, as it is told.
        let output = atomos_output::Output::new(false);
        let counting = super::Counting::saying(&output, 3, "broken");
        assert_eq!(counting.next("a:one [a:1]"), "a:one [a:1] 1 of 3");
        let mut telling = super::Telling::new(&output, super::broken_told).counted(&counting);
        telling.heard(
            "TESTD broken failed a:two [a:2]\nTESTD broken held a:three [a:3]\tit held\n\
             TESTD broken failed a:two [a:2]\n",
        );
        assert_eq!(counting.told.get(), 3);
    }

    #[test]
    fn the_machines_answer_every_claim_but_those_left_out_and_those_the_run_answers() {
        // Technique: equivalence partitioning over a claim -- one a machine
        // answers, one left out, the wires' that the run answers from its
        // captures, and a file the build wrote. Oracle: round 15's 3.2, the
        // count `answered_by_the_machines` documents.
        let claims = format!(
            "base:a/one\t1\tbase\tfile-contains\t/etc/a\ta\n\
             base:a/two\t2\tbase\tfile-contains\t/etc/b\tb\n\
             {}\t3\tbase\tcaptured\n\
             base:a/three\t4\tbase\tartefact\tbill.json\n",
            super::WIRES
        );
        let carried = super::super::tests::wired("", &claims, Vec::new());
        let left = BTreeMap::from([("base:a/two".to_owned(), "--leave-out base:a/two".to_owned())]);
        assert_eq!(super::answered_by_the_machines(&carried, &left), 1);
        assert_eq!(
            super::answered_by_the_machines(&carried, &BTreeMap::new()),
            2
        );
    }
}
