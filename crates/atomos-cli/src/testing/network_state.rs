// SPDX-License-Identifier: Apache-2.0

//! The machine's side of a claim the prober said failed (docs/boot/testd.md,
//! "The prober's state beside a failure"): the prober says what it held
//! before the failed claim's own line, and the machine under test is asked
//! on its line, as soon as that line is heard, for what its network holds
//! at that moment (`network`) -- the rule that counted the packet, the set
//! that holds its sender, how full its connection table is, its
//! neighbours. Both answers stay in the machines' consoles, which the run
//! keeps. A machine that could not say it is no failure of the run's: the
//! claim already failed, and the run notes why its side is missing.

use std::collections::BTreeSet;
use std::time::Duration;

use atomos_output::Output;
use atomos_test_world::answer::{Answer, Speaker, Verdict};

use super::Told;
use super::qemu::Asked;
use super::record::Listening;
use super::telling::{Counting, Telling, answers_of};

/// How long the machine has to say what its network holds: a gateway's
/// ruleset with its sets' elements, printed and written down the line.
pub(crate) const SAYING: Duration = Duration::from_secs(30);

/// The prober's answers told as they are heard, and the machine asked for
/// its side of each claim among them that failed asked from a network:
/// once each, as the prober's console is heard again and again while it
/// grows -- and no more once it did not answer, so that a machine that
/// cannot say it costs the prober's patience one wait, not one a claim.
pub(super) struct ProberTelling<'a, F> {
    telling: Telling<'a, F>,
    output: &'a Output,
    /// The claims the machine was asked for already, by id.
    asked: BTreeSet<String>,
    /// How much of the prober's console was read: its whole lines.
    read: usize,
    /// Whether the machine did not answer once.
    silent: bool,
}

/// The prober's answers told on `output` -- counted and listened to as
/// [`answers_of`] has them -- and the machine asked beside each failure.
pub(super) fn prober_answers<'a>(
    output: &'a Output,
    counted: (&'a Counting, Option<Listening<'a>>),
) -> ProberTelling<'a, impl Fn(&str) -> Option<Told>> {
    ProberTelling {
        telling: answers_of(output, Speaker::Prober, counted),
        output,
        asked: BTreeSet::new(),
        read: 0,
        silent: false,
    }
}

impl<F: Fn(&str) -> Option<Told>> ProberTelling<'_, F> {
    /// What the prober `said` so far told, and `image` asked for what its
    /// network holds once for each claim its whole lines say failed asked
    /// from a network that it was not asked for before -- noted where it
    /// could not say it, and for each claim after that.
    pub(super) fn heard(&mut self, said: &str, image: &mut dyn Asked) {
        self.telling.heard(said);
        for why in self.asked_beside(said, image) {
            self.output.note(&why);
        }
    }

    /// `image` asked for its side of each new failure in `said`: why not,
    /// for each it was not.
    fn asked_beside(&mut self, said: &str, image: &mut dyn Asked) -> Vec<String> {
        let whole = &said[..said.rfind('\n').map_or(0, |end| end + 1)];
        let fresh = whole.get(self.read..).unwrap_or_default();
        self.read = whole.len();
        let mut unsaid = Vec::new();
        for id in failed_across(fresh) {
            if !self.asked.insert(id.clone()) {
                continue;
            }
            if self.silent {
                unsaid.push(format!(
                    "the machine was not asked what its network held as {id} failed: it did \
                     not answer before"
                ));
                continue;
            }
            if let Err(why) = image.told("network", SAYING, &|line| {
                line.contains("TESTD network done")
            }) {
                self.silent = true;
                unsaid.push(format!(
                    "the machine did not say what its network held as {id} failed: {why:#}"
                ));
            }
        }
        unsaid
    }
}

/// The claims `said` says the prober asked from a network and found
/// failed, each by its id, in the order said.
fn failed_across(said: &str) -> Vec<String> {
    said.lines()
        .filter_map(Answer::read)
        .filter(|answer| {
            answer.speaker == Speaker::Prober
                && answer.verdict == Verdict::Failed
                && answer.from.is_some()
        })
        .map(|answer| answer.id)
        .collect()
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_error::Error;
    use atomos_monotonic::{Clock, Moved};

    use super::super::qemu::Asked;
    use super::super::telling::Counting;
    use super::{SAYING, prober_answers};

    /// A machine's line as a test scripts it: what it was told, and whether
    /// it answers.
    struct Line {
        told: Vec<String>,
        answers: bool,
        /// Its time: asking the prober's state leaves the machine no
        /// while, so nothing moves it.
        clock: Moved,
    }

    impl Asked for Line {
        fn said(&self) -> Result<String, Error> {
            Ok(String::new())
        }

        fn tell(&mut self, line: &str) -> Result<(), Error> {
            self.told.push(line.to_owned());
            Ok(())
        }

        fn until(
            &mut self,
            waiting_for: &str,
            _: Duration,
            _: &dyn Fn(&str) -> bool,
        ) -> Result<String, Error> {
            Err(Error::message(format!(
                "{waiting_for}: nothing is waited for beside a failure"
            )))
        }

        fn told(
            &mut self,
            line: &str,
            patience: Duration,
            answered: &dyn Fn(&str) -> bool,
        ) -> Result<String, Error> {
            assert_eq!(patience, SAYING, "{line}");
            self.told.push(line.to_owned());
            if !self.answers {
                return Err(Error::message("no answer within 30 s"));
            }
            assert!(answered("[ 40.1] TESTD network done"));
            assert!(!answered("TESTD network tracked 3 131072"));
            Ok("TESTD network done".to_owned())
        }

        fn clock(&self) -> &dyn Clock {
            &self.clock
        }
    }

    #[test]
    fn the_machine_is_asked_once_for_each_claim_failed_across_it_as_its_line_is_whole() {
        // Technique: state transition over a console that grows -- a failed
        // line not yet whole, then whole, then heard again; a claim that
        // held; one failed asked from nowhere; the prober's own state.
        // Oracle: docs/boot/testd.md, "The prober's state beside a failure"
        // -- the machine is asked `network` as the failed line is heard,
        // once each claim.
        let output = atomos_output::Output::new(false);
        let counting = Counting::said(&output, 4);
        let mut telling = prober_answers(&output, (&counting, None));
        let mut image = Line {
            told: Vec::new(),
            answers: true,
            clock: Moved::new(),
        };
        let mut console = String::from(
            "TESTD probed ok firewall:routes/private->dmz [firewall.routes.from:53]\t\
             \tfrom=private\ttook=12\n\
             TESTD probed failed kept:x [kept:1]\tnot kept\ttook=3\n\
             TESTD probed network namespaces\tprobe2\n\
             TESTD probed failed firewall:routes/voice->dmz [firewall.routes.from:54]\tno\t\
             from=voice",
        );
        telling.heard(&console, &mut image);
        assert!(image.told.is_empty(), "{:?}", image.told);
        console.push_str("\ttook=2030\n");
        telling.heard(&console, &mut image);
        console.push_str(&console.clone());
        telling.heard(&console, &mut image);
        assert_eq!(image.told, ["network"]);
    }

    #[test]
    fn a_machine_that_did_not_answer_is_noted_and_not_asked_again() {
        // Technique: error guessing -- the machine's line silent. Oracle:
        // the module's own rule: the run goes on, why is noted, and the
        // prober's patience pays one wait.
        let output = atomos_output::Output::new(false);
        let counting = Counting::said(&output, 3);
        let mut telling = prober_answers(&output, (&counting, None));
        let mut image = Line {
            told: Vec::new(),
            answers: false,
            clock: Moved::new(),
        };
        let first = "TESTD probed failed firewall:routes/voice->dmz [firewall.routes.from:54]\t\
                     no\tfrom=voice\ttook=2030\n";
        let unsaid = telling.asked_beside(first, &mut image);
        let later = format!(
            "{first}TESTD probed failed firewall:routes/private->dmz \
             [firewall.routes.from:53]\tno\tfrom=private\ttook=2030\n"
        );
        let unsaid_after = telling.asked_beside(&later, &mut image);
        // A third failure, heard as the console grows after the silence:
        // noted on the run's display, and the machine not asked again.
        telling.heard(
            &format!(
                "{later}TESTD probed failed firewall:routes/admin->dmz \
                 [firewall.routes.from:55]\tno\tfrom=admin\ttook=2030\n"
            ),
            &mut image,
        );
        assert_eq!(image.told, ["network"]);
        assert_eq!(
            unsaid,
            [
                "the machine did not say what its network held as firewall:routes/voice->dmz \
              failed: no answer within 30 s"
            ]
        );
        assert_eq!(
            unsaid_after,
            [
                "the machine was not asked what its network held as firewall:routes/private->dmz \
              failed: it did not answer before"
            ]
        );
    }

    /// The scripted line waits for nothing beside a failure: a wait asked
    /// of it is refused, naming what was waited for. Oracle: the refusal's
    /// words.
    #[test]
    fn nothing_is_waited_for_beside_a_failure() {
        let mut line = Line {
            told: Vec::new(),
            answers: true,
            clock: Moved::new(),
        };
        let refused = line
            .until("the summary", Duration::ZERO, &|_| true)
            .expect_err("nothing is waited for");
        assert_eq!(
            refused.to_string(),
            "the summary: nothing is waited for beside a failure"
        );
        assert_eq!(line.told, Vec::<String>::new());
    }
}
