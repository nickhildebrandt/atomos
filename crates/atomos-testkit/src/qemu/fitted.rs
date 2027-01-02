// SPDX-License-Identifier: Apache-2.0

//! The units of a test's fittings started and stopped by the machine's
//! daemon on its line (docs/boot/testd.md, "Asked on its line"; decision
//! 0414, point 4): by the machine's own service manager, or a load of a
//! person's by her own manager, and the daemon's answer.

use std::time::Duration;

use super::{Machine, Transcript, of_the_claim};

impl Machine {
    /// The unit `unit` of the test's fittings started by the daemon on its
    /// line -- by the machine's own service manager, or, where `load` names
    /// an account and an amount, a load of that person's started by her own
    /// manager by itself, asked for the amount (docs/boot/testd.md, "Asked
    /// on its line"; decision 0414, point 4): the daemon's line that says
    /// so, `TESTD started <unit>`, with why after a tab where it was not
    /// started.
    ///
    /// # Panics
    ///
    /// As [`Self::broke`].
    pub fn started(
        &mut self,
        unit: &str,
        load: Option<(&str, u64)>,
        patience: Duration,
    ) -> Transcript {
        let amount = load.map(|(_, amount)| amount.to_string());
        self.fitted(
            atomos_test_world::answer::START,
            (load.map(|(account, _)| account), unit, amount.as_deref()),
            patience,
        )
    }

    /// The unit `unit` of the test's fittings stopped by the daemon on its
    /// line, as [`Self::started`] starts it: `TESTD stopped <unit>`, with
    /// why after a tab where the manager did not stop it.
    ///
    /// # Panics
    ///
    /// As [`Self::broke`].
    pub fn stopped(&mut self, unit: &str, person: Option<&str>, patience: Duration) -> Transcript {
        self.fitted(
            atomos_test_world::answer::STOP,
            (person, unit, None),
            patience,
        )
    }

    /// `word` -- [`atomos_test_world::answer::START`] or
    /// [`atomos_test_world::answer::STOP`] -- told the daemon of `unit`, a
    /// load of `person`'s where one is named, with `amount` after it where
    /// one is, and its answer.
    fn fitted(
        &mut self,
        word: &str,
        (person, unit, amount): (Option<&str>, &str, Option<&str>),
        patience: Duration,
    ) -> Transcript {
        let done = if word == atomos_test_world::answer::START {
            "started"
        } else {
            "stopped"
        };
        let line = match (person, amount) {
            (Some(account), Some(amount)) => format!("{word} {account} {unit} {amount}"),
            (Some(account), None) => format!("{word} {account} {unit}"),
            (None, _) => format!("{word} {unit}"),
        };
        self.told(
            &line,
            |said| of_the_claim(said, Some(done), unit).map(str::to_owned),
            patience,
        )
    }
}

#[cfg(test)]
mod tests {
    use std::io::BufRead as _;

    use crate::timeout::Timeout;

    /// Verifies: decision 0414, point 4 (docs/boot/testd.md, "Asked on its
    /// line"). Technique: example-based -- a unit of the machine's manager
    /// started, and a load of a person's started with its amount and
    /// stopped. Oracle: specification.
    /// The daemon is told `start <unit>`, `start <account> <unit>
    /// <amount>` and `stop <account> <unit>`, and each answer is read.
    #[test]
    fn a_unit_or_a_person_s_load_is_told_started_or_stopped_and_its_answer_read() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let mut machine = super::super::tests::running_having_said(
            temporary.path(),
            &super::super::tests::kernel_started("enabled"),
        );
        let daemon = super::super::tests::daemon_line(&machine);
        let transcript = super::super::tests::transcript_file(&machine);
        let answers = [
            "TESTD started atomos-test-flood.service\n",
            "TESTD started atomos-test-ballast.socket\n",
            "TESTD stopped atomos-test-ballast.socket\n",
        ];
        let answering = std::thread::spawn(move || {
            let mut read = std::io::BufReader::new(daemon);
            let mut heard = Vec::new();
            for answer in answers {
                let mut line = String::new();
                read.read_line(&mut line).expect("a line told");
                super::super::tests::transcribed(&transcript, answer);
                heard.push(line);
            }
            heard
        });
        let patience = Timeout::Answer.duration();
        let ballast = "atomos-test-ballast.socket";
        let said = [
            machine.started("atomos-test-flood.service", None, patience),
            machine.started(ballast, Some(("ada", 512)), patience),
            machine.stopped(ballast, Some("ada"), patience),
        ];
        assert_eq!(said.map(|said| said.as_str().to_owned()), answers);
        assert_eq!(
            answering.join().expect("it answered"),
            [
                "start atomos-test-flood.service\n",
                "start ada atomos-test-ballast.socket 512\n",
                "stop ada atomos-test-ballast.socket\n",
            ]
        );
    }
}
