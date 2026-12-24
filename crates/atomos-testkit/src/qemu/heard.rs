// SPDX-License-Identifier: Apache-2.0

//! A text a machine says on its console, counted as it says it: on the one
//! watch of a machine ([`atomos_qemu::launch::Launched::watch`]), its whole
//! lines and the line it leaves open -- a prompt it waits at, a menu drawn
//! in place -- looked at again only when a write brought the text's last
//! byte, which is when another of it can be complete.

use std::ops::ControlFlow;
use std::time::Duration;

use super::{Machine, Unheard, plain};

impl Machine {
    /// Wait until the machine has said `text` `times` times, escape
    /// sequences taken out, the line it leaves open included -- a prompt it
    /// waits at, a menu drawn in place -- and return all it said, escape
    /// sequences taken out ([`Self::try_until_said`]).
    ///
    /// # Panics
    ///
    /// Where the wait ends without it ([`Unheard`]): its patience spent,
    /// QEMU ended, or the machine halted.
    #[must_use]
    #[track_caller]
    pub fn until_said(&self, text: &str, times: usize, patience: Duration) -> String {
        match self.try_until_said(text, times, patience) {
            Ok(said) => said,
            Err(unheard) => panic!("{}", unheard.told(&format!("{text:?} {times} times"))),
        }
    }

    /// Wait until the machine has said `text`, a text within one line,
    /// `times` times on its console, escape sequences taken out, the line it
    /// leaves open included, and return all it said there, escape sequences
    /// taken out. Counted in the whole lines as words and in the open line,
    /// at the first look and again only when a write brought `text`'s last
    /// byte -- on the one watch of the machine, as
    /// [`Self::try_waiting_for`] waits.
    ///
    /// # Errors
    ///
    /// [`Unheard`] where the wait ends without it, as
    /// [`Self::try_waiting_for`]'s does: a caller that fails saying what it
    /// waited for in its own words.
    pub fn try_until_said(
        &self,
        text: &str,
        times: usize,
        patience: Duration,
    ) -> Result<String, Unheard> {
        let _waiting = crate::evidence::waiting(self.launched.serial());
        let mut log = self.followed();
        let wanted = text.as_bytes().last().copied();
        // How much of the log was read at the last look: none before the
        // first.
        let mut looked: Option<usize> = None;
        let watched = self.watch_said(&mut log, patience, |log, _| {
            crate::evidence::heard(self.launched.serial());
            self.held_to_its_verdict(log);
            let brought = looked.is_none_or(|before| {
                wanted.is_none_or(|wanted| log.appended(before).contains(&wanted))
            });
            looked = Some(log.len());
            let counted = || {
                plain(&log.lines()).matches(text).count()
                    + plain(&log.since(log.whole())).matches(text).count()
            };
            if brought && counted() >= times {
                ControlFlow::Break(plain(&log.text()))
            } else {
                ControlFlow::Continue(None)
            }
        });
        watched.map_err(|unsaid| self.unheard(&log, &unsaid, patience))
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::path::Path;
    use std::time::{Duration, Instant};

    use super::super::tests::{failed_saying, kernel_started, running_having_said};
    use crate::timeout::Timeout;
    use crate::watched::Openings;

    /// `pieces` appended to the log at `serial`, each by a write of its own,
    /// by a thread of its own, once `begun` says so.
    fn said_when(
        serial: &Path,
        pieces: &'static [&'static str],
        begun: std::sync::mpsc::Receiver<()>,
    ) -> std::thread::JoinHandle<()> {
        let serial = serial.to_owned();
        std::thread::spawn(move || {
            begun.recv().expect("told to say it");
            let mut log = std::fs::OpenOptions::new()
                .write(true)
                .open(serial)
                .and_then(|mut file| {
                    std::io::Seek::seek(&mut file, std::io::SeekFrom::End(0)).map(|_| file)
                })
                .expect("the log");
            for piece in pieces {
                log.write_all(piece.as_bytes()).expect("said");
            }
        })
    }

    /// [`said_when`], once a wait has opened the log to read it -- its
    /// opening counted by the kernel ([`Openings`], `IN_OPEN`): after the
    /// wait's watch is made, as each wait of a machine makes its watch
    /// before it opens the log.
    fn said_while_waited(
        serial: &Path,
        pieces: &'static [&'static str],
    ) -> std::thread::JoinHandle<()> {
        let mut opened = Openings::of(serial);
        let (begun, waiting) = std::sync::mpsc::channel();
        let saying = said_when(serial, pieces, waiting);
        std::thread::spawn(move || {
            let patience = Timeout::Answer;
            assert!(
                opened.reached(1, patience.duration()),
                "no wait opened the log within {patience:?}"
            );
            begun.send(()).expect("the writer waits");
            saying.join().expect("said");
        })
    }

    /// State transitions of the waits on what a machine says, oracle
    /// `inotify(7)`: a line QEMU writes while the wait waits wakes it, and
    /// the wait answers with it, long before its bound -- written in two
    /// pieces, the first of which ends no line; a wait for what is never
    /// said fails at its bound with what was said by then; a prompt left
    /// open wakes a wait for it.
    /// Verifies: STD-TEST-12
    #[test]
    fn a_line_said_while_a_test_waits_wakes_its_wait() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        // Its kernel's banner, word of Secure Boot and first audit record
        // first, as every machine says them before its daemon's lines
        // (`atomos_qemu::verdict::breach`), and as its end is judged.
        let kernel = kernel_started("enabled");
        let machine = running_having_said(temporary.path(), &kernel);
        let serial = machine.launched.serial().to_owned();
        // Said once the wait has looked a first time, so that the line's
        // end, not a first look, is what it finds.
        let (begun, waiting) = std::sync::mpsc::channel();
        let writer = said_when(&serial, &["TESTD summ", "ary 3\n"], waiting);
        let bound = Timeout::Boot.duration();
        let started = Instant::now();
        let looks = std::cell::Cell::new(0);
        let said = machine.waiting_for("TESTD summary", bound, |said| {
            looks.set(looks.get() + 1);
            if looks.get() == 1 {
                begun.send(()).expect("the writer waits");
            }
            said.contains("TESTD summary")
        });
        assert_eq!(said.console(), format!("{kernel}TESTD summary 3\n"));
        assert!(
            started.elapsed() < bound,
            "woken by the line, not the bound"
        );
        writer.join().expect("the writer ended");
        let told = failed_saying(|| machine.until(&["never said"], Duration::ZERO));
        assert!(
            told.ends_with(&format!(
                "within 0ns; the last 4 of its 4 lines:\n{kernel}TESTD summary 3"
            )),
            "{told}"
        );
        // A prompt the machine leaves open, as its password agent does.
        let writer = said_while_waited(&serial, &["Passphrase: "]);
        assert!(
            machine
                .until_asked("Passphrase: ", &[], bound)
                .ends_with("Passphrase: "),
            "woken by the prompt"
        );
        writer.join().expect("the writer ended");
        assert!(
            started.elapsed() < bound,
            "woken by the prompt, not the bound"
        );
        // Or a line among those it may say instead.
        let writer = said_while_waited(&serial, &["\nlogin incorrect\n"]);
        assert!(
            machine
                .until_asked("Password: ", &["login incorrect"], bound)
                .ends_with("login incorrect\n"),
            "woken by the line"
        );
        writer.join().expect("the writer ended");
        assert!(
            started.elapsed() < bound,
            "woken by the line, not the bound"
        );
    }

    /// State transitions of a text counted on the open line: a prompt left
    /// open and said a second time while the wait waits, in two writes of
    /// which only the second brings its last byte, is counted, escape
    /// sequences taken out, long before the bound; a count never reached
    /// fails at QEMU's end, saying so with the last lines.
    /// Verifies: STD-TEST-12
    #[test]
    fn a_prompt_said_again_on_the_open_line_is_counted_as_it_is_said() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let said = format!(
            "{}\u{1b}[1mPassphrase:\u{1b}[0m \n",
            kernel_started("enabled")
        );
        let machine = running_having_said(temporary.path(), &said);
        let serial = machine.launched.serial().to_owned();
        let writer = said_while_waited(&serial, &["wrong\nPass", "phrase: "]);
        let bound = Timeout::Boot.duration();
        let started = Instant::now();
        assert!(
            machine
                .until_said("Passphrase: ", 2, bound)
                .ends_with("Passphrase: \nwrong\nPassphrase: "),
            "counted twice"
        );
        assert!(
            started.elapsed() < bound,
            "woken by the prompt, not the bound"
        );
        writer.join().expect("the writer ended");
        machine.launched.stopped();
        let told = failed_saying(|| machine.until_said("Passphrase: ", 3, bound));
        assert!(
            told.starts_with("the machine did not say \"Passphrase: \" 3 times before QEMU ended;"),
            "{told}"
        );
        assert!(told.ends_with("\nwrong\nPassphrase: "), "{told}");
        assert!(
            started.elapsed() < bound,
            "ended by QEMU's end, not the bound"
        );
    }

    /// State transitions of a point of a boot: its stamped line, said while
    /// the wait waits, wakes it, and the point is the line's stamp; a point
    /// never said is unreached at QEMU's end, with what was said.
    /// Verifies: STD-TEST-12
    #[test]
    fn a_point_of_a_boot_is_reached_as_its_line_is_said() {
        const SERVED: &str = "[    7.500000] env[1]: serving wayland-1\n";
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        // Its kernel's start first, as its end is judged.
        let booting = format!("{}[    1.000000] booting\n", kernel_started("enabled"));
        let machine = running_having_said(temporary.path(), &booting);
        let writer = said_while_waited(machine.launched.serial(), &[SERVED]);
        // The point is the stamp of the line said, as the kit reads a stamp.
        let stamp = crate::timed::kernel_time(SERVED).expect("a stamped line");
        assert_eq!(
            crate::timed::reached(machine.watched(), "serving wayland-1", Timeout::Boot),
            Ok(stamp)
        );
        writer.join().expect("the writer ended");
        // QEMU's stand-in ended: the wait ends at its last look, long before
        // the category's bound, unreached, with all that was said.
        machine.launched.stopped();
        let started = Instant::now();
        let unreached = crate::timed::reached(machine.watched(), "never said", Timeout::Boot)
            .expect_err("never said");
        assert!(started.elapsed() < Timeout::Boot.duration());
        assert_eq!(unreached.marker, "never said");
        assert_eq!(
            unreached.said,
            crate::qemu::plain(&format!("{booting}{SERVED}"))
        );
    }
}
