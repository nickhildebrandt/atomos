// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/reader/input.rs`; tests of its interrupts, pastes
//! and bind mode added.
//!
//! Reader implementation of `InputEventQueuer`.

use std::os::fd::RawFd;

use atomos_aosh_common::escape;
use atomos_aosh_widestring::{WString, bytes2wcstring};

use super::{Reader, reader_reading_interrupted};
use crate::{
    event,
    input::{CharEvent, InputData, InputEventQueuer, ReadlineCmd, input_get_bind_mode},
    proc::job_reap,
    signal::signal_clear_cancel,
    sprintf,
};

impl InputEventQueuer for Reader<'_> {
    fn get_input_data(&self) -> &InputData {
        &self.input_data
    }

    fn get_input_data_mut(&mut self) -> &mut InputData {
        &mut self.input_data
    }

    fn get_ioport_fd(&self) -> RawFd {
        self.debouncers.event_signaller_read_fd()
    }

    fn prepare_to_select(&mut self) {
        // Fire any pending events and reap stray processes, including printing exit status messages.
        if self.with_parser(|parser| {
            event::fire_delayed(parser);
            job_reap(parser, true, None)
        }) {
            self.schedule_prompt_repaint();
        }
    }

    fn select_interrupted(&mut self) {
        // Readline commands may be bound to \cc which also sets the cancel flag.
        // See fish-shell issue 6937 and fish-shell issue 8125.
        signal_clear_cancel();

        // Fire any pending events and reap stray processes, including printing exit status messages.
        if self.with_parser(|parser| {
            event::fire_delayed(parser);
            job_reap(parser, true, None)
        }) {
            self.schedule_prompt_repaint();
        }

        // Tell the reader an event occurred.
        if reader_reading_interrupted(self) != 0 {
            self.enqueue_interrupt_key();
            return;
        }
        self.push_front(CharEvent::from_check_exit());
    }

    fn uvar_change_notified(&mut self) {
        self.with_parser(|parser| parser.sync_uvars_and_fire(true /* always */));
    }

    fn ioport_notified(&mut self) {
        // Our iothread signaller was posted, indicating some debouncer has a new result.
        self.debouncers.event_signaller.try_consume();
        self.service_debounced_results();
    }

    fn paste_start_buffering(&mut self) {
        self.input_data.paste_buffer = Some(vec![]);
        self.push_front(CharEvent::from_readline(
            ReadlineCmd::BeginUndoGroup,
            vec![],
        ));
    }

    fn paste_commit(&mut self) {
        self.push_front(CharEvent::from_readline(ReadlineCmd::EndUndoGroup, vec![]));
        let Some(buffer) = self.input_data.paste_buffer.take() else {
            return;
        };
        self.push_front(CharEvent::Command(sprintf!(
            "__fish_paste %s",
            escape(&bytes2wcstring(&buffer))
        )));
    }

    fn get_bind_mode(&self) -> WString {
        input_get_bind_mode(self.parser().vars())
    }
}

#[cfg(test)]
mod tests {
    use std::thread::yield_now;
    use std::time::Instant;

    use libc::VINTR;
    use nix::sys::signal::{Signal, kill};
    use nix::sys::wait::{Id, WaitPidFlag, waitid};
    use nix::unistd::Pid;

    use super::super::tests::with_reader;
    use super::Reader;
    use crate::common::shell_modes;
    use crate::input::{CharEvent, ImplicitEvent, InputEventQueuer, ReadlineCmd};
    use crate::io::IoChain;
    use crate::prelude::*;
    use crate::proc::Process;
    use crate::reader::{reader_reset_interrupted, signal_safe_reader_handle_sigint};
    use crate::timeout::Timeout;

    /// The first event waiting in the reader's queue.
    fn front(reader: &Reader<'_>) -> Option<CharEvent> {
        reader.input_data.queue.front().cloned()
    }

    /// Verifies: REQ-SHELL-288. Technique: partition. Oracle: invariant.
    ///
    /// The reader reads its own input data and is woken by its I/O
    /// threads' signaller, whose notice it consumes, and nothing is queued
    /// by looking for pending events.
    #[test]
    fn reader_reads_its_input_and_its_io_signaller() {
        with_reader("^", |reader| {
            assert_eq!(reader.get_input_data().in_fd, -1);
            reader.get_input_data_mut().function_set_status(true);
            assert!(reader.get_input_data().function_status);
            assert!(reader.get_ioport_fd() >= 0);
            reader.debouncers.event_signaller.post();
            reader.ioport_notified();
            assert!(!reader.debouncers.event_signaller.try_consume());
            reader.uvar_change_notified();
            let queued = reader.input_data.queue.len();
            reader.prepare_to_select();
            assert_eq!(reader.input_data.queue.len(), queued);
        });
    }

    /// Verifies: REQ-SHELL-287. Technique: decision-table. Oracle: invariant.
    ///
    /// An interrupted wait asks to check for an exit, or where the read
    /// is not ended by the interrupt, queues the interrupt key; a read that
    /// exits on interrupt is asked to end.
    #[test]
    fn interrupted_wait_queues_an_exit_check_or_the_interrupt_key() {
        with_reader("^", |reader| {
            let former_interrupt = shell_modes().control_chars[VINTR];
            shell_modes().control_chars[VINTR] = 3;
            reader_reset_interrupted();
            reader.select_interrupted();
            assert_eq!(front(reader), Some(CharEvent::from_check_exit()));

            reader.input_data.queue.clear();
            signal_safe_reader_handle_sigint();
            reader.select_interrupted();
            let interrupt_key = front(reader)
                .and_then(|event| event.get_key().map(|input| input.key.key.codepoint));
            assert_eq!(interrupt_key, Some('c'));

            reader.input_data.queue.clear();
            reader.conf.exit_on_interrupt = true;
            signal_safe_reader_handle_sigint();
            reader.select_interrupted();
            assert_eq!(
                front(reader),
                Some(CharEvent::Implicit(ImplicitEvent::CheckExit))
            );
            assert!(reader.exit_loop_requested);
            reader.conf.exit_on_interrupt = false;
            shell_modes().control_chars[VINTR] = former_interrupt;
        });
    }

    /// Verifies: REQ-SHELL-469. Technique: scenario. Oracle: invariant.
    ///
    /// A job started in the background at the prompt (the parser
    /// interactive) and killed is reported by the reaping before the
    /// reader waits for input, and another such job by the reaping after an
    /// interrupted wait; each report, written with the reader lent, asks for
    /// the prompt to be drawn again below it, and the reported job is gone.
    /// A reaping that finds no end yet (its SIGCHLD not handled) is asked
    /// again, within `Timeout::Answer`.
    #[test]
    fn a_background_job_s_end_reported_while_waiting_repaints_the_prompt() {
        with_reader("^", |reader| {
            reader.with_parser(|parser| {
                parser.eval(L!("function fish_job_summary; end"), &IoChain::new());
            });
            let waits: [fn(&mut Reader<'_>); 2] = [
                |reader| reader.prepare_to_select(),
                |reader| reader.select_interrupted(),
            ];
            for wait in waits {
                let pid = reader.with_parser(|parser| {
                    let _at_the_prompt = parser.push_scope(|scope| scope.is_interactive = true);
                    parser.eval(L!("/bin/sleep 30 &"), &IoChain::new());
                    parser
                        .jobs()
                        .iter()
                        .flat_map(|job| job.external_procs().filter_map(Process::pid))
                        .last()
                });
                let pid = pid.expect("the job runs");
                let child = Pid::from_raw(pid.get());
                // Waited for but not reaped, so that the reaping finds it.
                _ = kill(child, Signal::SIGKILL);
                _ = waitid(Id::Pid(child), WaitPidFlag::WEXITED | WaitPidFlag::WNOWAIT);
                let job_left = |reader: &Reader<'_>| {
                    reader.parser().jobs().iter().any(|job| {
                        job.external_procs()
                            .any(|process| process.pid() == Some(pid))
                    })
                };
                // The reaping sees the child's end once its SIGCHLD has been
                // handled; the wait is asked again until then, within a bound.
                let deadline = Instant::now() + Timeout::Answer.duration();
                reader.force_exec_prompt_and_repaint = false;
                wait(reader);
                while job_left(reader) && Instant::now() < deadline {
                    yield_now();
                    wait(reader);
                }
                assert!(!job_left(reader), "the killed job is reaped");
                assert!(reader.force_exec_prompt_and_repaint);
                reader.input_data.queue.clear();
            }
            reader.with_parser(|parser| {
                parser.eval(L!("functions -e fish_job_summary"), &IoChain::new());
            });
        });
    }

    /// Verifies: REQ-SHELL-266. Technique: state-transition. Oracle: specification.
    ///
    /// A paste is one undo group around the pasted text, which is handed
    /// to `__fish_paste`; a paste with no buffered text only closes the
    /// group.
    #[test]
    fn paste_is_one_undo_group_around_the_pasted_text() {
        with_reader("^", |reader| {
            let command = |event: Option<CharEvent>| event.and_then(|event| event.get_readline());
            reader.paste_start_buffering();
            assert_eq!(reader.input_data.paste_buffer, Some(vec![]));
            assert_eq!(command(front(reader)), Some(ReadlineCmd::BeginUndoGroup));
            reader
                .input_data
                .paste_buffer
                .as_mut()
                .unwrap()
                .extend_from_slice(b"pasted");
            reader.input_data.queue.clear();
            reader.paste_commit();
            let pasted = reader.input_data.queue.pop_front().unwrap();
            assert_eq!(pasted.get_command(), Some(L!("__fish_paste pasted")));
            assert_eq!(command(front(reader)), Some(ReadlineCmd::EndUndoGroup));
            reader.input_data.queue.clear();
            reader.paste_commit();
            assert_eq!(command(front(reader)), Some(ReadlineCmd::EndUndoGroup));
            assert_eq!(reader.input_data.queue.len(), 1);
        });
    }

    /// Verifies: REQ-SHELL-265. Technique: partition. Oracle: specification.
    ///
    /// The bind mode is `default` until `$fish_bind_mode` names another.
    #[test]
    fn bind_mode_is_default_until_the_variable_names_another() {
        with_reader("^", |reader| {
            assert_eq!(reader.get_bind_mode(), L!("default"));
            reader.with_parser(|parser| {
                parser.set_one(
                    L!("fish_bind_mode"),
                    crate::parser::ParserEnvSetMode::new(crate::env::EnvMode::LOCAL),
                    L!("insert").to_owned(),
                )
            });
            assert_eq!(reader.get_bind_mode(), L!("insert"));
        });
    }
}
