// SPDX-License-Identifier: Apache-2.0

//! What a machine asked of its TPM: the commands `swtpm` was given and the
//! codes it answered with, read from the log it writes them to
//! ([`crate::tpm::Tpm::commands`]), and the policy sessions that failed
//! among them, each with its code.
//!
//! `swtpm` writes each message it carries as a line naming it and its
//! length -- `SWTPM_IO_Read` a command, `SWTPM_IO_Write` its answer,
//! `Ctrl Cmd` and `Ctrl Rsp` its control channel's -- followed by its bytes,
//! sixteen to a line in hexadecimal. A command's first ten bytes are its
//! header, its code the last four of them, and its first handle the four
//! after; an answer's are its code, the response code, in the same place
//! (TPM 2.0 Library 185, Part 1, 15.2 and 15.3).
//!
//! ## A policy session failed, and by what
//!
//! A policy session bound to PCRs (`TPM2_PolicyPCR`) fails with
//! `TPM_RC_PCR_CHANGED` when any PCR is extended between its `PolicyPCR`
//! and its use -- the TPM's PCR update counter is one for all of them
//! (Part 3, 23.7): the TPM's word for "read again", which a client answers
//! with a new session. [`openings`] keeps, for each opening of what is
//! sealed, every session that failed, with the code the TPM failed it with
//! and the PCRs extended while it was open -- the oracle of what measured
//! meanwhile, which no log of the machine's own holds -- and whether the
//! opening ended in an unseal that succeeded.

use std::collections::BTreeSet;

/// `TPM2_PolicyPCR`'s command code (Part 2, 6.5).
pub const POLICY_PCR: u32 = 0x0000_017F;

/// `TPM2_PCR_Extend`'s command code.
pub const PCR_EXTEND: u32 = 0x0000_0182;

/// `TPM2_Unseal`'s command code.
pub const UNSEAL: u32 = 0x0000_015E;

/// `TPM2_FlushContext`'s command code: its handle the one flushed.
pub const FLUSH_CONTEXT: u32 = 0x0000_0165;

/// `TPM2_Startup`'s command code: the TPM started, a machine's boot.
pub const STARTUP: u32 = 0x0000_0144;

/// `TPM_RC_PCR_CHANGED`: a PCR was extended after the policy session's
/// `PolicyPCR` (Part 2, 6.6.3).
pub const PCR_CHANGED: u32 = 0x0000_0128;

/// A command the TPM was given and, once it answered, its response code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Exchange {
    /// The command's code: [`POLICY_PCR`], [`PCR_EXTEND`], ...
    pub code: u32,
    /// The command's first handle -- for [`PCR_EXTEND`] the PCR extended
    /// -- or none, for a command shorter than a header and a handle.
    pub handle: Option<u32>,
    /// The response code the TPM answered with, or none when the log ends
    /// before its answer.
    pub answer: Option<u32>,
}

atomos_error::error! {
    /// A log of the emulator's that is not of the form it writes.
    #[derive(Debug, PartialEq, Eq)]
    pub enum Error {
        /// A line that names no message and is no message's bytes.
        #[error("line {number} of the TPM's commands is not one swtpm writes: {line:?}")]
        Unformed {
            /// The line's number, from 1.
            number: usize,
            /// The line as it stands.
            line: String,
        },
        /// A command or answer shorter than its ten bytes of header.
        #[error(
            "the message ending at line {number} of the TPM's commands has {length} bytes, shorter than a header's ten"
        )]
        Short {
            /// The number of the message's last line, from 1.
            number: usize,
            /// The bytes it has.
            length: usize,
        },
        /// An answer with no command before it to answer.
        #[error("line {number} of the TPM's commands is an answer to no command")]
        Unasked {
            /// The line's number, from 1.
            number: usize,
        },
    }
}

/// Which channel a message being read belongs to.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Carried {
    Command,
    Answer,
    Control,
}

/// Every command in `log`, the text [`crate::tpm::Tpm::commands`] holds, in
/// the order the TPM was given them, each with its answer.
///
/// # Errors
///
/// [`Error`] when a line is not of the form `swtpm` writes, a message is
/// shorter than its header, or an answer has no command.
pub fn exchanges(log: &str) -> Result<Vec<Exchange>, Error> {
    let mut exchanges: Vec<Exchange> = Vec::new();
    let mut message: Option<(Carried, Vec<u8>)> = None;
    let mut last = 0;
    for (index, line) in log.lines().enumerate() {
        let number = index + 1;
        let unformed = || Error::Unformed {
            number,
            line: line.to_owned(),
        };
        let named = line.trim_start();
        let carried = if named.starts_with("SWTPM_IO_Read:") {
            Some(Carried::Command)
        } else if named.starts_with("SWTPM_IO_Write:") {
            Some(Carried::Answer)
        } else if named.starts_with("Ctrl Cmd:") || named.starts_with("Ctrl Rsp:") {
            Some(Carried::Control)
        } else {
            None
        };
        if let Some(carried) = carried {
            if let Some(ended) = message.take() {
                ended_message(ended, last, &mut exchanges)?;
            }
            message = Some((carried, Vec::new()));
        } else {
            let (_, bytes) = message.as_mut().ok_or_else(unformed)?;
            for byte in named.split_whitespace() {
                let [read]: [u8; 1] =
                    atomos_hexadecimal::decode_either_case(byte).map_err(|_| unformed())?;
                bytes.push(read);
            }
        }
        last = number;
    }
    if let Some(ended) = message {
        ended_message(ended, last, &mut exchanges)?;
    }
    Ok(exchanges)
}

/// The message read whole, ending at line `number`, taken into `exchanges`.
fn ended_message(
    (carried, bytes): (Carried, Vec<u8>),
    number: usize,
    exchanges: &mut Vec<Exchange>,
) -> Result<(), Error> {
    if carried == Carried::Control {
        return Ok(());
    }
    let word = |at: usize| {
        bytes
            .get(at..at + 4)
            .and_then(|word| <[u8; 4]>::try_from(word).ok())
            .map(u32::from_be_bytes)
    };
    let code = word(6).ok_or(Error::Short {
        number,
        length: bytes.len(),
    })?;
    if carried == Carried::Command {
        exchanges.push(Exchange {
            code,
            handle: word(10),
            answer: None,
        });
    } else {
        let asked = exchanges
            .last_mut()
            .filter(|asked| asked.answer.is_none())
            .ok_or(Error::Unasked { number })?;
        asked.answer = Some(code);
    }
    Ok(())
}

/// A policy session the TPM failed: with which code, and what was
/// measured while it was open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failed {
    /// The response code its `PolicyPCR` or its [`UNSEAL`] was answered
    /// with: [`PCR_CHANGED`] where a PCR measured meanwhile failed it.
    pub code: u32,
    /// The PCRs extended from its first `PolicyPCR` to its failure.
    pub measured: BTreeSet<u32>,
}

/// One opening of what is sealed: the policy sessions that failed before
/// it, and whether it unsealed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opening {
    /// Every session failed before it, in order.
    pub failed: Vec<Failed>,
    /// Whether it ended in an [`UNSEAL`] answered with success, or the TPM
    /// was started up again (or its log ended) before one.
    pub unsealed: bool,
}

/// Every opening of what is sealed, in order.
///
/// A policy session opens at a [`POLICY_PCR`] while none is open, on the
/// session's handle, and ends at the first of: a `PolicyPCR` or an
/// [`UNSEAL`] answered with an error -- a failed session, kept with that
/// error -- an `Unseal` answered, its session flushed ([`FLUSH_CONTEXT`])
/// or the TPM started up ([`STARTUP`]). An opening is the sessions up to
/// an `Unseal` answered with success, or up to a start-up or the log's end
/// after a failed one. The PCRs of a session are the handles of every
/// [`PCR_EXTEND`] the TPM carried out while it was open.
#[must_use]
pub fn openings(exchanges: &[Exchange]) -> Vec<Opening> {
    let mut openings = Vec::new();
    let mut failed: Vec<Failed> = Vec::new();
    let mut open: Option<(Option<u32>, BTreeSet<u32>)> = None;
    for exchange in exchanges {
        let answer = exchange.answer;
        match exchange.code {
            POLICY_PCR | UNSEAL => {
                if exchange.code == POLICY_PCR && open.is_none() {
                    open = Some((exchange.handle, BTreeSet::new()));
                }
                let ended = exchange.code == UNSEAL || answer.is_some_and(|code| code != 0);
                // Ended, the session is closed, and kept where the TPM
                // failed it, with its code.
                if ended
                    && let Some((_, measured)) = open.take()
                    && let Some(code) = answer.filter(|code| *code != 0)
                {
                    failed.push(Failed { code, measured });
                }
                if exchange.code == UNSEAL && answer == Some(0) {
                    openings.push(Opening {
                        failed: std::mem::take(&mut failed),
                        unsealed: true,
                    });
                }
            }
            PCR_EXTEND if answer == Some(0) => {
                if let (Some((_, measured)), Some(pcr)) = (open.as_mut(), exchange.handle) {
                    measured.insert(pcr);
                }
            }
            FLUSH_CONTEXT
                if open
                    .as_ref()
                    .is_some_and(|(session, _)| *session == exchange.handle) =>
            {
                open = None;
            }
            STARTUP => {
                open = None;
                if !failed.is_empty() {
                    openings.push(Opening {
                        failed: std::mem::take(&mut failed),
                        unsealed: false,
                    });
                }
            }
            _ => {}
        }
    }
    if !failed.is_empty() {
        openings.push(Opening {
            failed,
            unsealed: false,
        });
    }
    openings
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        Error, Exchange, FLUSH_CONTEXT, Failed, Opening, PCR_CHANGED, PCR_EXTEND, POLICY_PCR,
        STARTUP, UNSEAL, exchanges, openings,
    };

    /// A command's bytes as `swtpm` logs them: its header and its handle.
    fn command(code: u32, handle: u32) -> String {
        let mut bytes = vec![0x80, 0x01, 0, 0, 0, 14];
        bytes.extend(code.to_be_bytes());
        bytes.extend(handle.to_be_bytes());
        logged("SWTPM_IO_Read", &bytes)
    }

    /// An answer's bytes as `swtpm` logs them.
    fn answer(code: u32) -> String {
        let mut bytes = vec![0x80, 0x01, 0, 0, 0, 10];
        bytes.extend(code.to_be_bytes());
        logged("SWTPM_IO_Write", &bytes)
    }

    fn logged(name: &str, bytes: &[u8]) -> String {
        let mut text = format!(" {name}: length {}\n", bytes.len());
        for row in bytes.chunks(16) {
            text.push(' ');
            for byte in row {
                text.push_str(&atomos_hexadecimal::encode_upper([*byte]));
                text.push(' ');
            }
            text.push('\n');
        }
        text
    }

    /// Verifies: REQ-TEST-858. Technique: partition. Oracle: specification.
    /// The log `swtpm` writes is read as its commands, each
    /// with its answer, the control channel's left out: a command, a
    /// control message, a message over two rows, each read as the bytes
    /// the test wrote say.
    #[test]
    fn the_commands_and_their_answers_are_read_and_the_control_channel_left_out() {
        let log = [
            " Ctrl Cmd: length 4\n 00 00 00 10 \n Ctrl Rsp: length 4\n 00 00 00 00 \n".to_owned(),
            command(PCR_EXTEND, 10),
            answer(0),
            logged("SWTPM_IO_Read", &[0x80, 0x01, 0, 0, 0, 10, 0, 0, 1, 0x44]),
            answer(0x100),
            logged(
                "SWTPM_IO_Read",
                &[
                    0x80, 0x01, 0, 0, 0, 18, 0, 0, 1, 0x7F, 3, 0, 0, 1, 9, 9, 9, 9,
                ],
            ),
        ]
        .concat();
        assert_eq!(
            exchanges(&log),
            Ok(vec![
                Exchange {
                    code: PCR_EXTEND,
                    handle: Some(10),
                    answer: Some(0)
                },
                Exchange {
                    code: 0x144,
                    handle: None,
                    answer: Some(0x100)
                },
                Exchange {
                    code: POLICY_PCR,
                    handle: Some(0x0300_0001),
                    answer: None
                },
            ])
        );
    }

    /// Verifies: REQ-TEST-858. Technique: partition. Oracle: specification.
    /// A log not of the form `swtpm` writes is refused, never
    /// read in part, at the line the test spoiled: a foreign line, bytes
    /// before any message, a byte not hexadecimal, a short message, an
    /// answer to none.
    #[test]
    fn a_log_of_another_form_is_refused_at_its_line() {
        assert_eq!(
            exchanges(" libtpms: something\n"),
            Err(Error::Unformed {
                number: 1,
                line: " libtpms: something".to_owned()
            })
        );
        assert_eq!(
            exchanges(&format!("{} 0G \n", answer(0))),
            Err(Error::Unformed {
                number: 3,
                line: " 0G ".to_owned()
            })
        );
        assert_eq!(
            exchanges(&format!(
                "{}{}",
                logged("SWTPM_IO_Read", &[0x80, 1, 0, 0]),
                answer(0)
            )),
            Err(Error::Short {
                number: 2,
                length: 4
            })
        );
        assert_eq!(exchanges(&answer(0)), Err(Error::Unasked { number: 2 }));
        assert_eq!(
            exchanges(" 80 01 \n"),
            Err(Error::Unformed {
                number: 1,
                line: " 80 01 ".to_owned()
            })
        );
        // A word of more than one byte, and a log of nothing.
        assert_eq!(
            exchanges(&format!("{} 0A0B \n", answer(0))),
            Err(Error::Unformed {
                number: 3,
                line: " 0A0B ".to_owned()
            })
        );
        assert_eq!(exchanges(""), Ok(Vec::new()));
    }

    /// Verifies: REQ-TEST-859. Technique: state-transition. Oracle: specification.
    /// TPM 2.0 Part 3, 23.7: a session's `PolicyPCR` or its use answered
    /// `TPM_RC_PCR_CHANGED` after an extend while it was open, and any
    /// other failure kept with its own code. Every transition: a session
    /// opened, extended, failed at its use and at its `PolicyPCR`, refused
    /// for another reason, flushed, cut by a start-up; an opening ended by
    /// an unseal, by a start-up, by the log's end.
    #[test]
    fn every_failed_session_is_kept_with_its_code_and_the_pcrs_of_its_opening() {
        let exchange = |code, handle, answer| Exchange {
            code,
            handle: Some(handle),
            answer: Some(answer),
        };
        let session = 0x0300_0001;
        let log = [
            exchange(PCR_EXTEND, 7, 0),
            exchange(POLICY_PCR, session, 0),
            exchange(PCR_EXTEND, 10, 0),
            exchange(POLICY_PCR, session, 0),
            exchange(PCR_EXTEND, 10, 0),
            exchange(UNSEAL, 0x8000_0001, PCR_CHANGED),
            exchange(POLICY_PCR, session, 0),
            exchange(PCR_EXTEND, 15, 0),
            exchange(POLICY_PCR, session, PCR_CHANGED),
            // Refused for another reason: closed, and kept with its own
            // code.
            exchange(POLICY_PCR, session, 0x0000_099D),
            exchange(PCR_EXTEND, 9, 0),
            // Flushed: what is extended after counts for no session.
            exchange(POLICY_PCR, session, 0),
            exchange(FLUSH_CONTEXT, session, 0),
            exchange(PCR_EXTEND, 12, 0),
            exchange(POLICY_PCR, session, 0),
            exchange(UNSEAL, 0x8000_0001, 0),
            exchange(PCR_EXTEND, 11, 0),
            // Started up again with nothing failed, and a command of no
            // session's: no opening.
            exchange(STARTUP, 0, 0),
            exchange(0x0000_0176, 0x8000_0000, 0),
        ];
        let failed = |code, measured: &[u32]| Failed {
            code,
            measured: measured.iter().copied().collect(),
        };
        assert_eq!(
            openings(&log),
            [Opening {
                failed: vec![
                    failed(PCR_CHANGED, &[10]),
                    failed(PCR_CHANGED, &[15]),
                    failed(0x0000_099D, &[]),
                ],
                unsealed: true
            }]
        );
        // Cut by a start-up, and by the log's end: openings that never
        // unsealed, the sessions open then left out.
        let cut = [
            &log[..6],
            &[exchange(POLICY_PCR, session, 0), exchange(STARTUP, 0, 0)],
            &[exchange(PCR_EXTEND, 0, 0)],
            &log[6..9],
            &[exchange(POLICY_PCR, session, 0)],
        ]
        .concat();
        assert_eq!(
            openings(&cut),
            [
                Opening {
                    failed: vec![failed(PCR_CHANGED, &[10])],
                    unsealed: false
                },
                Opening {
                    failed: vec![failed(PCR_CHANGED, &[15])],
                    unsealed: false
                },
            ]
        );
        assert_eq!(openings(&log[..2]), Vec::<Opening>::new());
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-TEST-858. Technique: property. Oracle: relation.
        /// Whatever commands a TPM was given, the log `swtpm` writes of
        /// them is read back as they were: a round trip.
        #[test]
        fn whatever_a_tpm_was_given_is_read_back_from_its_log(
            given in proptest::collection::vec((any::<u32>(), any::<u32>(), any::<u32>()), 0..40)
        ) {
            let log: String = given
                .iter()
                .map(|&(code, handle, answered)| [command(code, handle), answer(answered)].concat())
                .collect();
            let read = exchanges(&log).map_err(|error| TestCaseError::fail(atomos_error::said(&error)))?;
            let expected: Vec<Exchange> = given
                .iter()
                .map(|&(code, handle, answered)| Exchange { code, handle: Some(handle), answer: Some(answered) })
                .collect();
            prop_assert_eq!(read, expected);
        }

        /// Verifies: REQ-TEST-858, REQ-TEST-859. Technique: property. Oracle: invariant.
        /// Whatever log of the commands the openings turn on -- `PolicyPCR`,
        /// extends, unseals, flushes and start-ups, each answered with
        /// success, `TPM_RC_PCR_CHANGED` or another error, or not at all, a
        /// message of any other form after them or none -- is read or
        /// refused, and its openings counted, without a panic; every failed
        /// session of them is one the log answered with an error, and as
        /// many with each code as the log answered with it at most.
        #[test]
        fn any_log_is_read_or_refused_and_no_failure_is_counted_that_was_not_answered(
            text in concat!(
                "( SWTPM_IO_Read: length 14\n 80 01 00 00 00 0E 00 00 01 (7F|82|5E|65|44) 00 00 00 0[0-9A] \n",
                "( SWTPM_IO_Write: length 10\n 80 01 00 00 00 0A 00 00 0(0 00|1 28|9 9D) \n)?){0,24}",
                "( (SWTPM_IO_Read|SWTPM_IO_Write|Ctrl Cmd): length [0-9]{1,2}\n( [0-9A-F]{2}){0,16} \n)?"
            )
        ) {
            if let Ok(read) = exchanges(&text) {
                let failures = openings(&read);
                for code in [PCR_CHANGED, 0x0000_099D] {
                    let answered = read.iter().filter(|exchange| exchange.answer == Some(code)).count();
                    let failed = failures.iter().flat_map(|opening| &opening.failed).filter(|session| session.code == code).count();
                    prop_assert!(failed <= answered, "{} failed of {} answered {:#x}", failed, answered, code);
                }
                prop_assert!(failures.iter().flat_map(|opening| &opening.failed).all(|session| session.code != 0));
            }
        }
    }
}
