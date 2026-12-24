// SPDX-License-Identifier: Apache-2.0

//! What a journal says of its work, and what the service does with it at
//! its start: start and recovery are one path (crash-only software,
//! Candea and Fox, at `HotOS` 2003).
//!
//! The owner's rule (Q-629 a): after a crash of the service, its work goes
//! on by itself, once; after a power loss -- or any restart of the machine
//! -- or the end of the person's session, the work waits for the person,
//! who is asked at the next opening of the app and told by a notification
//! at login (Resume, Discard), since a medium may have changed meanwhile.
//! [`disposition`] is that rule as a table.

use std::collections::BTreeMap;

use crate::journal::{Boot, Cause, Checkpoint, Identities, Outcome, Owner, Record};
use crate::work::Work;

/// What a journal says of its work.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct State {
    /// The token that names the work and its staging.
    pub token: u64,
    /// Whose it is.
    pub owner: Owner,
    /// The work.
    pub work: Work,
    /// What each source and the destination were once the work started,
    /// where it did.
    pub identities: Option<Identities>,
    /// How far it is.
    pub phase: Phase,
    /// The boot it last began or went on in.
    pub boot: Boot,
    /// How many times the service resumed it by itself since it began or
    /// the person last resumed it.
    pub automatic: u32,
    /// Why it stopped in order, where it did and has not gone on since.
    pub interrupted: Option<Cause>,
    /// The file roots whose names a run made empty before giving them,
    /// each with the device and inode of what it made where that was
    /// recorded: what a run cut short in between may have left under the
    /// root's name.
    pub claims: BTreeMap<u64, Option<(u64, u64)>>,
}

/// How far a piece of work is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Phase {
    /// Its output is being written, and this much of it is on the disk.
    Writing(Checkpoint),
    /// Its output is on the disk under its staging names, each root's
    /// inode as said.
    Staged(Vec<u64>),
    /// Its output has its names, on the disk.
    Published,
    /// It ended.
    Ended(Outcome),
}

/// What the service does with a piece of work it finds at its start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Disposition {
    /// It goes on, by the service's own doing.
    Resume,
    /// It waits for the person to resume or discard it.
    Ask(Interruption),
    /// It ended so: its result is shown until the person dismisses it.
    Show(Outcome),
}

/// Why a piece of work waits for the person.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Interruption {
    /// The service stopped under it a second time without the person
    /// resuming it in between.
    StoppedTwice,
    /// The machine restarted under it: a power loss, a crash of the system
    /// or a restart.
    Restart,
    /// The person's session ended.
    SessionEnd,
    /// The service went on after its own crash, and was not handed the
    /// files again: the service manager kept none of them for it.
    Released,
}

impl Interruption {
    /// The word it is written with on the bus.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::StoppedTwice => "stopped-twice",
            Self::Restart => "restart",
            Self::SessionEnd => "session-end",
            Self::Released => "released",
        }
    }
}

/// What `records` say of their work: none where they do not begin with it.
#[must_use]
pub fn state(records: &[Record]) -> Option<State> {
    let Some(Record::Begun {
        boot,
        token,
        owner,
        work,
    }) = records.first()
    else {
        return None;
    };
    let mut state = State {
        token: *token,
        owner: owner.clone(),
        work: work.clone(),
        identities: None,
        phase: Phase::Writing(Checkpoint::default()),
        boot: *boot,
        automatic: 0,
        interrupted: None,
        claims: BTreeMap::new(),
    };
    for record in &records[1..] {
        match record {
            Record::Begun { .. } => {}
            Record::Identified(identities) => state.identities = Some(identities.clone()),
            Record::Checkpoint(checkpoint) => state.phase = Phase::Writing(*checkpoint),
            Record::Staged(inodes) => state.phase = Phase::Staged(inodes.clone()),
            Record::Claiming(root) => {
                state.claims.insert(*root, None);
            }
            Record::Claimed {
                root,
                device,
                inode,
            } => {
                state.claims.insert(*root, Some((*device, *inode)));
            }
            Record::Published => state.phase = Phase::Published,
            Record::Resumed { automatic, boot } => {
                state.automatic = if *automatic { state.automatic + 1 } else { 0 };
                state.boot = *boot;
                state.interrupted = None;
            }
            Record::Interrupted(cause) => state.interrupted = Some(*cause),
            Record::Ended(outcome) => state.phase = Phase::Ended(outcome.clone()),
        }
    }
    Some(state)
}

/// What the service does with `state`, found at its start in boot `boot`.
#[must_use]
pub fn disposition(state: &State, boot: Boot) -> Disposition {
    if let Phase::Ended(outcome) = &state.phase {
        Disposition::Show(outcome.clone())
    } else if state.interrupted == Some(Cause::SessionEnd) {
        Disposition::Ask(Interruption::SessionEnd)
    } else if state.boot != boot {
        Disposition::Ask(Interruption::Restart)
    } else if state.automatic > 0 {
        Disposition::Ask(Interruption::StoppedTwice)
    } else {
        Disposition::Resume
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    use super::{Disposition, Interruption, Phase, State, disposition, state};
    use crate::journal::{Boot, Cause, Checkpoint, Identities, Identity, Outcome, Owner, Record};
    use crate::work::{Conflict, Copy, Kind, Words, Work};

    const BOOT: Boot = Boot([1; 16]);
    const LATER: Boot = Boot([2; 16]);

    fn work() -> Work {
        Work {
            kind: Kind::Copy(Copy {
                sources: vec![PathBuf::from("/a")],
                destination: PathBuf::from("/d"),
                conflict: Conflict::Refuse,
            }),
            words: Words {
                title: "t".to_owned(),
                interrupted: "i".to_owned(),
                resume: "r".to_owned(),
                discard: "d".to_owned(),
            },
        }
    }

    fn begun() -> Record {
        Record::Begun {
            boot: BOOT,
            token: 9,
            owner: Owner::Person,
            work: work(),
        }
    }

    fn of(records: &[Record]) -> State {
        state(records).expect("a state")
    }

    /// Verifies: REQ-OPS-3. Technique: state-transition. Oracle:
    /// specification.
    #[test]
    fn each_record_moves_the_work_s_state_as_it_says() {
        let identity = Identity {
            filesystem: 1,
            inode: 2,
            size: 3,
            seconds: 4,
            nanoseconds: 5,
        };
        let checkpoint = Checkpoint {
            items: 4,
            offset: 5,
            bytes: 6,
        };
        let fresh = of(&[begun()]);
        assert_eq!(
            fresh,
            State {
                token: 9,
                owner: Owner::Person,
                work: work(),
                identities: None,
                phase: Phase::Writing(Checkpoint::default()),
                boot: BOOT,
                automatic: 0,
                interrupted: None,
                claims: BTreeMap::new(),
            }
        );
        let written = of(&[
            begun(),
            Record::Identified(Identities {
                sources: vec![identity],
                destination: identity,
            }),
            Record::Checkpoint(checkpoint),
            Record::Interrupted(Cause::SessionEnd),
        ]);
        assert_eq!(
            written.identities,
            Some(Identities {
                sources: vec![identity],
                destination: identity
            })
        );
        assert_eq!(written.phase, Phase::Writing(checkpoint));
        assert_eq!(written.interrupted, Some(Cause::SessionEnd));
        let resumed = of(&[
            begun(),
            Record::Interrupted(Cause::SessionEnd),
            Record::Resumed {
                automatic: true,
                boot: LATER,
            },
            Record::Resumed {
                automatic: true,
                boot: LATER,
            },
        ]);
        assert_eq!(
            (resumed.automatic, resumed.boot, resumed.interrupted),
            (2, LATER, None)
        );
        let by_the_person = of(&[
            begun(),
            Record::Resumed {
                automatic: true,
                boot: BOOT,
            },
            Record::Resumed {
                automatic: false,
                boot: BOOT,
            },
        ]);
        assert_eq!(by_the_person.automatic, 0);
        assert_eq!(
            of(&[begun(), Record::Staged(vec![7])]).phase,
            Phase::Staged(vec![7])
        );
        assert_eq!(of(&[begun(), Record::Published]).phase, Phase::Published);
        // A file's name marked before it is made, and what was made
        // recorded after: the mark alone proves no file the run's own.
        assert_eq!(
            of(&[
                begun(),
                Record::Claiming(0),
                Record::Claimed {
                    root: 0,
                    device: 8,
                    inode: 9,
                },
                Record::Claiming(1),
            ])
            .claims,
            BTreeMap::from([(0, Some((8, 9))), (1, None)])
        );
        assert_eq!(
            of(&[begun(), Record::Ended(Outcome::Cancelled)]).phase,
            Phase::Ended(Outcome::Cancelled)
        );
        // A second beginning, which the reader never hands over, changes
        // nothing.
        assert_eq!(of(&[begun(), begun()]), fresh);
        assert_eq!(state(&[Record::Published]), None);
        assert_eq!(state(&[]), None);
    }

    /// Verifies: REQ-OPS-3. Technique: decision-table. Oracle:
    /// specification.
    #[test]
    fn work_goes_on_by_itself_once_after_a_crash_of_the_service_and_asks_otherwise() {
        let crashed = of(&[begun()]);
        assert_eq!(disposition(&crashed, BOOT), Disposition::Resume);
        let twice = of(&[
            begun(),
            Record::Resumed {
                automatic: true,
                boot: BOOT,
            },
        ]);
        assert_eq!(
            disposition(&twice, BOOT),
            Disposition::Ask(Interruption::StoppedTwice)
        );
        assert_eq!(
            disposition(&crashed, LATER),
            Disposition::Ask(Interruption::Restart)
        );
        assert_eq!(
            disposition(&twice, LATER),
            Disposition::Ask(Interruption::Restart)
        );
        let ended_session = of(&[begun(), Record::Interrupted(Cause::SessionEnd)]);
        for boot in [BOOT, LATER] {
            assert_eq!(
                disposition(&ended_session, boot),
                Disposition::Ask(Interruption::SessionEnd)
            );
        }
        for outcome in [
            Outcome::Finished,
            Outcome::Failed("full".to_owned()),
            Outcome::Cancelled,
        ] {
            let ended = of(&[
                begun(),
                Record::Interrupted(Cause::SessionEnd),
                Record::Ended(outcome.clone()),
            ]);
            assert_eq!(disposition(&ended, LATER), Disposition::Show(outcome));
        }
        // Resumed by the person after it was asked: it goes on by itself
        // once more after the next crash.
        let asked = of(&[
            begun(),
            Record::Resumed {
                automatic: true,
                boot: BOOT,
            },
            Record::Resumed {
                automatic: false,
                boot: BOOT,
            },
        ]);
        assert_eq!(disposition(&asked, BOOT), Disposition::Resume);
    }

    /// Verifies: REQ-OPS-3. Technique: exhaustive. Oracle: specification.
    #[test]
    fn each_interruption_has_its_word() {
        assert_eq!(
            [
                Interruption::StoppedTwice,
                Interruption::Restart,
                Interruption::SessionEnd,
                Interruption::Released
            ]
            .map(Interruption::word),
            ["stopped-twice", "restart", "session-end", "released"]
        );
    }
}
