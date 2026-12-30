// SPDX-License-Identifier: Apache-2.0

//! The one evaluator of a machine's status (decision 0302): each reading
//! judged by its runtime catalogue entry's evaluator
//! (`atomos_catalogue::runtime::evaluate`, the one place a check is
//! raised) -- never judged again here -- and held as the status model's
//! item, made by its one `judge`; the open findings kept, each raised and
//! cleared in the journal by the catalogue's messages.
//!
//! **No history** (Q-473): an evaluation holds the current model and the
//! open findings, each with the moment it was raised; nothing older is
//! kept.
//!
//! **A finding is open** from the first evaluation whose verdict on its
//! item is a warning or a fault, and is cleared by the first that judges
//! it fine or a notice, or no longer has the item; one judged unknown in
//! between stays open, as nothing says it was mended. A finding whose
//! verdict changes while open -- a warning that became a fault -- is said
//! again at its new verdict, still raised at its first moment.

use std::collections::BTreeMap;
use std::time::Duration;

use atomos_catalogue::Entry;
use atomos_catalogue::runtime::{self, evaluate};
use atomos_catalogue::status::Verdict;
use atomos_journal::entry::{Entry as Line, FieldName};
use atomos_journal::field::{Field, Personal, Technical};
use atomos_journal::message::node::{FINDING_CLEARED, FINDING_RAISED, STATUS_VERDICT};
use atomos_journal::{Journal, Priority};
use atomos_status::table::{self, ItemId, Spec};
use atomos_status::{
    Agent, Detail, Fact, Facts, Freshness, Item, Reading, Rule, Stated, Status, Tier, Timestamp,
    Unreadable, Value, Via, judge,
};

use super::readings::{Readings, Room, Unread};

/// How long after it was read a reading is judged: two of the agent's
/// rounds, so that the reading of one round is never stale before the
/// next is made.
pub const FRESHNESS: Freshness = Freshness {
    read_within: Duration::from_mins(2),
    told_within: None,
};

/// How what the time service said is judged: read as every reading is,
/// and told as of the moment its synchronisation was taken (`updated`) no
/// longer than the interface's one bound ago,
/// [`atomos_time_interface::STALE_AFTER`], which the time service serves
/// and trusts by too -- a synchroniser that hung, or a service that went
/// quiet, leaves the clock unknown, never fine.
pub const RECORDED: Freshness = Freshness {
    read_within: FRESHNESS.read_within,
    told_within: Some(atomos_time_interface::STALE_AFTER),
};

/// The field of [`FINDING_RAISED`] and [`FINDING_CLEARED`] naming the
/// finding's entry.
pub const FINDING: FieldName = FieldName::new("ATOMOS_FINDING");

/// The field naming the item it is about.
pub const ITEM: FieldName = FieldName::new("ATOMOS_ITEM");

/// The field naming when it was raised, in RFC 3339.
pub const RAISED: FieldName = FieldName::new("ATOMOS_RAISED");

/// A reading judged by a runtime check's evaluator alone, the one place
/// its entry is raised (C-WARNINGS-2): its verdict the evaluator's for the
/// value read, its entry the one the evaluator names -- asked of it for
/// no reading, as a source not read is judged.
struct Evaluated<T> {
    evaluate: fn(Option<&T>) -> runtime::Judged,
    /// How old what it judges may be.
    freshness: Freshness,
}

impl<T> Rule<T> for Evaluated<T> {
    fn verdict(&self, value: &T) -> Verdict {
        (self.evaluate)(Some(value)).verdict
    }

    fn freshness(&self) -> Freshness {
        self.freshness
    }

    fn entry(&self) -> Option<&'static Entry> {
        Some((self.evaluate)(None).entry)
    }

    fn state(&self, _value: &T) -> Option<&'static str> {
        // None of the agent's checks judges a state its source names.
        None
    }
}

/// The clock, as the time service says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Clock {
    synchronised: bool,
    /// How far off, in nanoseconds: positive where it is behind.
    offset: Option<i64>,
}

impl Facts for Clock {
    fn facts(&self) -> Vec<Fact> {
        let mut facts = vec![Fact {
            term: "synchronised".into(),
            value: Value::Word(if self.synchronised { "yes" } else { "no" }.into()),
        }];
        if let Some(offset) = self.offset {
            facts.push(Fact {
                term: if offset < 0 { "ahead by" } else { "behind by" }.into(),
                value: Value::Duration(Duration::from_nanos(offset.unsigned_abs())),
            });
        }
        facts
    }
}

impl Facts for Room {
    fn facts(&self) -> Vec<Fact> {
        vec![
            Fact {
                term: "available".into(),
                value: Value::Ratio {
                    part: self.available,
                    whole: self.size,
                },
            },
            Fact {
                term: "free".into(),
                value: Value::Bytes(self.available),
            },
            Fact {
                term: "of".into(),
                value: Value::Bytes(self.size),
            },
        ]
    }
}

/// What powers the machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Power(atomos_power::supply::Supply);

impl Facts for Power {
    fn facts(&self) -> Vec<Fact> {
        let mut facts = vec![Fact {
            term: "on".into(),
            value: Value::Word(
                if self.0.on_battery() {
                    "battery"
                } else {
                    "mains"
                }
                .into(),
            ),
        }];
        if let Some(battery) = self.0.battery {
            if let Some(percent) = battery.percent {
                facts.push(Fact {
                    term: "battery".into(),
                    value: Value::Ratio {
                        part: u64::from(percent),
                        whole: 100,
                    },
                });
            }
            facts.push(Fact {
                term: "charging".into(),
                value: Value::Word(if battery.charging { "yes" } else { "no" }.into()),
            });
        }
        facts
    }
}

/// A finding open: its entry, the item it is about, its verdict and the
/// moment it was raised.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Open {
    /// Its entry.
    pub entry: &'static Entry,
    /// The item it is about.
    pub item: String,
    /// Its verdict now: a warning or a fault.
    pub verdict: Verdict,
    /// When it was raised.
    pub raised: Timestamp,
}

/// The evaluator: the findings open, by their entry and item.
#[derive(Debug, Default)]
pub struct Evaluator {
    open: BTreeMap<(&'static str, String), Open>,
}

impl Evaluator {
    /// An evaluator with no finding open.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The findings open, in the order of their entries and items.
    pub fn open(&self) -> impl Iterator<Item = &Open> {
        self.open.values()
    }

    /// The status `readings`, read at `now`, come to, as root reads it --
    /// every value; a caller's view is its tier's -- and each finding
    /// raised or cleared said to `journal`.
    pub fn evaluate(
        &mut self,
        readings: &Readings,
        now: Timestamp,
        journal: &mut dyn Journal,
    ) -> Status {
        let machine = reading(&readings.machine, now, |name| {
            let value = vec![Fact {
                term: "name".into(),
                value: Value::Name(name.clone()),
            }];
            (value, None)
        });
        // What the time service said, as of the moment its synchronisation
        // was taken.
        let clock = reading(&readings.clock, now, |said| {
            let clock = Clock {
                synchronised: said.standing == atomos_time_interface::Standing::Synchronised,
                offset: said.offset,
            };
            let updated = said
                .updated
                .and_then(|updated| Timestamp::from_nanosecond(i128::from(updated)).ok());
            (clock, updated)
        });
        let state = reading(&readings.state, now, |room| (*room, None));
        let power = reading(&readings.supply, now, |supply| (Power(*supply), None));
        let stated = Stated {
            freshness: FRESHNESS,
        };
        let judged = [
            (&table::MACHINE, judge(&machine, &stated, now)),
            (
                &table::TIME,
                judge(
                    &clock,
                    &Evaluated {
                        evaluate: |clock: Option<&Clock>| {
                            evaluate::clock_offset(clock.and_then(|clock| clock.offset))
                        },
                        freshness: RECORDED,
                    },
                    now,
                ),
            ),
            (
                &table::STORAGE_STATE,
                judge(
                    &state,
                    &Evaluated {
                        evaluate: |room: Option<&Room>| {
                            evaluate::file_system_room(
                                "/",
                                room.map(|room| (room.available, room.size)),
                            )
                        },
                        freshness: FRESHNESS,
                    },
                    now,
                ),
            ),
            (
                &table::HEALTH_POWER,
                judge(
                    &power,
                    &Evaluated {
                        evaluate: |power: Option<&Power>| {
                            evaluate::battery_low(
                                power.and_then(|power| power.0.battery?.percent),
                                power.is_some_and(|power| power.0.on_battery()),
                            )
                        },
                        freshness: FRESHNESS,
                    },
                    now,
                ),
            ),
        ];
        // Each a row of one item, whose identifier is its row's.
        let mut items: Vec<Item> = judged
            .into_iter()
            .filter_map(|(spec, judged)| ItemId::of(spec).ok().map(|id| Item::new(id, judged)))
            .collect();
        self.follow(&mut items, now, journal);
        items.sort_by_key(|item| order(item.id().spec()));
        Status {
            machine: readings
                .machine
                .as_ref()
                .map_or_else(|_| "this machine".to_owned(), Clone::clone),
            version: atomos_version::STATED.to_owned(),
            via: Via::Here,
            tier: Tier::Root,
            at: now,
            agent: Agent::Answered,
            items,
        }
    }

    /// The findings of `items` followed: each raised, changed or cleared
    /// since the last evaluation said, and each item a finding is open on
    /// given the moment it was raised.
    fn follow(&mut self, items: &mut [Item], now: Timestamp, journal: &mut dyn Journal) {
        let mut seen = BTreeMap::new();
        for item in items.iter_mut() {
            let (Some(entry), Some(verdict)) = (item.judged().entry(), item.verdict()) else {
                continue;
            };
            let key = (entry.id, item.id().to_string());
            let open = match (self.open.remove(&key), verdict) {
                (None, Verdict::Warning | Verdict::Fault) => {
                    let open = Open {
                        entry,
                        item: key.1.clone(),
                        verdict,
                        raised: now,
                    };
                    said(journal, &open, true);
                    Some(open)
                }
                (Some(mut open), Verdict::Warning | Verdict::Fault) => {
                    if open.verdict != verdict {
                        open.verdict = verdict;
                        said(journal, &open, true);
                    }
                    Some(open)
                }
                // Not known now: nothing says it was mended.
                (Some(open), Verdict::Unknown) => Some(open),
                (Some(open), Verdict::Fine | Verdict::Notice) => {
                    said(journal, &open, false);
                    None
                }
                (None, _) => None,
            };
            if let Some(open) = open {
                let raised = Detail {
                    fact: Fact {
                        term: "raised".into(),
                        value: Value::Moment(open.raised),
                    },
                    tier: Tier::Anyone,
                };
                *item = item.clone().with_details(vec![raised]);
                seen.insert(key, open);
            }
        }
        // An item no longer there takes its findings with it.
        for open in std::mem::replace(&mut self.open, seen).into_values() {
            said(journal, &open, false);
        }
    }
}

/// What was read of a source at `now`, as `value` makes it a reading's
/// value and the moment it holds as of, where it tells one, or why it was
/// not.
fn reading<S, T>(
    read: &Result<S, Unread>,
    now: Timestamp,
    value: impl Fn(&S) -> (T, Option<Timestamp>),
) -> Reading<T> {
    match read {
        Ok(read) => {
            let (value, as_of) = value(read);
            Reading::Read {
                value,
                at: now,
                as_of,
            }
        }
        Err(why) => Reading::Unreadable(Unreadable::Source {
            why: atomos_error::said(why),
        }),
    }
}

/// A row's place in the table, which a status's items keep.
fn order(spec: &'static Spec) -> usize {
    table::ALL
        .iter()
        .position(|row| std::ptr::eq(*row, spec))
        .unwrap_or(table::ALL.len())
}

/// `open` said as raised, at its verdict now, or as cleared.
fn said(journal: &mut dyn Journal, open: &Open, raised: bool) {
    let moment = open.raised.to_string();
    let (message, priority, text) = if raised {
        (
            &FINDING_RAISED,
            match open.verdict {
                Verdict::Fault => Priority::Error,
                _ => Priority::Warning,
            },
            format!(
                "{}: {}, raised at {moment}",
                open.entry.id,
                open.verdict.word()
            ),
        )
    } else {
        (
            &FINDING_CLEARED,
            Priority::Notice,
            format!("{}: cleared, raised at {moment}", open.entry.id),
        )
    };
    journal.record(&Line::new(priority, message, &text).with(&[
        Field::new(FINDING, &Technical(open.entry.id)),
        // The item names its subject, a dataset's name among them, which
        // may carry its person's: personal detail, in its field alone and
        // never in the message's text (decision 0352).
        Field::new(ITEM, &Personal(open.item.as_str())),
        Field::new(STATUS_VERDICT, &Technical(open.verdict.word())),
        Field::new(RAISED, &Technical(&moment)),
    ]));
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use atomos_catalogue::status::Verdict;
    use atomos_journal::message::node::{FINDING_CLEARED, FINDING_RAISED};
    use atomos_journal::{Recorded, Recording};
    use atomos_power::supply::{Battery, Supply};
    use atomos_status::table::{self, ItemId};
    use atomos_status::{Assessment, Fact, Status, Timestamp, Value};
    use atomos_syscall_process::Errno;

    use super::{Evaluator, FRESHNESS};
    use crate::status::readings::{Readings, Room, Unread};

    /// Each entry `journal` kept: its message's name, finding, item and
    /// verdict.
    fn findings(journal: &Recording) -> Vec<(&'static str, String, String, String)> {
        let field = |entry: &Recorded, name: &str| {
            entry
                .fields
                .iter()
                .find(|(field, _)| field == name)
                .map_or_else(String::new, |(_, value)| value.clone())
        };
        journal
            .entries
            .iter()
            .map(|entry| {
                (
                    entry.message.map_or("-", |message| message.id),
                    field(entry, "ATOMOS_FINDING"),
                    field(entry, "ATOMOS_ITEM"),
                    field(entry, "ATOMOS_STATUS_VERDICT"),
                )
            })
            .collect()
    }

    /// A moment `seconds` after the tests' first.
    fn at(seconds: i64) -> Timestamp {
        Timestamp::from_second(1_798_293_720 + seconds).expect("a moment")
    }

    /// Readings of a machine whose clock is `offset` nanoseconds off, whose
    /// state has `available` of 1000 bytes and which runs on a battery at
    /// `percent`.
    fn readings(offset: i64, available: u64, percent: u8) -> Readings {
        Readings {
            machine: Ok("laptop".to_owned()),
            clock: Ok(atomos_time_interface::Synchronisation {
                standing: atomos_time_interface::Standing::Synchronised,
                offset: Some(offset),
                updated: Some(nanoseconds(at(0))),
                ..atomos_time_interface::Synchronisation::default()
            }),
            state: Ok(Room {
                available,
                size: 1_000,
            }),
            supply: Ok(Supply {
                mains: false,
                outside: false,
                battery: Some(Battery {
                    percent: Some(percent),
                    charging: false,
                }),
            }),
        }
    }

    /// The verdict of the item of row `spec` in `status`.
    fn verdict(status: &Status, spec: &'static table::Spec) -> Option<Verdict> {
        let id = ItemId::of(spec).expect("one item");
        status
            .items
            .iter()
            .find(|item| *item.id() == id)
            .and_then(atomos_status::Item::verdict)
    }

    /// Verifies: REQ-STATUS-18. Technique: boundary -- each check at its
    /// bounds, read by its own evaluator. Oracle: the runtime catalogue's
    /// rows (0.1 s and 1 s of the clock, 10 % and 5 % of the state's room,
    /// 20 % and 5 % of the battery).
    #[test]
    fn each_reading_is_judged_by_its_check_s_evaluator_into_its_item() {
        let mut journal = Recording::default();
        let mut evaluator = Evaluator::new();
        let fine = evaluator.evaluate(&readings(99_999_999, 101, 21), at(0), &mut journal);
        assert_eq!(verdict(&fine, &table::MACHINE), Some(Verdict::Fine));
        assert_eq!(verdict(&fine, &table::TIME), Some(Verdict::Fine));
        assert_eq!(verdict(&fine, &table::STORAGE_STATE), Some(Verdict::Fine));
        assert_eq!(verdict(&fine, &table::HEALTH_POWER), Some(Verdict::Fine));
        assert_eq!(fine.machine, "laptop");
        assert_eq!(fine.at, at(0));
        let ids: Vec<String> = fine
            .items
            .iter()
            .map(|item| item.id().to_string())
            .collect();
        assert_eq!(ids, ["machine", "health.power", "time", "storage.state"]);
        let warned = evaluator.evaluate(&readings(-100_000_000, 100, 20), at(60), &mut journal);
        assert_eq!(verdict(&warned, &table::TIME), Some(Verdict::Warning));
        assert_eq!(
            verdict(&warned, &table::STORAGE_STATE),
            Some(Verdict::Warning)
        );
        assert_eq!(
            verdict(&warned, &table::HEALTH_POWER),
            Some(Verdict::Warning)
        );
        let faulted = evaluator.evaluate(&readings(1_000_000_000, 50, 5), at(120), &mut journal);
        assert_eq!(verdict(&faulted, &table::TIME), Some(Verdict::Fault));
        assert_eq!(
            verdict(&faulted, &table::STORAGE_STATE),
            Some(Verdict::Fault)
        );
        assert_eq!(
            verdict(&faulted, &table::HEALTH_POWER),
            Some(Verdict::Fault)
        );
        // The facts each says, in its base unit.
        let time = faulted
            .items
            .iter()
            .find(|item| item.id().to_string() == "time")
            .expect("the time");
        let Assessment::Judged { facts, .. } = time.judged().assessment() else {
            panic!("the time was read");
        };
        assert_eq!(
            facts,
            &[
                Fact {
                    term: "synchronised".into(),
                    value: Value::Word("yes".into()),
                },
                Fact {
                    term: "behind by".into(),
                    value: Value::Duration(std::time::Duration::from_secs(1)),
                },
            ]
        );
        assert!(FRESHNESS.read_within >= super::super::ROUND * 2);
    }

    /// Verifies: REQ-STATUS-18. Technique: partition -- a machine on mains
    /// whose battery charges and says no charge. Oracle: specification (what
    /// is read is said, and nothing that is not).
    #[test]
    fn a_machine_on_mains_says_so_and_no_charge_its_battery_does_not_say() {
        use super::{Facts as _, Power};
        let power = Power(Supply {
            mains: true,
            outside: true,
            battery: Some(Battery {
                percent: None,
                charging: true,
            }),
        });
        assert_eq!(
            power.facts(),
            [
                Fact {
                    term: "on".into(),
                    value: Value::Word("mains".into()),
                },
                Fact {
                    term: "charging".into(),
                    value: Value::Word("yes".into()),
                },
            ]
        );
    }

    /// Verifies: REQ-STATUS-18. Technique: partition -- each source
    /// unreadable, and a clock not synchronised. Oracle: decision 0302 (a
    /// source that cannot be read is unknown, said with why).
    #[test]
    fn a_source_that_cannot_be_read_is_unknown_and_says_why() {
        let mut journal = Recording::default();
        let unread = Readings {
            machine: Err(Unread::NameNotText),
            clock: Err(Unread::Unanswered(PathBuf::from("status"))),
            state: Err(Unread::Room(PathBuf::from("/gone"), Errno::NOENT)),
            supply: Err(Unread::NameNotText),
        };
        let status = Evaluator::new().evaluate(&unread, at(0), &mut journal);
        assert_eq!(status.machine, "this machine");
        for spec in [
            &table::MACHINE,
            &table::TIME,
            &table::STORAGE_STATE,
            &table::HEALTH_POWER,
        ] {
            assert_eq!(
                verdict(&status, spec),
                Some(Verdict::Unknown),
                "{}",
                spec.pattern()
            );
        }
        let mut unsynchronised = readings(0, 500, 50);
        unsynchronised.clock = Ok(atomos_time_interface::Synchronisation::default());
        let status = Evaluator::new().evaluate(&unsynchronised, at(0), &mut journal);
        assert_eq!(verdict(&status, &table::TIME), Some(Verdict::Unknown));
        // Unknown raises nothing.
        assert_eq!(journal, Recording::default());
    }

    /// `moment` in nanoseconds since 1970, as the time service says its
    /// `updated`.
    fn nanoseconds(moment: Timestamp) -> i64 {
        i64::try_from(moment.as_nanosecond()).expect("a moment of the synchronisation")
    }

    /// Verifies: REQ-STATUS-18. Technique: partition -- a clock whose
    /// synchronisation names no offset. Oracle: specification (only what was read
    /// is said).
    #[test]
    fn a_clock_that_names_no_offset_says_only_whether_it_is_synchronised() {
        use atomos_status::Facts as _;
        let clock = super::Clock {
            synchronised: false,
            offset: None,
        };
        assert_eq!(
            clock.facts(),
            vec![Fact {
                term: "synchronised".into(),
                value: Value::Word("no".into()),
            }]
        );
    }

    /// Verifies: REQ-STATUS-18. Technique: boundary -- a synchronisation
    /// taken the interface's bound ago and a nanosecond more, and one of
    /// no moment. Oracle: the time service's interface (`STALE_AFTER`, the
    /// bound `atomos-time serve` serves by: a synchroniser that hung leaves
    /// the clock unknown, never fine).
    #[test]
    fn what_the_time_service_said_is_judged_as_of_when_it_was_taken_by_its_one_bound() {
        use atomos_status::Cause;
        let mut journal = Recording::default();
        let bound = i64::try_from(atomos_time_interface::STALE_AFTER.as_secs()).expect("seconds");
        let written = |updated: Option<i64>| Readings {
            clock: Ok(atomos_time_interface::Synchronisation {
                standing: atomos_time_interface::Standing::Synchronised,
                offset: Some(0),
                updated,
                ..atomos_time_interface::Synchronisation::default()
            }),
            ..readings(0, 500, 50)
        };
        let at_the_bound = written(Some(nanoseconds(at(0))));
        let status = Evaluator::new().evaluate(&at_the_bound, at(bound), &mut journal);
        assert_eq!(verdict(&status, &table::TIME), Some(Verdict::Fine));
        let past = written(Some(nanoseconds(at(0)) - 1));
        let status = Evaluator::new().evaluate(&past, at(bound), &mut journal);
        assert_eq!(verdict(&status, &table::TIME), Some(Verdict::Unknown));
        let undated = Evaluator::new().evaluate(&written(None), at(0), &mut journal);
        assert_eq!(verdict(&undated, &table::TIME), Some(Verdict::Unknown));
        let time = |status: &Status| {
            status
                .items
                .iter()
                .find(|item| item.id().to_string() == "time")
                .map(|item| item.judged().assessment().clone())
        };
        assert!(
            matches!(
                time(&status),
                Some(Assessment::Unknown(Cause::Expired { .. }))
            ),
            "{:?}",
            time(&status)
        );
        assert!(
            matches!(time(&undated), Some(Assessment::Unknown(Cause::Undated))),
            "{:?}",
            time(&undated)
        );
    }

    /// Verifies: REQ-STATUS-18. Technique: state-transition -- fine,
    /// warning, fault, unknown, fine, and an item gone. Oracle:
    /// specification (a finding raised once, said again at a new verdict,
    /// kept while unknown, cleared once).
    #[test]
    fn a_finding_is_raised_once_said_at_each_new_verdict_and_cleared_once() {
        let mut journal = Recording::default();
        let mut evaluator = Evaluator::new();
        let room = |available| readings(0, available, 50);
        evaluator.evaluate(&room(500), at(0), &mut journal);
        assert_eq!(journal, Recording::default());
        let raised = evaluator.evaluate(&room(100), at(60), &mut journal);
        evaluator.evaluate(&room(90), at(120), &mut journal);
        let faulted = evaluator.evaluate(&room(10), at(180), &mut journal);
        let mut unknown = room(10);
        unknown.state = Err(Unread::Room(PathBuf::from("/gone"), Errno::NOENT));
        evaluator.evaluate(&unknown, at(240), &mut journal);
        assert_eq!(evaluator.open().count(), 1);
        evaluator.evaluate(&room(500), at(300), &mut journal);
        assert_eq!(evaluator.open().count(), 0);
        let finding = |name: &'static str, verdict: &str| {
            (
                name,
                "file-system-room".to_owned(),
                "storage.state".to_owned(),
                verdict.to_owned(),
            )
        };
        assert_eq!(
            findings(&journal),
            [
                finding(FINDING_RAISED.id, "warning"),
                finding(FINDING_RAISED.id, "fault"),
                finding(FINDING_CLEARED.id, "fault"),
            ]
        );
        // Raised at its first moment, which the item says while it is open.
        let raised_at = |status: &Status| {
            status
                .items
                .iter()
                .find(|item| item.id().to_string() == "storage.state")
                .and_then(|item| item.details_for(atomos_status::Tier::Anyone))
                .and_then(|(details, _)| details.first().map(|detail| detail.fact.clone()))
        };
        let since = Some(Fact {
            term: "raised".into(),
            value: Value::Moment(at(60)),
        });
        assert_eq!(raised_at(&raised), since);
        assert_eq!(raised_at(&faulted), since);
        assert!(journal.entries.iter().all(|entry| {
            entry
                .fields
                .iter()
                .any(|(name, value)| name == "ATOMOS_RAISED" && *value == at(60).to_string())
        }));
        // A finding whose item is gone -- a pool exported, a unit removed --
        // is cleared with it.
        let mut evaluator = Evaluator::new();
        let mut journal = Recording::default();
        let status = evaluator.evaluate(&readings(0, 50, 50), at(0), &mut journal);
        let mut items: Vec<_> = status
            .items
            .into_iter()
            .filter(|item| item.id().to_string() != "storage.state")
            .collect();
        evaluator.follow(&mut items, at(60), &mut journal);
        assert_eq!(evaluator.open().count(), 0);
        assert_eq!(
            findings(&journal),
            [
                finding(FINDING_RAISED.id, "fault"),
                finding(FINDING_CLEARED.id, "fault")
            ]
        );
    }
}
