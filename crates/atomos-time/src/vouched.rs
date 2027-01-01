// SPDX-License-Identifier: Apache-2.0

//! The latest time the machine vouches for (decision 0207, amended
//! 2026-12-29; roadmap M5.179): the time its clock read once it was set and
//! the quorum of its servers held, kept in the TPM beside the minimum
//! version ([`atomos_cryptography::tpm_policy::nv::NvIndex::Vouched`],
//! decision 0094's table) -- the floor no step of an unset clock lands
//! below.
//!
//! The image's date alone is a floor as old as the image. Whoever holds the
//! keys of a time operator's retired certificate -- one that ended after
//! the image's date -- could, while the clock is not set, step it back to a
//! time that certificate was still valid at, where the other operators are
//! out of reach (decision 0207, *What is left*). Every time the machine
//! itself saw its clock right lies after every such certificate's end that
//! it saw: so the floor is the later of the image's date and that time,
//! for the steerer's every step and raise and for the certificates a key
//! exchange judges before the clock is set alike -- and an unset clock
//! behind it is raised to it as the service starts, as one behind the time
//! saved is, so that it never reads before a time the machine itself saw.
//!
//! **Who reads and writes it.** The steerer alone, which holds the clock's
//! bounds: it reads the record as it starts ([`judged`]) and writes it on
//! the synchronising process's word ([`crate::steering::Request::Vouch`]),
//! asked once the clock has stayed synchronised an hour without a break,
//! where the clock is set since the boot and the kernel marks it
//! synchronised -- a time of the clock it reads itself, never one it is
//! handed -- and again at most once every [`KEPT_EVERY`]: never a time one
//! operator alone gave where the quorum is two, nor a clock not yet set.
//! The process that talks to the network reaches no TPM: it asks the
//! steerer the floor ([`crate::steering::Request::Floor`]).
//!
//! **The wear of the TPM's memory, worked out.** A write is due only a day
//! after the time the record holds, and the steerer writes the time its
//! clock reads, which is that day later at least: every write raises the
//! record by a day or more. And no write takes it past the horizon of the
//! image that runs (above): over ten years of a machine's life, the newest
//! image's horizon lies those ten years and an image's five of life at
//! most beyond the record's first time, some 5,500 days -- and so some
//! 5,500 writes of the eight bytes at the very worst, however often it
//! starts and however far ahead a clock is driven. A clock that keeps the
//! true time raises it by ten years' 3,653 days, and writes as often at
//! the most -- the minimum version's counter is counted as often, once for
//! each day of the versions a machine runs (decision 0078, its table of
//! units: some 3,650 by 2036). Each [`forget`] begins the count anew. A
//! TPM that limits its rate of NV writes answers so (`TPM_RC_NV_RATE`),
//! which is said and tried again a day later.
//!
//! **A time set ahead, by an operator's fault.** Two operators that agree
//! on a wrong time ahead -- or one, where the project names one -- set the
//! clock ahead, and the steerer keeps that time. Every later boot then
//! refuses each step to the true time, which lies before it -- or, where
//! it lies past the servers' certificates, finds each ended and asks no
//! step -- and the clock stays unset; the steerer's entry at every start
//! names the floor the TPM keeps. Nothing on the machine lowers the
//! record by itself (detect and warn, never self-repair): root does, by
//! `atomos-time vouched forget` ([`forget`]), which writes nought into it --
//! the image's date then the floor again -- and the next boot's first set
//! clock is kept anew. A record that holds a time past the image's horizon
//! -- damaged, or kept by a later image than the one that runs -- is said
//! and not taken, and nothing is written over it until it is forgotten.

use atomos_cryptography::tpm::{Device, NvWriter, Tpm};
use atomos_cryptography::tpm_policy::nv::{NvIndex, Record};
use atomos_tpm::nv::{self, Held};

use crate::steering::{Bounds, Moment};

/// How many seconds at least lie between two times kept: a day. A machine
/// gives up a day of its floor at most to it, and the TPM's memory is
/// written once a day at most (above).
pub const KEPT_EVERY: i64 = 86_400;

/// How many seconds of the boot's time the clock stays synchronised, by
/// the kernel's mark at every request the steerer answers, after the
/// steerer's start and its last step or raise, before the steerer keeps
/// its time: an hour (decision 0207, *The hour held*) -- a day,
/// [`KEPT_EVERY`], for the boot's first time kept after a step or raise
/// more than a day past both the clock the boot began with and the
/// record. The synchronising process asks as often.
pub const HELD: i64 = 3_600;

/// The record of the latest time the machine vouches for, written and
/// read by its own empty authorization (decision 0094's table).
pub const INDEX: NvIndex = NvIndex::Vouched;

/// Where the time the machine vouches for is kept: the TPM's record, on
/// the machine [`InTheTpm`], a model in a test.
pub trait Anchor: std::fmt::Debug + Send {
    /// The count the record holds, whole seconds since 1970: none where it
    /// was never written.
    ///
    /// # Errors
    ///
    /// What the TPM, or the stack in front of it, answered:
    /// [`atomos_tpm::Error::Missing`] where it holds no record,
    /// [`atomos_tpm::Error::Foreign`] where another's index is there.
    fn read(&mut self) -> Result<Option<u64>, atomos_tpm::Error>;

    /// `count` written into the record.
    ///
    /// # Errors
    ///
    /// What the TPM, or the stack in front of it, answered.
    fn write(&mut self, count: u64) -> Result<(), atomos_tpm::Error>;
}

/// The record in the TPM on `device` -- on the machine the kernel's
/// resource manager -- each act in a context of its own, its storage
/// parent taken anew, so that nothing of the TPM is held between two acts
/// a day apart.
#[derive(Debug, Clone, Copy)]
pub struct InTheTpm(pub Device);

impl InTheTpm {
    /// The TPM opened and its storage parent taken.
    fn opened(self) -> Result<(Tpm, atomos_tpm::parent::StorageParent), atomos_tpm::Error> {
        let mut tpm = Tpm::open(self.0)?;
        let parent = atomos_tpm::parent::take(&mut tpm)?;
        Ok((tpm, parent))
    }
}

impl Anchor for InTheTpm {
    fn read(&mut self) -> Result<Option<u64>, atomos_tpm::Error> {
        let (mut tpm, parent) = self.opened()?;
        match nv::held(&mut tpm, &parent, INDEX, &[])? {
            Held::Absent => Err(atomos_tpm::Error::Missing(INDEX)),
            Held::Written(count) => Ok(Some(count)),
            // An index written by its own authorization has no policy to
            // be unbound from: what is not written holds no time.
            Held::Unwritten | Held::Unbound => Ok(None),
        }
    }

    fn write(&mut self, count: u64) -> Result<(), atomos_tpm::Error> {
        let (mut tpm, parent) = self.opened()?;
        nv::write(
            &mut tpm,
            &parent,
            Record::Vouched,
            &[],
            &NvWriter::Own,
            count,
        )
    }
}

/// What the steerer found as it started, and what it does with the record
/// from then on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judged {
    /// The time taken as the floor, where one is: a time the record holds
    /// later than the image's date and no later than its horizon.
    pub floor: Option<i64>,
    /// Whether, and from what, the record is written this boot.
    pub keeping: Keeping,
    /// What is said of it, where anything is beside the floor: why the
    /// record is not read or not taken.
    pub said: Option<String>,
}

/// Whether the steerer writes the record this boot, and from what.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Keeping {
    /// Not at all: the record could not be read as the steerer started --
    /// no TPM answered, the record is missing or another's, the TPM
    /// refused -- and nothing is written into what was not read.
    Unanchored,
    /// The record holds this, written whole seconds since 1970 -- none
    /// where it was never written -- and is written again a day after it.
    From(Option<u64>),
}

/// The decision table of the record as the steerer reads it at its start,
/// `read` ([`Anchor::read`]), for an image of the bounds `image`:
///
/// | The record | The floor | Written this boot | Said |
/// |---|---|---|---|
/// | not read: no TPM, none there, another's, refused | the image's date | never | why, a warning |
/// | never written, or nought (forgotten) | the image's date | once the clock is set | nothing |
/// | a time before the image's date | the image's date | once the clock is set | nothing |
/// | a time from the image's date to its horizon | that time | a day after it | nothing |
/// | a time past the horizon, or past any time | the image's date | never, until forgotten | a warning |
///
/// A time the record holds ahead of the true one -- an operator's fault --
/// is the fourth row: nothing at the start tells it from the true time,
/// and every step to the true time is refused and said.
#[must_use]
pub fn judged(read: Result<Option<u64>, atomos_tpm::Error>, image: Bounds) -> Judged {
    let count = match read {
        Ok(count) => count,
        Err(error) => {
            return Judged {
                floor: None,
                keeping: Keeping::Unanchored,
                said: Some(format!(
                    "the latest time the machine vouches for is not read, and the image's date \
                     alone bounds the clock this boot, nothing kept: {}",
                    atomos_error::said(&error)
                )),
            };
        }
    };
    let taken = count
        .and_then(|count| i64::try_from(count).ok())
        .filter(|seconds| *seconds <= image.horizon);
    match (count, taken) {
        (Some(count), None) => Judged {
            floor: None,
            keeping: Keeping::From(Some(count)),
            said: Some(format!(
                "{INDEX} holds {count} s since 1970, past the image's horizon {}: damaged, or kept \
                 by a later image than this one -- not taken, the image's date alone bounds the \
                 clock, and nothing is written over it until `atomos-time vouched forget` \
                 forgets it",
                Moment::whole(image.horizon)
            )),
        },
        (count, taken) => Judged {
            floor: taken.filter(|seconds| *seconds > image.floor),
            keeping: Keeping::From(count),
            said: None,
        },
    }
}

/// Whether a time is to be kept at `now`, whole seconds since 1970, after
/// `last` -- the time the record holds, or the moment a write into it was
/// last tried, whichever is later: where nothing is, or a day has passed
/// since. Worked out in 128 bits, so that no count the record holds
/// overflows it.
#[must_use]
pub fn due(now: i64, last: Option<u64>) -> bool {
    last.is_none_or(|last| i128::from(now) >= i128::from(last) + i128::from(KEPT_EVERY))
}

/// `atomos-time vouched forget`: nought written into the record, so that
/// the image's date alone bounds the clock from the next boot on, until
/// the clock is set and kept anew -- the one way a time kept ahead by an
/// operator's fault is lowered (above). What the record held before.
///
/// # Errors
///
/// What [`Anchor::read`] and [`Anchor::write`] refuse: a record never read
/// is never written.
pub fn forget(anchor: &mut dyn Anchor) -> Result<Option<u64>, atomos_tpm::Error> {
    let held = anchor.read()?;
    anchor.write(0)?;
    Ok(held)
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::tpm as binding;
    use proptest::prelude::{prop_assert_eq, proptest};

    use super::{Anchor, INDEX, Judged, KEPT_EVERY, Keeping, due, forget, judged};
    use crate::steering::Bounds;

    /// An image of 2026-12-01, its horizon 2031-12-02.
    const EPOCH: i64 = 1_796_083_200;

    fn image() -> Bounds {
        Bounds::of_the_image(EPOCH)
    }

    /// A record as a model: what it holds, and whether it answers.
    #[derive(Debug, Default)]
    struct Model {
        held: Option<u64>,
        refuse: bool,
        written: Vec<u64>,
    }

    impl Anchor for Model {
        fn read(&mut self) -> Result<Option<u64>, atomos_tpm::Error> {
            if self.refuse {
                return Err(atomos_tpm::Error::Missing(INDEX));
            }
            Ok(self.held)
        }

        fn write(&mut self, count: u64) -> Result<(), atomos_tpm::Error> {
            self.written.push(count);
            self.held = Some(count);
            Ok(())
        }
    }

    /// Verifies: REQ-TIME-266. Technique: decision-table -- every row of
    /// [`judged`]'s table, and the edges between them. Oracle:
    /// specification (decision 0207, *The floor the machine vouches for*).
    #[test]
    fn the_record_read_at_the_start_is_judged_by_its_decision_table() {
        let image = image();
        // Not read, whatever the cause -- no TPM, none there, another's,
        // refused: the image's date, nothing kept.
        for error in [
            atomos_tpm::Error::Tpm(binding::Error::Unreached {
                device: "/dev/tpmrm0".to_owned(),
                why: "No such file or directory".to_owned(),
            }),
            atomos_tpm::Error::Missing(INDEX),
            atomos_tpm::Error::Foreign {
                index: INDEX,
                found: vec![0, 11, 1],
            },
            atomos_tpm::Error::Tpm(binding::Error::Refused {
                command: "TPM2_NV_Read",
                answer: "TPM_RC_NV_LOCKED".to_owned(),
            }),
        ] {
            let judged = judged(Err(error), image);
            assert_eq!(judged.floor, None);
            assert_eq!(judged.keeping, Keeping::Unanchored);
            assert!(
                judged
                    .said
                    .as_deref()
                    .is_some_and(|said| said.contains("not read")),
                "{judged:?}"
            );
        }
        // Never written, nought, behind the image's date and at it: the
        // image's date, written once the clock is set.
        for count in [None, Some(0), Some(1), Some(EPOCH.cast_unsigned())] {
            assert_eq!(
                judged(Ok(count), image),
                Judged {
                    floor: None,
                    keeping: Keeping::From(count),
                    said: None
                },
                "{count:?}"
            );
        }
        // From the image's date on to its horizon: taken.
        for seconds in [EPOCH + 1, EPOCH + 86_400 * 365, image.horizon] {
            let count = Some(seconds.cast_unsigned());
            assert_eq!(
                judged(Ok(count), image),
                Judged {
                    floor: Some(seconds),
                    keeping: Keeping::From(count),
                    said: None
                },
                "{seconds}"
            );
        }
        // Past the horizon, or past any time: not taken, said, and never
        // written over.
        for count in [
            (image.horizon + 1).cast_unsigned(),
            i64::MAX.cast_unsigned(),
            u64::MAX,
        ] {
            let judged = judged(Ok(Some(count)), image);
            assert_eq!(judged.floor, None, "{count}");
            assert_eq!(judged.keeping, Keeping::From(Some(count)));
            assert!(
                judged
                    .said
                    .as_deref()
                    .is_some_and(|said| said.contains("past the image's horizon")
                        && said.contains(&count.to_string())),
                "{judged:?}"
            );
            let Keeping::From(last) = judged.keeping else {
                panic!("kept from what it holds");
            };
            assert!(!due(image.horizon, last), "{count}");
        }
    }

    /// Verifies: REQ-TIME-267. Technique: boundary -- a day after the time
    /// held, a second short of it, and a record past every time. Oracle:
    /// specification: a write is due a day after the last at the
    /// earliest, so that the TPM's memory is written once a day at most.
    #[test]
    fn a_time_is_kept_a_day_after_the_last_at_the_earliest() {
        assert!(due(EPOCH, None));
        assert!(due(EPOCH + KEPT_EVERY, Some(EPOCH.cast_unsigned())));
        assert!(!due(EPOCH + KEPT_EVERY - 1, Some(EPOCH.cast_unsigned())));
        assert!(!due(i64::MAX, Some(u64::MAX)));
        // A clock before 1970 is never a day past a record of nought.
        assert!(!due(-1, Some(0)));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-TIME-267. Technique: property. Oracle: relation:
        /// over any sequence of moments, the times kept by [`due`] lie a
        /// day apart at least, so that ten years hold 3,653 at most.
        #[test]
        fn the_times_kept_lie_a_day_apart_at_least(
            moments in proptest::collection::vec(0_i64..4_000_000_000, 1..200),
        ) {
            let mut sorted = moments;
            sorted.sort_unstable();
            let mut kept: Vec<i64> = Vec::new();
            for now in sorted {
                if due(now, kept.last().map(|last| last.cast_unsigned())) {
                    kept.push(now);
                }
            }
            for pair in kept.windows(2) {
                prop_assert_eq!(pair[1] - pair[0] >= KEPT_EVERY, true);
            }
            let span = kept.last().copied().unwrap_or(0) - kept.first().copied().unwrap_or(0);
            prop_assert_eq!(i64::try_from(kept.len()).unwrap_or(i64::MAX) <= span / KEPT_EVERY + 1, true);
        }
    }

    /// Verifies: REQ-TIME-268. Technique: state-transition -- a record
    /// holding a time, forgotten; one the TPM does not answer for. Oracle:
    /// specification: forgetting writes nought, and a record not read is
    /// never written.
    #[test]
    fn forgetting_writes_nought_and_a_record_not_read_is_not_written() {
        let mut anchor = Model {
            held: Some(1_798_502_400),
            ..Model::default()
        };
        assert_eq!(forget(&mut anchor).expect("forgotten"), Some(1_798_502_400));
        assert_eq!(anchor.written, [0]);
        assert_eq!(judged(anchor.read(), image()).floor, None);
        let mut refusing = Model {
            refuse: true,
            ..Model::default()
        };
        assert!(forget(&mut refusing).is_err());
        assert_eq!(refusing.written, Vec::<u64>::new());
    }
}
