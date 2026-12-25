// SPDX-License-Identifier: Apache-2.0

//! How long ago an entry of the ledger was made: the least that any of
//! three clocks says (decision 0097).
//!
//! - **The wall clock**, which the machine keeps by NTS alone (Q-243) --
//!   but which root, a firmware's battery or a person at the console can
//!   set.
//! - **The boot's monotonic clock**, `CLOCK_BOOTTIME`, which nothing sets
//!   and which counts a suspend -- within one boot, known by the kernel's
//!   boot identifier.
//! - **The TPM's clock**, `TPMS_CLOCK_INFO.clock`: the milliseconds the TPM
//!   was powered, kept across starts, which `TPM2_ClockSet` moves forward at
//!   most and which stands still while the machine is off.
//!
//! Each says how long passed since the entry, where the entry and now share
//! it; the least is taken. A clock set forward so shortens no window, and a
//! clock set back only lengthens one -- the safe way. A power-off lengthens
//! a window too, as the TPM's clock did not count it: an executor that
//! sleeps counts its acts longer, never shorter.
//!
//! Where neither the boot's clock nor the TPM's is shared -- an entry of an
//! earlier boot, and no reading of the TPM now -- the wall clock is taken
//! only where it was set by NTS both then and now ([`Reading::synchronised`]):
//! a wall clock nobody authenticated never ends a window, and a TPM that
//! never answers does not hold every act in its windows for ever either.
//!
//! **A TPM's clock gone back** ([`went_back`]) -- its owner cleared, its
//! firmware replaced -- is no clock an entry made before can be measured
//! by: the executor records it as the start of a new epoch, as it does a
//! ledger that did not read ([`crate::ledger`]), and for a day from then
//! every act counted is taken as past its limit: an owner's executed and
//! alerted, anyone else's held.

/// The directory the units that read the clocks and the ledger's anchor
/// leave what they read in, shown the executor read-only.
pub const DIRECTORY: &str = "/run/atomos-brake";

/// Where the unit that reads the clocks for the executor leaves what it
/// read ([`read`]): the boot's identifier and the TPM's clock, read in a
/// unit of their own, as the executor reaches no TPM.
pub const SENSED: &str = "/run/atomos-brake/sensed";

/// Where the same unit leaves what `tpm2-tools` read of the ledger's anchor
/// in the TPM, as the minimum's units leave its counter
/// (`atomos_image::floor`'s `public`, `count`, `failed` and `undefined`).
pub const ANCHOR: &str = "/run/atomos-brake/anchor";

/// What the unit that reads the clocks for the executor runs before every
/// pass, to leave what it read in `directory` -- made where it is not
/// there -- as [`SENSED`] is: `boot`, the boot's identifier -- in a unit
/// systemd's `%b`, as `/proc/sys`, where the kernel says it, is hidden
/// from a unit by `ProcSubset=pid` -- then `tpm2_readclock`'s answer, none
/// where the TPM does not answer, written whole beside it and renamed into
/// place. It never fails: a pass with the TPM silent is judged by the
/// boot's clock and a wall clock NTS set. Beside [`read`], which reads
/// what it leaves, as the minimum's commands are beside their reader
/// (`atomos_image::floor`): a change of one is a change of both, held to
/// `tpm2-tools` by one oracle.
#[must_use]
pub fn sense_commands(directory: &str, boot: &str) -> String {
    format!(
        "mkdir -p {directory}; {{ echo {boot}; tpm2_readclock 2>/dev/null; }} > \
         {directory}/sensed.new; mv -f {directory}/sensed.new {directory}/sensed; exit 0"
    )
}

/// How far the TPM's clock may go back across a shutdown the TPM was not
/// told of while it says the clock is not `safe`: the TPM writes its clock
/// to its NV memory at least every 2^22 milliseconds (TPM 2.0 Library Part
/// 1, `NV_CLOCK_UPDATE_INTERVAL`), and what it counted since the last write
/// is lost. Further back, or back at all while it says `safe`, the clock
/// was reset.
pub const UNSAVED: u64 = 1 << 22;

/// What the clocks said when something was done.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reading {
    /// The wall clock: milliseconds since 1970, UTC.
    pub wall: i64,
    /// Whether the clock's keeper had set the wall clock from a source it
    /// authenticated by NTS: the one wall clock that may end a window
    /// where no other clock is shared.
    pub synchronised: bool,
    /// The boot it was in, and its monotonic clock then; none where it is
    /// not known.
    pub boot: Option<Boot>,
    /// The TPM's clock, in milliseconds; none where it was not read.
    pub tpm: Option<u64>,
}

/// A boot, and how long it had run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Boot {
    /// The kernel's identifier of the boot, as systemd says it (`%b`).
    pub id: [u8; 16],
    /// `CLOCK_BOOTTIME`, in milliseconds.
    pub since: u64,
}

impl Reading {
    /// The reading now: the wall clock and the boot's monotonic clock, each
    /// in milliseconds, whether the clock's keeper set the wall clock, and what the
    /// unit that reads the clocks read of the boot and the TPM ([`read`])
    /// -- where it read nothing, no boot and no TPM is known.
    #[must_use]
    pub fn taken(wall: i64, boottime: u64, synchronised: bool, sensed: Option<&Sensed>) -> Self {
        Self {
            wall,
            synchronised,
            boot: sensed.map(|sensed| Boot {
                id: sensed.boot,
                since: boottime,
            }),
            tpm: sensed.and_then(|sensed| sensed.tpm.map(|tpm| tpm.clock)),
        }
    }

    /// Its four fields as the ledger writes them, a space between:
    /// `<wall> <nts or -> <boot>:<since> or -, and the TPM's or -`.
    #[must_use]
    pub fn written(&self) -> String {
        let synchronised = if self.synchronised { "nts" } else { "-" };
        let boot = self.boot.map_or_else(
            || "-".to_owned(),
            |boot| format!("{}:{}", hex::encode(boot.id), boot.since),
        );
        let tpm = self
            .tpm
            .map_or_else(|| "-".to_owned(), |tpm| tpm.to_string());
        format!("{} {synchronised} {boot} {tpm}", self.wall)
    }

    /// The reading four fields of the ledger say, as [`Reading::written`]
    /// writes them; none where they do not say one in its one way.
    #[must_use]
    pub fn of_fields([wall, synchronised, boot, tpm]: [&str; 4]) -> Option<Self> {
        let wall = wall
            .parse::<i64>()
            .ok()
            .filter(|parsed| parsed.to_string() == wall)?;
        let synchronised = match synchronised {
            "nts" => true,
            "-" => false,
            _ => return None,
        };
        let boot = match boot {
            "-" => None,
            written => {
                let (id, since) = written.split_once(':')?;
                Some(Boot {
                    id: crate::names::lowercase_hex(id)?,
                    since: number(since)?,
                })
            }
        };
        let tpm = match tpm {
            "-" => None,
            written => Some(number(written)?),
        };
        Some(Self {
            wall,
            synchronised,
            boot,
            tpm,
        })
    }
}

/// How long passed between `earlier` and `now`, in milliseconds: the least
/// of what the wall clock, the boot's clock -- where both are of one boot --
/// and the TPM's clock say, a clock gone back saying none. Where neither
/// the boot's clock nor the TPM's is one both share, the wall clock where
/// NTS set it both then and now; and otherwise, where `earlier` was made in
/// another boot than `now`, how long this boot has run -- it was made
/// before this boot began, which no clock set forward shortens -- and
/// nothing where that is not known either.
#[must_use]
pub fn elapsed(earlier: &Reading, now: &Reading) -> u64 {
    let wall = u64::try_from(now.wall.saturating_sub(earlier.wall)).unwrap_or(0);
    let boot = match (earlier.boot, now.boot) {
        (Some(then), Some(since)) if then.id == since.id => {
            Some(since.since.saturating_sub(then.since))
        }
        _ => None,
    };
    let tpm = earlier
        .tpm
        .zip(now.tpm)
        .map(|(then, since)| since.saturating_sub(then));
    if boot.is_none() && tpm.is_none() {
        let this_boot = match (earlier.boot, now.boot) {
            (Some(then), Some(since)) if then.id != since.id => since.since,
            _ => 0,
        };
        return if earlier.synchronised && now.synchronised {
            wall.max(this_boot)
        } else {
            this_boot
        };
    }
    [Some(wall), boot, tpm]
        .into_iter()
        .flatten()
        .min()
        .unwrap_or(0)
}

/// How long passed between `earlier` and `now` by authenticated time
/// alone, in milliseconds: the wall clock, where the kernel said it was set
/// both then and now ([`Reading::synchronised`]) -- which on atomos only
/// the time service marks, and only from a source that proved who it is,
/// NTS (decision 0207); root, who could mark it by hand, could as well take
/// the ledger away -- none otherwise, as a wall clock nobody authenticated
/// may have been set forward by anyone at the console. The one time the brake's keeper takes
/// an entry away by ([`crate::ledger::Ledger::kept`]): its windows count by
/// the least of three clocks ([`elapsed`]), which a machine powered off
/// holds back, but a period of retention is a calendar's.
#[must_use]
pub fn authenticated(earlier: &Reading, now: &Reading) -> Option<u64> {
    (earlier.synchronised && now.synchronised)
        .then(|| u64::try_from(now.wall.saturating_sub(earlier.wall)).unwrap_or(0))
}

/// Whether the TPM's clock went back from `last` -- the latest reading the
/// ledger holds -- to `now`, which the TPM said with `safe` (`TPMS_CLOCK_INFO.safe`):
/// back further than [`UNSAVED`], or back at all where the TPM says its
/// clock was saved. A clock reset, which no entry made before it is
/// measured by.
#[must_use]
pub fn went_back(last: &Reading, now: &Reading, safe: bool) -> bool {
    match (last.tpm, now.tpm) {
        (Some(then), Some(since)) if since < then => safe || then - since > UNSAVED,
        _ => false,
    }
}

/// What the unit that reads the clocks for the executor read: the boot's
/// identifier, and the TPM's clock where the TPM answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sensed {
    /// The kernel's identifier of the boot.
    pub boot: [u8; 16],
    /// The TPM's clock.
    pub tpm: Option<TpmClock>,
}

/// The TPM's clock, as `TPMS_CLOCK_INFO` says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TpmClock {
    /// `clock`, in milliseconds.
    pub clock: u64,
    /// `safe`: whether the clock was saved since it was last reported, so
    /// that it cannot have gone back.
    pub safe: bool,
}

/// What the unit wrote: the boot's identifier as systemd says it -- 32
/// hexadecimal digits in small letters -- a line, and then what
/// `tpm2_readclock` said, nothing where the TPM did not answer:
///
/// ```text
/// 5e9a4b0c0d6f4f4e9a554a1c1b0d2e3f
/// time: 13673142
/// clock_info:
///   clock: 13673142
///   reset_count: 0
///   restart_count: 0
///   safe: yes
/// ```
///
/// # Errors
///
/// [`Error::Boot`] for a first line that is no boot's identifier, and
/// [`Error::Tpm`] for what follows it where it is not `tpm2_readclock`'s
/// answer with the clock and whether it is safe in it.
pub fn read(text: &str) -> Result<Sensed, Error> {
    let (first, rest) = text.split_once('\n').ok_or(Error::Boot)?;
    let boot = crate::names::lowercase_hex(first).ok_or(Error::Boot)?;
    if rest.is_empty() {
        return Ok(Sensed { boot, tpm: None });
    }
    let mut lines = rest.lines();
    let headed = lines
        .next()
        .is_some_and(|line| line.strip_prefix("time: ").and_then(number).is_some())
        && lines.next() == Some("clock_info:");
    let clock = lines
        .next()
        .and_then(|line| line.strip_prefix("  clock: "))
        .and_then(number);
    let counts = ["  reset_count: ", "  restart_count: "].iter().all(|key| {
        lines
            .next()
            .and_then(|line| line.strip_prefix(key))
            .and_then(number)
            .is_some()
    });
    let safe = match lines.next() {
        Some("  safe: yes") => Some(true),
        Some("  safe: no") => Some(false),
        _ => None,
    };
    match (headed && counts, clock, safe) {
        (true, Some(clock), Some(safe)) => Ok(Sensed {
            boot,
            tpm: Some(TpmClock { clock, safe }),
        }),
        _ => Err(Error::Tpm),
    }
}

/// A count, written without a leading nought.
fn number(written: &str) -> Option<u64> {
    let parsed: u64 = written.parse().ok()?;
    (parsed.to_string() == written).then_some(parsed)
}

/// Why what the unit read does not read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The first line is no boot's identifier.
    #[error("the clock's reading does not begin with the boot's identifier, as systemd says it")]
    Boot,
    /// What follows is not the TPM's clock.
    #[error("the clock's reading names no TPM clock as tpm2_readclock says it")]
    Tpm,
}

#[cfg(test)]
mod tests {
    use super::{
        Boot, DIRECTORY, Error, Reading, SENSED, Sensed, TpmClock, UNSAVED, authenticated, elapsed,
        read, sense_commands, went_back,
    };

    const BOOT: &str = "5e9a4b0c0d6f4f4e9a554a1c1b0d2e3f";

    const ANSWER: &str = "time: 13673142\nclock_info:\n  clock: 13673142\n  reset_count: 0\n  \
                          restart_count: 0\n  safe: yes\n";

    fn reading(wall: i64, boot: Option<(u8, u64)>, tpm: Option<u64>) -> Reading {
        Reading {
            wall,
            synchronised: false,
            boot: boot.map(|(id, since)| Boot {
                id: [id; 16],
                since,
            }),
            tpm,
        }
    }

    /// Verifies: REQ-UPDATE-103. Technique: decision table over NTS set
    /// then and now, and a wall clock gone back. Oracle: the wall clock's
    /// difference.
    #[test]
    fn authenticated_time_is_the_wall_clock_nts_set_both_then_and_now() {
        let day: u64 = 86_400_000;
        let set = |wall: u64, synchronised: bool| Reading {
            wall: i64::try_from(wall).expect("small"),
            synchronised,
            ..reading(0, Some((1, 500)), Some(10_000))
        };
        // Set by NTS both times: the calendar's time, whatever the boot's
        // and the TPM's clocks say -- a machine off for a day counts it.
        assert_eq!(authenticated(&set(0, true), &set(day, true)), Some(day));
        // Not set by NTS then, or now: no authenticated time at all, a
        // clock set forward never ends a period.
        assert_eq!(authenticated(&set(0, false), &set(day, true)), None);
        assert_eq!(authenticated(&set(0, true), &set(day, false)), None);
        // Set back across the two readings: nothing passed.
        assert_eq!(authenticated(&set(day, true), &set(0, true)), Some(0));
    }

    /// Verifies: REQ-UPDATE-104. Technique: partition. Oracle: specification.
    #[test]
    fn the_least_of_the_shared_clocks_is_what_passed() {
        let then = reading(1_000, Some((1, 500)), Some(10_000));
        // All three agree.
        assert_eq!(
            elapsed(&then, &reading(4_000, Some((1, 3_500)), Some(13_000))),
            3_000
        );
        // The wall clock set a day forward: the others hold the window.
        let day = 86_400_000;
        assert_eq!(
            elapsed(&then, &reading(1_000 + day, Some((1, 600)), Some(10_100))),
            100
        );
        // Set back: nothing passed.
        assert_eq!(elapsed(&then, &reading(0, Some((1, 600)), Some(10_100))), 0);
        // Another boot: the TPM's clock, which stood still while off.
        assert_eq!(
            elapsed(&then, &reading(1_000 + day, Some((2, 10)), Some(70_000))),
            60_000
        );
        // The TPM's clock gone back: it says nothing passed -- the
        // executor's epoch ends that ([`went_back`]).
        assert_eq!(
            elapsed(&then, &reading(1_000 + day, Some((2, 10)), Some(5))),
            0
        );
        // Within one boot and no TPM read now: the boot's clock.
        assert_eq!(
            elapsed(&then, &reading(1_000 + day, Some((1, 2_500)), None)),
            2_000
        );
        // Another boot, and no TPM now: a wall clock nobody set by NTS ends
        // nothing; how long this boot has run, which began after the
        // entry, is what passed at least -- a day of it ends the day.
        assert_eq!(
            elapsed(&then, &reading(1_000 + day, Some((2, 10)), None)),
            10
        );
        assert_eq!(
            elapsed(&then, &reading(1_000, Some((2, 86_400_000)), None)),
            86_400_000
        );
        assert_eq!(
            elapsed(&reading(1_000, None, None), &reading(9_000, None, None)),
            0
        );
    }

    /// Verifies: REQ-UPDATE-104. Technique: boundary. Oracle: specification (decision 0097:
    /// a clock set back only lengthens a window; what passed is never more than the boot's
    /// clock says).
    #[test]
    fn a_step_back_before_the_clock_is_set_only_lengthens_a_window() {
        // Decision 0207, amended 2026-12-24 -- the step that first sets the
        // clock takes the whole offset, so an entry made before it may carry
        // a wall time up to a second later than the clock reads after it.
        // The step back's values: a millisecond, gw-hamburg's 0.22 s, 0.6 s
        // and gw-berlin's 1.02 s, each measured over a second and over two.
        let then = reading(5_000, Some((1, 500)), Some(10_000));
        for back in [1, 220, 600, 1_020] {
            for passed in [1_000, 2_000] {
                let now = reading(
                    5_000 + passed - back,
                    Some((1, 500 + passed.unsigned_abs())),
                    None,
                );
                let measured = elapsed(&then, &now);
                assert_eq!(
                    measured,
                    u64::try_from((passed - back).max(0)).expect("nought or more"),
                    "{back} {passed}"
                );
                assert!(measured < passed.unsigned_abs());
            }
        }
        // Not set by NTS before the step: across boots the wall clock of
        // then is never what passed.
        let after = Reading {
            synchronised: true,
            ..reading(4_000, Some((2, 10)), None)
        };
        assert_eq!(elapsed(&reading(5_000, Some((1, 500)), None), &after), 10);
    }

    /// Verifies: REQ-UPDATE-104. Technique: decision-table. Oracle: specification.
    #[test]
    fn with_no_shared_clock_a_wall_clock_nts_set_then_and_now_is_what_passed() {
        let synchronised = |reading: Reading| Reading {
            synchronised: true,
            ..reading
        };
        let then = synchronised(reading(1_000, Some((1, 500)), None));
        let now = synchronised(reading(9_000, Some((2, 10)), None));
        assert_eq!(elapsed(&then, &now), 8_000);
        // Set by NTS only now: the wall clock then may have been anything;
        // this boot's ten milliseconds passed at least.
        assert_eq!(elapsed(&reading(1_000, Some((1, 500)), None), &now), 10);
        // Only then.
        assert_eq!(elapsed(&then, &reading(9_000, Some((2, 10)), None)), 10);
        // Back: the boot's ten milliseconds.
        let back = synchronised(reading(0, Some((2, 10)), None));
        assert_eq!(elapsed(&then, &back), 10);
        // A clock shared: the least, the wall clock among them.
        let shared = synchronised(reading(2_000, Some((1, 9_000)), None));
        assert_eq!(elapsed(&then, &shared), 1_000);
    }

    #[test]
    fn the_tpm_s_clock_went_back_only_past_what_a_shutdown_loses() {
        let last = reading(0, Some((1, 0)), Some(UNSAVED * 3));
        let at = |tpm: Option<u64>| reading(0, Some((2, 0)), tpm);
        // Forward, or not read: no reset.
        assert!(!went_back(&last, &at(Some(UNSAVED * 3 + 1)), true));
        assert!(!went_back(&last, &at(None), false));
        assert!(!went_back(&reading(0, None, None), &at(Some(0)), true));
        // Back within what an unsaved clock loses, said not safe: no reset.
        assert!(!went_back(&last, &at(Some(UNSAVED * 2)), false));
        // Back while said safe, or back further: a reset.
        assert!(went_back(&last, &at(Some(UNSAVED * 3 - 1)), true));
        assert!(went_back(&last, &at(Some(UNSAVED * 2 - 1)), false));
        assert_eq!(UNSAVED, 4_194_304);
    }

    #[test]
    fn a_reading_is_written_and_read_back_by_its_four_fields() {
        let full = Reading {
            synchronised: true,
            ..reading(1_734_300_000_000, Some((0xab, 42)), Some(7))
        };
        let written = full.written();
        assert_eq!(
            written,
            format!("1734300000000 nts {}:42 7", "ab".repeat(16))
        );
        let fields: Vec<&str> = written.split(' ').collect();
        assert_eq!(
            Reading::of_fields([fields[0], fields[1], fields[2], fields[3]]),
            Some(full)
        );
        let bare = reading(-5, None, None);
        assert_eq!(bare.written(), "-5 - - -");
        assert_eq!(Reading::of_fields(["-5", "-", "-", "-"]), Some(bare));
        for fields in [
            ["+5", "-", "-", "-"],
            ["05", "-", "-", "-"],
            ["x", "-", "-", "-"],
            ["5", "NTS", "-", "-"],
            ["5", "", "-", "-"],
            ["5", "-", "ab", "-"],
            ["5", "-", &format!("{}:1", "AB".repeat(16)), "-"],
            ["5", "-", &format!("{}:1", "ab".repeat(15)), "-"],
            ["5", "-", &format!("{}:01", "ab".repeat(16)), "-"],
            ["5", "-", "-", "07"],
            ["5", "-", "-", "x"],
        ] {
            assert_eq!(Reading::of_fields(fields), None, "{fields:?}");
        }
    }

    #[test]
    fn a_reading_taken_carries_what_the_unit_sensed() {
        let sensed = Sensed {
            boot: [3; 16],
            tpm: Some(TpmClock {
                clock: 9,
                safe: false,
            }),
        };
        let taken = Reading::taken(100, 50, true, Some(&sensed));
        assert_eq!(
            taken,
            Reading {
                synchronised: true,
                ..reading(100, Some((3, 50)), Some(9))
            }
        );
        assert_eq!(
            Reading::taken(100, 50, false, None),
            reading(100, None, None)
        );
    }

    #[test]
    fn the_unit_s_reading_is_the_boot_and_the_tpm_s_clock() {
        let sensed = read(&format!("{BOOT}\n{ANSWER}")).expect("it reads");
        assert_eq!(hex::encode(sensed.boot), BOOT);
        assert_eq!(
            sensed.tpm,
            Some(TpmClock {
                clock: 13_673_142,
                safe: true
            })
        );
        let unsafe_ = read(&format!("{BOOT}\n{}", ANSWER.replace("yes", "no"))).expect("reads");
        assert_eq!(unsafe_.tpm.map(|tpm| tpm.safe), Some(false));
        // The TPM did not answer: the boot alone.
        let alone = read(&format!("{BOOT}\n")).expect("it reads");
        assert_eq!(alone.tpm, None);
        for (text, refused) in [
            (String::new(), "boot"),
            (BOOT.to_owned(), "boot"),
            (format!("{}\n", BOOT.to_uppercase()), "boot"),
            (
                format!("{}\n", "5e9a4b0c-0d6f-4f4e-9a55-4a1c1b0d2e3f"),
                "boot",
            ),
            (format!("{}\n", &BOOT[1..]), "boot"),
            (format!("{BOOT}x\n"), "boot"),
            (format!("{BOOT}\nsomething else\n"), "tpm"),
            (format!("{BOOT}\ntime: 1\n"), "tpm"),
            (format!("{BOOT}\ntime: 1\nclock_info:\n  clock: x\n"), "tpm"),
            (format!("{BOOT}\ntime: x\nclock_info:\n  clock: 1\n"), "tpm"),
            (format!("{BOOT}\ntime: 1\nclock:\n  clock: 1\n"), "tpm"),
            (
                format!("{BOOT}\n{}", ANSWER.replace("safe: yes", "safe: maybe")),
                "tpm",
            ),
            (
                format!(
                    "{BOOT}\n{}",
                    ANSWER.replace("reset_count: 0", "reset_count: x")
                ),
                "tpm",
            ),
            (
                format!("{BOOT}\n{}", ANSWER.replace("  restart_count: 0\n", "")),
                "tpm",
            ),
        ] {
            let error = read(&text).expect_err("refused");
            match (refused, &error) {
                ("boot", Error::Boot) | ("tpm", Error::Tpm) => {}
                _ => panic!("{text:?}: {}", atomos_error::said(&error)),
            }
            assert_ne!(atomos_error::said(&error), "");
        }
        assert_eq!(SENSED, format!("{DIRECTORY}/sensed"));
    }

    #[test]
    fn the_unit_leaves_what_it_read_where_the_executor_reads_it() {
        let commands = sense_commands(DIRECTORY, "%b");
        assert!(commands.contains(&format!("mv -f {DIRECTORY}/sensed.new {SENSED};")));
        assert!(
            commands.contains("{ echo %b; tpm2_readclock 2>/dev/null; }"),
            "{commands}"
        );
        assert!(commands.ends_with("exit 0"), "{commands}");
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_text_reads_as_a_reading_or_is_refused(text: String) {
            // §7: a reader panics on nothing.
            let _ = read(&text);
        }

        /// Verifies: REQ-UPDATE-104. Technique: property. Oracle: invariant (no more passes
        /// than the least shared clock says).
        #[test]
        fn no_clock_set_forward_makes_more_pass_than_the_least_shared_says(
            wall in -1_000_000i64..1_000_000,
            forward in 0i64..1_000_000_000,
            since in 0u64..1_000_000,
            passed in 0u64..1_000_000,
            tpm in 0u64..1_000_000,
        ) {
            let then = reading(wall, Some((1, since)), Some(tpm));
            let now = reading(wall + forward, Some((1, since + passed)), Some(tpm + passed));
            proptest::prop_assert!(elapsed(&then, &now) <= passed);
            let later_boot = reading(wall + forward, Some((2, 0)), Some(tpm + passed));
            proptest::prop_assert!(elapsed(&then, &later_boot) <= passed);
        }
    }
}
