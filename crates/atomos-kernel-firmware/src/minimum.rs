// SPDX-License-Identifier: Apache-2.0

//! The kernel's table of the oldest acceptable microcode, and a set of
//! Intel's updates judged against it (roadmap M8.45; decision 0416 as
//! amended 2027-01-01).
//!
//! Since Linux 6.15 the kernel says `Vulnerable` in
//! `/sys/devices/system/cpu/vulnerabilities/old_microcode` where the
//! microcode an Intel processor runs is older than the revision its table
//! names for it: `arch/x86/kernel/cpu/microcode/intel-ucode-defs.h`
//! ([`FILE`]), generated from Intel's release by
//! `scripts/update-intel-ucode-defs.py` and included into
//! `cpu_latest_microcode[]` by `arch/x86/kernel/cpu/common.c`, whose
//! `cpu_has_old_microcode()` takes the first entry `x86_match_cpu()` finds
//! for the processor (`arch/x86/kernel/cpu/match.c`) and counts its
//! revision old where it is a debug revision or below the entry's
//! `driver_data` (Linux 7.3.10, common.c:1431-1466). Under a hypervisor the
//! kernel judges nothing.
//!
//! [`read`] takes the file whole, every line a comment or an entry of the
//! generator's seven fields, or refuses it: a field the kernel's matching
//! would read beyond these (`.feature`, `.type`) is one the judgement
//! would ignore, so it is refused rather than misjudged. [`judge`] then
//! holds a set of updates to the table as the kernel holds a running
//! processor: for every processor and platform the table names, or an
//! update serves, the entry the kernel's matching takes, and the newest
//! update the early loader would load there (`scan_microcode()` takes the
//! newest that serves the processor).
//!
//! The table names Intel's processors alone: an AMD processor matches no
//! entry and is given a pass (`cpu_has_old_microcode()`, "Give unknown
//! CPUs a pass"), and the kernel keeps no such table for AMD.

use std::collections::BTreeSet;
use std::fmt;

use crate::microcode::{PLATFORMS, Processor, Update};

/// The table's path in the kernel's source tree, below its top directory.
pub const FILE: &str = "arch/x86/kernel/cpu/microcode/intel-ucode-defs.h";

/// The flag of an entry the kernel's matching reads at all: the first
/// entry without it ends the table (`X86_CPU_ID_FLAG_ENTRY_VALID`).
const VALID: &str = "X86_CPU_ID_FLAG_ENTRY_VALID";

/// The one vendor the table names (`X86_VENDOR_INTEL`).
const INTEL: &str = "X86_VENDOR_INTEL";

/// The fields of an entry, in the generator's order.
const FIELDS: [&str; 7] = [
    "flags",
    "vendor",
    "family",
    "model",
    "steppings",
    "platform_mask",
    "driver_data",
];

/// One entry of the table: whom it is for, each field 0 meaning any, as
/// the kernel's wildcards are (`X86_FAMILY_ANY`, `X86_MODEL_ANY`,
/// `X86_STEPPING_ANY`, `X86_PLATFORM_ANY`), and the oldest revision it
/// accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    /// The family.
    pub family: u16,
    /// The model.
    pub model: u16,
    /// The steppings, a bit for each.
    pub steppings: u16,
    /// The platforms, a bit for each platform id.
    pub platforms: u8,
    /// The oldest revision the kernel does not call old (`driver_data`).
    pub revision: u64,
}

impl Entry {
    /// Whether the kernel's matching takes this entry for `processor` of
    /// the platform id `platform` (`x86_match_cpu()`). A stepping is one
    /// of CPUID's four bits and a platform id one of [`PLATFORMS`]: one
    /// beyond them is no processor's, and no entry matches it, as no
    /// update serves it ([`Signature::serves`]).
    ///
    /// [`Signature::serves`]: crate::microcode::Signature::serves
    #[must_use]
    pub fn matches(&self, processor: Processor, platform: u8) -> bool {
        (self.family == 0 || self.family == processor.family)
            && (self.model == 0 || self.model == processor.model)
            && processor.stepping < 16
            && (self.steppings == 0 || self.steppings & (1 << processor.stepping) != 0)
            && platform < PLATFORMS
            && (self.platforms == 0 || self.platforms & (1 << platform) != 0)
    }

    /// Every processor and platform id the entry names, its fields read as
    /// written: a stepping or a platform for each bit, every platform for
    /// none.
    fn named(&self) -> impl Iterator<Item = (Processor, u8)> + '_ {
        (0..16_u8)
            .filter(|stepping| self.steppings & (1 << stepping) != 0)
            .flat_map(move |stepping| {
                (0..PLATFORMS)
                    .filter(|platform| self.platforms == 0 || self.platforms & (1 << platform) != 0)
                    .map(move |platform| {
                        let processor = Processor {
                            family: self.family,
                            model: self.model,
                            stepping,
                        };
                        (processor, platform)
                    })
            })
    }
}

/// The kernel's table, in its order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Table {
    entries: Vec<Entry>,
}

impl Table {
    /// Its entries, in the file's order.
    #[must_use]
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// The entry the kernel takes for `processor` of the platform id
    /// `platform`: the first that matches; none where the kernel gives the
    /// processor a pass.
    #[must_use]
    pub fn matched(&self, processor: Processor, platform: u8) -> Option<&Entry> {
        self.entries
            .iter()
            .find(|entry| entry.matches(processor, platform))
    }
}

atomos_error::error! {
    /// A line of the file that is no comment and no entry of the generator's
    /// form.
    #[error("{}, line {line}: {problem}", FILE)]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unread {
        /// The line, from 1.
        pub line: usize,
        /// What is wrong there.
        pub problem: Malformed,
    }
}

atomos_error::error! {
    /// What a line of the table is not.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Malformed {
        /// A line that is neither a comment of its own nor an entry in braces
        /// followed by a comma.
        #[error("{0:?} is neither a comment nor an entry")]
        Line(String),
        /// A field the reader does not know, or one given twice.
        #[error(
            "the field {0:?} is not one of the seven the table's generator writes, or is given twice"
        )]
        Field(String),
        /// An entry without one of the seven fields.
        #[error("the entry names no {0}")]
        Missing(&'static str),
        /// A value that is no number of its field's width, or a flag or vendor
        /// other than the one the table names.
        #[error(
            "{field} = {value:?} is no value the kernel's matching reads as the table's generator writes it"
        )]
        Value {
            /// The field.
            field: &'static str,
            /// Its value, as written.
            value: String,
        },
        /// A file of no entry, which would give every processor a pass: said
        /// at its last line, or its first where it has none.
        #[error("the table holds no entry")]
        Empty,
    }
}

/// The table `text`, the file [`FILE`] as the kernel's release holds it.
///
/// # Errors
///
/// [`Unread`] for the first line that is no comment of its own and no
/// entry of the seven fields, each once, of the generator's values; or a
/// file of no entry.
pub fn read(text: &str) -> Result<Table, Unread> {
    let mut entries = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        let comment = line
            .strip_prefix("/*")
            .and_then(|rest| rest.strip_suffix("*/"))
            .is_some_and(|inside| !inside.contains("*/"));
        if line.is_empty() || comment {
            continue;
        }
        entries.push(entry(line).map_err(|problem| Unread {
            line: index + 1,
            problem,
        })?);
    }
    if entries.is_empty() {
        return Err(Unread {
            line: text.lines().count().max(1),
            problem: Malformed::Empty,
        });
    }
    Ok(Table { entries })
}

/// The entry the line `line` writes.
fn entry(line: &str) -> Result<Entry, Malformed> {
    let inside = line
        .strip_prefix('{')
        .and_then(|rest| rest.strip_suffix(','))
        .and_then(|rest| rest.trim_end().strip_suffix('}'))
        .ok_or_else(|| Malformed::Line(line.to_owned()))?;
    let mut values: [Option<&str>; 7] = [None; 7];
    for field in inside.split(',') {
        let (name, value) = field
            .trim()
            .strip_prefix('.')
            .and_then(|field| field.split_once('='))
            .ok_or_else(|| Malformed::Line(line.to_owned()))?;
        let name = name.trim();
        let slot = FIELDS
            .iter()
            .position(|known| *known == name)
            .and_then(|at| values.get_mut(at))
            .filter(|slot| slot.is_none())
            .ok_or_else(|| Malformed::Field(name.to_owned()))?;
        *slot = Some(value.trim());
    }
    let mut given = [("", ""); 7];
    for (slot, (field, value)) in given.iter_mut().zip(FIELDS.iter().zip(values)) {
        *slot = (*field, value.ok_or(Malformed::Missing(field))?);
    }
    let [flags, vendor, family, model, steppings, platforms, revision] = given;
    for ((field, value), wanted) in [(flags, VALID), (vendor, INTEL)] {
        if value != wanted {
            return Err(Malformed::Value {
                field,
                value: value.to_owned(),
            });
        }
    }
    Ok(Entry {
        family: number(family)?,
        model: number(model)?,
        steppings: number(steppings)?,
        platforms: number(platforms)?,
        revision: number(revision)?,
    })
}

/// The number `value` of `field`, hexadecimal after `0x`, as the table's
/// generator writes every value, of the field's width.
fn number<T: TryFrom<u64>>((field, value): (&'static str, &str)) -> Result<T, Malformed> {
    value
        .strip_prefix("0x")
        .filter(|digits| !digits.is_empty() && digits.chars().all(|c| c.is_ascii_hexdigit()))
        .and_then(|digits| u64::from_str_radix(digits, 16).ok())
        .and_then(|read| T::try_from(read).ok())
        .ok_or_else(|| Malformed::Value {
            field,
            value: value.to_owned(),
        })
}

/// A processor and platform of the table the updates do not bring to its
/// entry's revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shortfall {
    /// The processor.
    pub processor: Processor,
    /// Its platform id.
    pub platform: u8,
    /// The revision its entry accepts at least.
    pub accepted: u64,
    /// The newest revision an update brings it to; none where no update
    /// serves it.
    pub loaded: Option<u32>,
}

/// As the build's refusal names it: the processor and platform, both
/// revisions, and why the one loaded is old.
impl fmt::Display for Shortfall {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            processor,
            platform,
            accepted,
            loaded,
        } = self;
        // One write, so that no error of a first is left to a second.
        let newest = match loaded {
            None => String::from("no update serves it"),
            Some(loaded) if crate::microcode::debug(*loaded) => format!(
                "the newest update that serves it is {loaded:#x}, a debug revision, which the \
                 kernel counts old"
            ),
            Some(loaded) => format!("the newest update that serves it is {loaded:#x}"),
        };
        write!(
            formatter,
            "{processor} of platform {platform}: the kernel accepts revision {accepted:#x} at \
             least, and {newest}"
        )
    }
}

/// What [`judge`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judgement {
    /// How many processors and platforms were judged.
    pub judged: usize,
    /// How many the caller's bound left out.
    pub outside: usize,
    /// Each judged one the updates leave old, in the processors' order.
    pub shortfalls: Vec<Shortfall>,
}

/// `updates` held to `table`, as the kernel holds a running processor:
/// every processor and platform id the table names or an update serves
/// that the table matches, and `within` admits, judged by the entry the
/// kernel's matching takes for it, against the newest revision an update
/// that serves it brings -- old where it is a debug revision or below the
/// entry's, and short too where no update serves it. What `within` does
/// not admit is counted and judged no further.
#[must_use]
pub fn judge(table: &Table, updates: &[Update], within: impl Fn(Processor) -> bool) -> Judgement {
    let served = updates
        .iter()
        .flat_map(|update| &update.signatures)
        .flat_map(|signature| {
            let processor = Processor::of(signature.cpuid);
            (0..PLATFORMS)
                .filter(move |platform| signature.serves(processor, *platform))
                .map(move |platform| (processor, platform))
        });
    let all: BTreeSet<(Processor, u8)> = table
        .entries
        .iter()
        .flat_map(Entry::named)
        .chain(served)
        .collect();
    let mut judgement = Judgement {
        judged: 0,
        outside: 0,
        shortfalls: Vec::new(),
    };
    for (processor, platform) in all {
        let Some(entry) = table.matched(processor, platform) else {
            continue;
        };
        if !within(processor) {
            judgement.outside += 1;
            continue;
        }
        judgement.judged += 1;
        let loaded = updates
            .iter()
            .filter(|update| {
                update
                    .signatures
                    .iter()
                    .any(|signature| signature.serves(processor, platform))
            })
            .map(|update| update.revision)
            .max();
        let old = loaded.is_none_or(|loaded| {
            crate::microcode::debug(loaded) || u64::from(loaded) < entry.revision
        });
        if old {
            judgement.shortfalls.push(Shortfall {
                processor,
                platform,
                accepted: entry.revision,
                loaded,
            });
        }
    }
    judgement
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Entry, Judgement, Malformed, Shortfall, Unread, judge, read};
    use crate::microcode::{PLATFORMS, Processor, Signature, Update};

    /// Linux 7.3.10's table, as its release holds it
    /// (`linux-7.3.10/arch/x86/kernel/cpu/microcode/intel-ucode-defs.h` of
    /// `linux-7.3.10.tar.xz`, SHA-256
    /// `42d0e97a7573f377b98f372b69a71c4e7551c9694937917134f076d4961030a1`,
    /// the base line's pin on 2027-01-01), unchanged.
    const RELEASED: &str = include_str!("../tests/fixtures/microcode/intel-ucode-defs-7.3.10.h");

    /// One entry's line, as the generator writes it.
    fn line(family: u16, model: u16, steppings: u16, platforms: u8, revision: u64) -> String {
        format!(
            "{{ .flags = X86_CPU_ID_FLAG_ENTRY_VALID, .vendor = X86_VENDOR_INTEL, .family = \
             {family:#x}, .model = {model:#04x}, .steppings = {steppings:#06x}, .platform_mask \
             = {platforms:#04x}, .driver_data = {revision:#x} }},"
        )
    }

    /// The problem `text` is refused for, at `at`.
    fn refused(text: &str, at: usize) -> Malformed {
        match read(text) {
            Err(Unread { line, problem }) if line == at => problem,
            other => panic!("not refused at line {at}: {other:?}"),
        }
    }

    /// An update of `revision` for `cpuid` on `platforms`.
    fn update(cpuid: u32, platforms: u32, revision: u32) -> Update {
        Update {
            revision,
            signatures: vec![Signature { cpuid, platforms }],
        }
    }

    /// Kaby Lake's 06-8e-09, whose platform 4 the released table names.
    const KABY_LAKE: u32 = 0x806e9;

    /// Requirement: M8.45 as decision 0416 is amended, the reader takes
    /// the kernel's own table whole, and finds for a processor the entry
    /// the kernel finds. Technique: the real input; a processor of each
    /// kind the matching tells apart. Oracle: `grep -c '^{'` over the same
    /// file (239), its lines by hand, and `x86_match_cpu()`'s first match
    /// in the table's order, Linux 7.3.10's arch/x86/kernel/cpu/match.c:42-64.
    #[test]
    fn the_released_table_is_read_whole_and_matched_as_the_kernel_matches() {
        let table = read(RELEASED).expect("the release's table");
        assert_eq!(table.entries().len(), 239);
        assert_eq!(
            table.entries()[0],
            Entry {
                family: 6,
                model: 3,
                steppings: 0x4,
                platforms: 0,
                revision: 0x2,
            }
        );
        let revision = |cpuid, platform| {
            table
                .matched(Processor::of(cpuid), platform)
                .map(|entry| entry.revision)
        };
        assert_eq!(revision(KABY_LAKE, 4), Some(0xf6));
        assert_eq!(revision(0xb06a2, 7), Some(0x6133), "Raptor Lake");
        assert_eq!(
            revision(0x632, 5),
            Some(0x2),
            "no platform mask: every platform"
        );
        assert_eq!(
            revision(KABY_LAKE, 0),
            None,
            "a platform the table does not name"
        );
        assert_eq!(
            revision(0x00a0_0f11, 0),
            None,
            "AMD's Zen 3 is given a pass"
        );
        // A model of 0 is the kernel's wildcard (`X86_MODEL_ANY`): family
        // 15's entries of model 0 come first and take every model of the
        // family -- Prescott's 0f-04-07 is held to Willamette's 0x12, where
        // its own entry says 0x3.
        assert_eq!(revision(0xf47, 0), Some(0x12));
    }

    /// Requirement: the reader refuses every line that is no comment of
    /// its own and no entry of the generator's form, each named.
    /// Technique: equivalence partitioning, one breaker a class. Oracle:
    /// the generator's `Ucode.__str__`, scripts/update-intel-ucode-defs.py
    /// of Linux 7.3.10, and `struct x86_cpu_id`'s widths,
    /// include/linux/device-id/x86_cpu.h:29-39.
    #[test]
    fn each_line_of_no_entry_is_refused_by_its_name() {
        let good = line(6, 0x8e, 0x200, 0x10, 0xf6);
        let with = |from: &str, to: &str| format!("/* a comment */\n\n{}", good.replace(from, to));
        assert_eq!(
            refused(&with("},", "}"), 3),
            Malformed::Line(good.replace("},", "}"))
        );
        assert_eq!(
            refused(&format!("/* a comment that goes on\n{good}"), 1),
            Malformed::Line("/* a comment that goes on".to_owned())
        );
        assert_eq!(
            refused(&with(".model = 0x8e", ".model 0x8e"), 3),
            Malformed::Line(good.replace(".model = 0x8e", ".model 0x8e"))
        );
        assert_eq!(
            refused(&with(" },", ", .type = 0x1 },"), 3),
            Malformed::Field("type".to_owned())
        );
        assert_eq!(
            refused(&with(".model = 0x8e", ".family = 0x6"), 3),
            Malformed::Field("family".to_owned())
        );
        assert_eq!(
            refused(&with(", .driver_data = 0xf6", ""), 3),
            Malformed::Missing("driver_data")
        );
        for (from, to, field, value) in [
            ("X86_CPU_ID_FLAG_ENTRY_VALID", "0", "flags", "0"),
            (
                "X86_VENDOR_INTEL",
                "X86_VENDOR_AMD",
                "vendor",
                "X86_VENDOR_AMD",
            ),
            ("0x8e", "142", "model", "142"),
            ("0x8e", "0x", "model", "0x"),
            ("0x8e", "0x+8e", "model", "0x+8e"),
            (
                ".platform_mask = 0x10",
                ".platform_mask = 0x100",
                "platform_mask",
                "0x100",
            ),
            (
                "0xf6",
                "0x1ffffffffffffffff",
                "driver_data",
                "0x1ffffffffffffffff",
            ),
        ] {
            assert_eq!(
                refused(&with(from, to), 3),
                Malformed::Value {
                    field,
                    value: value.to_owned()
                },
                "{from} -> {to}"
            );
        }
        assert_eq!(refused("/* only */\n\n", 2), Malformed::Empty);
        assert_eq!(refused("", 1), Malformed::Empty);
    }

    /// Requirement: M8.45 as decision 0416 is amended -- updates are held
    /// to the table as the kernel holds a running processor: a newer or
    /// an equal revision passes, an older one, a debug one and none fall
    /// short, the newest of several counts. Technique: equivalence
    /// partitioning over an entry's revision, with its boundary. Oracle:
    /// `cpu_has_old_microcode()`, Linux 7.3.10's
    /// arch/x86/kernel/cpu/common.c:1435-1466, and `scan_microcode()`'s
    /// newest, intel.c:333-375.
    #[test]
    fn an_older_a_debug_or_no_update_falls_short_and_a_newer_or_equal_passes() {
        let table = read(&line(6, 0x8e, 0x200, 0x10, 0xf6)).expect("a table");
        let kaby = Processor::of(KABY_LAKE);
        let judged = |updates: &[Update]| judge(&table, updates, |_| true);
        let short = |loaded| Judgement {
            judged: 1,
            outside: 0,
            shortfalls: vec![Shortfall {
                processor: kaby,
                platform: 4,
                accepted: 0xf6,
                loaded,
            }],
        };
        let passed = Judgement {
            judged: 1,
            outside: 0,
            shortfalls: Vec::new(),
        };
        assert_eq!(judged(&[update(KABY_LAKE, 0x10, 0xf8)]), passed, "newer");
        assert_eq!(judged(&[update(KABY_LAKE, 0x10, 0xf6)]), passed, "equal");
        assert_eq!(
            judged(&[update(KABY_LAKE, 0x10, 0xf5)]),
            short(Some(0xf5)),
            "one below"
        );
        assert_eq!(
            judged(&[update(KABY_LAKE, 0x10, 0x8000_00f8)]),
            short(Some(0x8000_00f8)),
            "debug"
        );
        assert_eq!(judged(&[]), short(None), "none");
        assert_eq!(
            judged(&[update(KABY_LAKE, 0x01, 0xf8)]),
            short(None),
            "another platform's"
        );
        assert_eq!(
            judged(&[update(KABY_LAKE, 0x10, 0xf8), update(KABY_LAKE, 0x10, 0xf0),]),
            passed,
            "the newest counts"
        );
        // An update of a processor the table does not name is given a
        // pass, as the kernel gives it; one the bound leaves out is
        // counted and judged no further.
        assert_eq!(judged(&[update(0x806ec, 0x94, 0x1)]), short(None));
        assert_eq!(
            judge(&table, &[], |processor| processor.family != 6),
            Judgement {
                judged: 0,
                outside: 1,
                shortfalls: Vec::new(),
            }
        );
    }

    /// Requirement: a processor the table matches only by a wildcard is
    /// judged where an update serves it. Technique: a model-0 entry and an
    /// update of another model. Oracle: `x86_match_cpu()`'s wildcard,
    /// Linux 7.3.10's match.c:47.
    #[test]
    fn a_processor_a_wildcard_matches_is_judged_by_it() {
        let table = read(&format!(
            "{}\n{}\n",
            line(0xf, 0, 0x80, 0x01, 0x12),
            line(0xf, 4, 0x80, 0x9d, 0x3)
        ))
        .expect("a table");
        let judgement = judge(&table, &[update(0xf47, 0x9d, 0x3)], |_| true);
        assert_eq!(
            judgement.shortfalls,
            vec![
                Shortfall {
                    processor: Processor::of(0xf07),
                    platform: 0,
                    accepted: 0x12,
                    loaded: None,
                },
                Shortfall {
                    processor: Processor::of(0xf47),
                    platform: 0,
                    accepted: 0x12,
                    loaded: Some(0x3),
                },
            ]
        );
        assert_eq!(judgement.judged, 1 + 5);
    }

    /// Requirement: an entry of no stepping or platform mask matches every
    /// stepping and platform id a processor can have, and none beyond them
    /// -- as no update serves a platform id beyond them (the review of
    /// microcodefloor, interdiff 3). Technique: boundary values of both,
    /// on an entry of no masks and one of every bit. Oracle: CPUID's four
    /// stepping bits and `MSR_IA32_PLATFORM_ID`'s three.
    #[test]
    fn an_entry_matches_no_stepping_or_platform_beyond_their_bits() {
        let processor = |stepping| Processor {
            family: 6,
            model: 0x8e,
            stepping,
        };
        for (steppings, platforms) in [(0, 0), (u16::MAX, u8::MAX)] {
            let entry = Entry {
                family: 6,
                model: 0x8e,
                steppings,
                platforms,
                revision: 0xf6,
            };
            assert!(entry.matches(processor(15), PLATFORMS - 1), "{entry:?}");
            assert!(!entry.matches(processor(15), PLATFORMS), "{entry:?}");
            assert!(!entry.matches(processor(16), 0), "{entry:?}");
        }
    }

    /// Requirement: a shortfall names the processor, its platform and both
    /// revisions, and why the loaded one is old. Technique: one of each
    /// form. Oracle: the sentence by hand.
    #[test]
    fn a_shortfall_says_the_processor_and_both_revisions() {
        let said = |loaded| {
            Shortfall {
                processor: Processor::of(KABY_LAKE),
                platform: 4,
                accepted: 0xf6,
                loaded,
            }
            .to_string()
        };
        assert_eq!(
            said(Some(0xf5)),
            "06-8e-09 of platform 4: the kernel accepts revision 0xf6 at least, and the newest \
             update that serves it is 0xf5"
        );
        assert_eq!(
            said(None),
            "06-8e-09 of platform 4: the kernel accepts revision 0xf6 at least, and no update \
             serves it"
        );
        assert!(
            said(Some(0x8000_0001))
                .ends_with("is 0x80000001, a debug revision, which the kernel counts old")
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Requirement: §7, a reader never panics, and reads back every
        /// entry the generator writes. Technique: property over lines of
        /// the table's words and arbitrary text, and over entries of every
        /// value. Oracle: it answers; the entries written are the ones
        /// read.
        #[test]
        fn any_text_is_read_or_refused_and_written_entries_read_back(
            lines in prop::collection::vec(
                prop_oneof![
                    "\\{ (\\.[a-z_]{1,14} = [0-9a-fx]{1,6}, ){0,8}\\},?",
                    "/\\*[ -~]{0,12}(\\*/)?",
                    "[ -~]{0,40}",
                ],
                0..12,
            ),
            entries in prop::collection::vec(
                (any::<u16>(), any::<u16>(), any::<u16>(), any::<u8>(), any::<u64>()),
                1..8,
            ),
        ) {
            let _ = read(&lines.join("\n"));
            let text: String = entries
                .iter()
                .map(|(family, model, steppings, platforms, revision)| {
                    line(*family, *model, *steppings, *platforms, *revision) + "\n"
                })
                .collect();
            let wanted: Vec<Entry> = entries
                .iter()
                .map(|(family, model, steppings, platforms, revision)| Entry {
                    family: *family,
                    model: *model,
                    steppings: *steppings,
                    platforms: *platforms,
                    revision: *revision,
                })
                .collect();
            prop_assert_eq!(read(&text).map(|table| table.entries().to_vec()), Ok(wanted));
        }
    }

    /// Requirement: the kernel's own table is held by the revisions it
    /// names, and an update one below them falls short. Technique: the
    /// real input, with its breaker. Oracle: `cpu_has_old_microcode()`'s
    /// comparison, as above.
    #[test]
    fn the_table_s_own_revisions_pass_and_one_below_falls_short() {
        let table = read(RELEASED).expect("the release's table");
        let updates = |less: u32| -> Vec<Update> {
            table
                .entries()
                .iter()
                .flat_map(|entry| {
                    (0..16_u8)
                        .filter(|stepping| entry.steppings & (1 << stepping) != 0)
                        .filter_map(|stepping| {
                            Processor {
                                family: entry.family,
                                model: entry.model,
                                stepping,
                            }
                            .cpuid()
                        })
                        .map(|cpuid| {
                            let revision = u32::try_from(entry.revision).expect("a revision");
                            update(cpuid, u32::from(entry.platforms), revision - less)
                        })
                        .collect::<Vec<_>>()
                })
                .collect()
        };
        // Family 15's processors left out: the kernel's model wildcard
        // holds them to another model's revision (above).
        let within = |processor: Processor| processor.family != 0xf;
        let held = judge(&table, &updates(0), within);
        assert_eq!(held.shortfalls, Vec::new());
        assert_eq!((held.judged, held.outside), (377, 77));
        let broken = judge(&table, &updates(1), within);
        assert_eq!(broken.judged, held.judged);
        assert!(broken.shortfalls.contains(&Shortfall {
            processor: Processor::of(KABY_LAKE),
            platform: 4,
            accepted: 0xf6,
            loaded: Some(0xf5),
        }));
        assert!(broken.shortfalls.iter().all(|short| {
            short
                .loaded
                .is_some_and(|loaded| u64::from(loaded) < short.accepted)
        }));
    }
}
