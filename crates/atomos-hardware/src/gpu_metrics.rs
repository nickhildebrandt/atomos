// SPDX-License-Identifier: Apache-2.0

//! What an AMD GPU's firmware says of its throttling, as amdgpu hands it
//! over in the binary file `gpu_metrics` of the GPU's device: a structure
//! whose header says its size, its format revision and its content
//! revision, and whose layout each revision fixes
//! (`drivers/gpu/drm/amd/include/kgd_pp_interface.h`, `struct
//! metrics_table_header` and `struct gpu_metrics_v<format>_<content>`).
//!
//! Of the throttling, a revision says one of two things:
//!
//! - the status now: `throttle_status`, in the bits of that GPU's own
//!   firmware, which differ from one chip to the next and so name no one
//!   reason, but each a limit of heat or power
//!   ([`crate::throttling::Reason::FIRMWARE`]); and in revisions 1.3 and
//!   2.2 to 2.4 -- not 1.4 and 1.5 -- `indep_throttle_status` beside it, in
//!   bits the driver gives the same meaning on every chip
//!   (`drivers/gpu/drm/amd/pm/swsmu/inc/amdgpu_smu.h`, `SMU_THROTTLER_*`),
//!   each a reason of its own ([`INDEPENDENT`]);
//! - revision 3.0, the newer APUs': no status, but how long each of seven
//!   limits held the GPU since it started, in units its chip decides
//!   ([`RESIDENCIES`]), which tell throttling only by moving between two
//!   readings.
//!
//! The driver fills every field its chip does not give with bytes of
//! `0xff` before it writes the others (`smu_cmn_init_soft_gpu_metrics`,
//! `drivers/gpu/drm/amd/pm/swsmu/smu_cmn.h`), so a field all ones is one
//! the GPU does not say, never a status of every bit.
//!
//! The offsets of each revision below are the compiler's, taken from the
//! header of Linux at commit a79543c10b (2026-12-25) with `offsetof` and
//! `sizeof`; the fields are the machine's own byte order, little-endian on
//! every machine atomos runs on. A revision not in [`LAYOUTS`] -- 1.6 to
//! 1.9, the data centre accelerators', which show no desktop, or one newer
//! than this reader -- is said as such ([`Said::Unknown`]), never read by
//! a guess at its layout.
//!
//! Only the driver writes these bytes, but a reader that trusted them
//! would be one no test could break: [`read`] takes any bytes, and the
//! fuzz target `read_gpu_metrics` holds it to that.

use crate::throttling::{Limit, Reason};

/// Where a revision keeps what it says of the throttling, and how large
/// its structure is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layout {
    /// Its format revision.
    pub format: u8,
    /// Its content revision.
    pub content: u8,
    /// `sizeof` its structure: the bytes the driver writes.
    pub size: u16,
    /// The offset of `throttle_status`, a `u32`, where it has one.
    pub status: Option<usize>,
    /// The offset of `indep_throttle_status`, a `u64`, where it has one.
    pub independent: Option<usize>,
    /// The offset of the first of the seven residencies, each a `u32`
    /// after the one before, where it has them.
    pub residencies: Option<usize>,
}

impl Layout {
    /// A revision that says its status, and its independent status where
    /// `independent` is an offset.
    const fn status(
        (format, content): (u8, u8),
        size: u16,
        status: usize,
        independent: Option<usize>,
    ) -> Self {
        Self {
            format,
            content,
            size,
            status: Some(status),
            independent,
            residencies: None,
        }
    }
}

/// Every revision this reader knows, as the compiler lays out its
/// structure.
pub const LAYOUTS: [Layout; 12] = [
    Layout::status((1, 0), 80, 68, None),
    Layout::status((1, 1), 96, 68, None),
    Layout::status((1, 2), 104, 68, None),
    Layout::status((1, 3), 120, 68, Some(112)),
    Layout::status((1, 4), 288, 40, None),
    Layout::status((1, 5), 360, 104, None),
    Layout::status((2, 0), 120, 112, None),
    Layout::status((2, 1), 120, 108, None),
    Layout::status((2, 2), 128, 108, Some(120)),
    Layout::status((2, 3), 152, 108, Some(120)),
    Layout::status((2, 4), 168, 108, Some(120)),
    Layout {
        format: 3,
        content: 0,
        size: 264,
        status: None,
        independent: None,
        residencies: Some(228),
    },
];

/// The reasons of `indep_throttle_status`, each its bit and the reason it
/// names: the driver's power limits (bits 0 to 7) and current limits (16
/// to 23) are limits of power, its temperatures (32 to 47) of heat, and
/// its "other" two (56, 57: peak power management and the chip's
/// reliability over its life) neither (`amdgpu_smu.h`).
pub const INDEPENDENT: [(u32, Reason); 34] = [
    (0, Reason::new("ppt0", Some(Limit::Power))),
    (1, Reason::new("ppt1", Some(Limit::Power))),
    (2, Reason::new("ppt2", Some(Limit::Power))),
    (3, Reason::new("ppt3", Some(Limit::Power))),
    (4, Reason::new("spl", Some(Limit::Power))),
    (5, Reason::new("fppt", Some(Limit::Power))),
    (6, Reason::new("sppt", Some(Limit::Power))),
    (7, Reason::new("sppt-apu", Some(Limit::Power))),
    (16, Reason::new("tdc-gfx", Some(Limit::Power))),
    (17, Reason::new("tdc-soc", Some(Limit::Power))),
    (18, Reason::new("tdc-mem", Some(Limit::Power))),
    (19, Reason::new("tdc-vdd", Some(Limit::Power))),
    (20, Reason::new("tdc-cvip", Some(Limit::Power))),
    (21, Reason::new("edc-cpu", Some(Limit::Power))),
    (22, Reason::new("edc-gfx", Some(Limit::Power))),
    (23, Reason::new("apcc", Some(Limit::Power))),
    (32, Reason::new("temp-gpu", Some(Limit::Thermal))),
    (33, Reason::new("temp-core", Some(Limit::Thermal))),
    (34, Reason::new("temp-mem", Some(Limit::Thermal))),
    (35, Reason::new("temp-edge", Some(Limit::Thermal))),
    (36, Reason::new("temp-hotspot", Some(Limit::Thermal))),
    (37, Reason::new("temp-soc", Some(Limit::Thermal))),
    (38, Reason::new("temp-vr-gfx", Some(Limit::Thermal))),
    (39, Reason::new("temp-vr-soc", Some(Limit::Thermal))),
    (40, Reason::new("temp-vr-mem0", Some(Limit::Thermal))),
    (41, Reason::new("temp-vr-mem1", Some(Limit::Thermal))),
    (42, Reason::new("temp-liquid0", Some(Limit::Thermal))),
    (43, Reason::new("temp-liquid1", Some(Limit::Thermal))),
    (44, Reason::new("vrhot0", Some(Limit::Thermal))),
    (45, Reason::new("vrhot1", Some(Limit::Thermal))),
    (46, Reason::new("prochot-cpu", Some(Limit::Thermal))),
    (47, Reason::new("prochot-gfx", Some(Limit::Thermal))),
    (56, Reason::new("ppm", None)),
    (57, Reason::new("fit", None)),
];

/// The residencies of revision 3.0, in their order in the structure:
/// `throttle_residency_prochot` to `throttle_residency_thm_soc`.
pub const RESIDENCIES: [Reason; 7] = [
    Reason::new("prochot", Some(Limit::Thermal)),
    Reason::new("spl", Some(Limit::Power)),
    Reason::new("fppt", Some(Limit::Power)),
    Reason::new("sppt", Some(Limit::Power)),
    Reason::new("thm-core", Some(Limit::Thermal)),
    Reason::new("thm-gfx", Some(Limit::Thermal)),
    Reason::new("thm-soc", Some(Limit::Thermal)),
];

/// What a metrics table says of the throttling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Said {
    /// The status now, of a revision that has one.
    Status {
        /// `throttle_status`, in the chip's own bits; none where the
        /// driver left it all ones.
        own: Option<u32>,
        /// `indep_throttle_status`, in the driver's bits ([`INDEPENDENT`]);
        /// none where the revision has none or the driver left it all
        /// ones.
        independent: Option<u64>,
    },
    /// Revision 3.0's residencies, each [`RESIDENCIES`]' reason at its
    /// place and its value, but those the driver left all ones.
    Residencies(Vec<(Reason, u32)>),
    /// A revision this reader does not know.
    Unknown {
        /// Its format revision.
        format: u8,
        /// Its content revision.
        content: u8,
    },
}

atomos_error::error! {
    /// Why bytes are no metrics table.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// Shorter than the header's four bytes.
        #[error("{length} bytes are shorter than a metrics table's header")]
        Short {
            /// How many there are.
            length: usize,
        },
        /// A known revision's header says a size the bytes are not.
        #[error("the metrics table says it is {said} bytes long, and it is {length}")]
        Length {
            /// What `structure_size` says.
            said: u16,
            /// How many bytes there are.
            length: usize,
        },
        /// A revision this reader knows, of another size than its structure.
        #[error(
            "the metrics table of revision {format}.{content} is {said} bytes long, where its \
             structure is {size}"
        )]
        Size {
            /// Its format revision.
            format: u8,
            /// Its content revision.
            content: u8,
            /// What `structure_size` says.
            said: u16,
            /// `sizeof` the revision's structure.
            size: u16,
        },
    }
}

/// What the metrics table `bytes` says of the throttling.
///
/// # Errors
///
/// [`Error`] where the bytes are shorter than a header, or are of a known
/// revision and not as long as the header says or as its structure.
pub fn read(bytes: &[u8]) -> Result<Said, Error> {
    let [low, high, format, content, ..] = *bytes else {
        return Err(Error::Short {
            length: bytes.len(),
        });
    };
    // A revision not known is said by its header alone: amdgpu hands over
    // at most a page less a byte (`amdgpu_get_gpu_metrics`), so a longer
    // table it does not know comes cut, and is still that revision.
    let Some(layout) = LAYOUTS
        .iter()
        .find(|layout| layout.format == format && layout.content == content)
    else {
        return Ok(Said::Unknown { format, content });
    };
    let said = u16::from_le_bytes([low, high]);
    if usize::from(said) != bytes.len() {
        return Err(Error::Length {
            said,
            length: bytes.len(),
        });
    }
    if said != layout.size {
        return Err(Error::Size {
            format,
            content,
            said,
            size: layout.size,
        });
    }
    // Within the structure's size, which the bytes are: every offset of a
    // layout lies inside its structure.
    let word = |at: usize| {
        bytes
            .get(at..at + 4)
            .and_then(|field| field.try_into().ok())
            .map(u32::from_le_bytes)
            .filter(|value| *value != u32::MAX)
    };
    if let Some(first) = layout.residencies {
        return Ok(Said::Residencies(
            RESIDENCIES
                .iter()
                .enumerate()
                .filter_map(|(place, reason)| Some((*reason, word(first + 4 * place)?)))
                .collect(),
        ));
    }
    let independent = layout
        .independent
        .and_then(|at| bytes.get(at..at + 8))
        .and_then(|field| field.try_into().ok())
        .map(u64::from_le_bytes)
        .filter(|value| *value != u64::MAX);
    Ok(Said::Status {
        own: layout.status.and_then(word),
        independent,
    })
}

/// The reasons the independent status `bits` names, in the order of their
/// bits, and [`Reason::UNNAMED`] once where it sets a bit the driver gives
/// no name.
#[must_use]
pub fn reasons(bits: u64) -> Vec<Reason> {
    let mut named = 0;
    let mut reasons = Vec::new();
    for (bit, reason) in INDEPENDENT {
        if bits & (1 << bit) != 0 {
            named |= 1 << bit;
            reasons.push(reason);
        }
    }
    if bits & !named != 0 {
        reasons.push(Reason::UNNAMED);
    }
    reasons
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Error, INDEPENDENT, LAYOUTS, Layout, RESIDENCIES, Said, read, reasons};
    use crate::throttling::{Limit, Reason};

    /// A table of `layout`, every field all ones as the driver begins one,
    /// its header written.
    fn table(layout: &Layout) -> Vec<u8> {
        let mut bytes = vec![0xff; usize::from(layout.size)];
        bytes[..2].copy_from_slice(&layout.size.to_le_bytes());
        bytes[2] = layout.format;
        bytes[3] = layout.content;
        bytes
    }

    fn layout(format: u8, content: u8) -> &'static Layout {
        LAYOUTS
            .iter()
            .find(|layout| layout.format == format && layout.content == content)
            .expect("a known revision")
    }

    /// Requirement: M7.83 -- a Navi 2x's table, revision 1.3, says its
    /// independent status by the driver's bits. Technique: a table as
    /// amdgpu writes it. Oracle: `struct gpu_metrics_v1_3`'s offsets
    /// (`offsetof`, 68 and 112) and `SMU_THROTTLER_*`.
    #[test]
    fn a_navi_table_says_its_status_in_the_chip_s_bits_and_in_the_driver_s() {
        let mut bytes = table(layout(1, 3));
        bytes[68..72].copy_from_slice(&0x0000_0900_u32.to_le_bytes());
        bytes[112..120].copy_from_slice(&((1_u64 << 36) | (1 << 4)).to_le_bytes());
        let said = read(&bytes).expect("a table");
        assert_eq!(
            said,
            Said::Status {
                own: Some(0x0900),
                independent: Some((1 << 36) | (1 << 4))
            }
        );
        assert_eq!(
            reasons((1 << 36) | (1 << 4)),
            [
                Reason::new("spl", Some(Limit::Power)),
                Reason::new("temp-hotspot", Some(Limit::Thermal))
            ]
        );
    }

    /// Requirement: M7.83 -- a field the chip does not give is not said.
    /// Technique: the driver's fill. Oracle: `smu_cmn_init_soft_gpu_metrics`
    /// fills the whole table with `0xff` first.
    #[test]
    fn a_field_all_ones_is_one_the_chip_does_not_say() {
        assert_eq!(
            read(&table(layout(2, 4))),
            Ok(Said::Status {
                own: None,
                independent: None
            })
        );
        assert_eq!(read(&table(layout(3, 0))), Ok(Said::Residencies(vec![])));
        let mut bytes = table(layout(2, 1));
        bytes[108..112].copy_from_slice(&0_u32.to_le_bytes());
        assert_eq!(
            read(&bytes),
            Ok(Said::Status {
                own: Some(0),
                independent: None
            })
        );
    }

    /// Requirement: M7.83 -- revision 3.0 says how long each limit held
    /// the GPU. Technique: each residency at its place. Oracle: `struct
    /// gpu_metrics_v3_0`, `throttle_residency_prochot` at 228 and the six
    /// after it.
    #[test]
    fn a_newer_apu_says_how_long_each_limit_held_it() {
        let mut bytes = table(layout(3, 0));
        for (place, value) in [(0_usize, 7_u32), (2, 0), (6, 41)] {
            bytes[228 + 4 * place..232 + 4 * place].copy_from_slice(&value.to_le_bytes());
        }
        assert_eq!(
            read(&bytes),
            Ok(Said::Residencies(vec![
                (RESIDENCIES[0], 7),
                (RESIDENCIES[2], 0),
                (RESIDENCIES[6], 41)
            ]))
        );
        assert_eq!(RESIDENCIES[6].word(), "thm-soc");
    }

    /// Requirement: M7.83 -- a revision that says its status says no
    /// residencies: eleven revisions of a status, one of residencies.
    /// Technique: each row built again by the table's own constructor.
    /// Oracle: `kgd_pp_interface.h`, where only `gpu_metrics_v3_0` has
    /// residencies.
    #[test]
    fn a_revision_of_a_status_has_no_residencies() {
        let statuses: Vec<&Layout> = LAYOUTS
            .iter()
            .filter(|layout| layout.status.is_some())
            .collect();
        assert_eq!(statuses.len(), 11);
        for row in statuses {
            let built = Layout::status(
                (row.format, row.content),
                row.size,
                row.status.expect("a status"),
                row.independent,
            );
            assert_eq!(&built, row);
            assert_eq!(built.residencies, None);
        }
    }

    /// Requirement: M7.83 -- a revision not known is said as such, never
    /// read by a guess, also where amdgpu cut it at a page less a byte
    /// (`amdgpu_get_gpu_metrics`). Technique: equivalence classes of the
    /// header.
    /// Oracle: the header's own words.
    #[test]
    fn a_revision_not_known_is_said_and_a_table_of_another_length_refused() {
        // Revision 1.6, the MI300's, of its 1 kB or so.
        let mut bytes = vec![0; 1200];
        bytes[..4].copy_from_slice(&[0xb0, 0x04, 1, 6]);
        assert_eq!(
            read(&bytes),
            Ok(Said::Unknown {
                format: 1,
                content: 6
            })
        );
        // A revision not known that is longer than a page, cut by amdgpu at
        // a page less a byte: still that revision, not a broken table.
        let mut cut = vec![0; 4095];
        cut[..4].copy_from_slice(&[0x00, 0x12, 1, 9]);
        assert_eq!(
            read(&cut),
            Ok(Said::Unknown {
                format: 1,
                content: 9
            })
        );
        assert_eq!(read(&[0x04, 0, 9]), Err(Error::Short { length: 3 }));
        assert_eq!(read(&[]), Err(Error::Short { length: 0 }));
        let mut long = table(layout(1, 0));
        long.push(0);
        assert_eq!(
            read(&long),
            Err(Error::Length {
                said: 80,
                length: 81
            })
        );
        // A known revision that says another size than its structure's.
        let mut other = vec![0xff; 84];
        other[..4].copy_from_slice(&[84, 0, 1, 0]);
        assert_eq!(
            read(&other),
            Err(Error::Size {
                format: 1,
                content: 0,
                said: 84,
                size: 80
            })
        );
        assert_eq!(
            Error::Size {
                format: 1,
                content: 0,
                said: 84,
                size: 80
            }
            .to_string(),
            "the metrics table of revision 1.0 is 84 bytes long, where its structure is 80"
        );
    }

    /// Requirement: M7.83 -- a bit the driver names no reason for is said
    /// once, as unnamed. Technique: boundary values of the bits' groups.
    /// Oracle: `amdgpu_smu.h`.
    #[test]
    fn a_bit_without_a_name_is_said_once_as_unnamed() {
        assert_eq!(reasons(0), Vec::<Reason>::new());
        assert_eq!(reasons((1 << 8) | (1 << 63)), [Reason::UNNAMED]);
        assert_eq!(
            reasons((1 << 57) | (1 << 8)),
            [Reason::new("fit", None), Reason::UNNAMED]
        );
        // The groups' limits, as the header groups the bits.
        for (bit, reason) in INDEPENDENT {
            let limit = match bit {
                0..=31 => Some(Limit::Power),
                32..=55 => Some(Limit::Thermal),
                _ => None,
            };
            assert_eq!(reason.limit(), limit, "{bit}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Requirement: M7.83 -- every revision known is read at its
        /// offsets, whatever its fields hold. Technique: property over
        /// every layout and any values. Oracle: the values written at the
        /// compiler's offsets.
        #[test]
        fn every_revision_known_reads_what_its_fields_hold(
            which in 0..LAYOUTS.len(),
            own in any::<u32>(),
            independent in any::<u64>(),
            residencies in proptest::array::uniform7(any::<u32>()),
        ) {
            let layout = LAYOUTS[which];
            let mut bytes = table(&layout);
            if let Some(at) = layout.status {
                bytes[at..at + 4].copy_from_slice(&own.to_le_bytes());
            }
            if let Some(at) = layout.independent {
                bytes[at..at + 8].copy_from_slice(&independent.to_le_bytes());
            }
            if let Some(first) = layout.residencies {
                for (place, value) in residencies.iter().enumerate() {
                    bytes[first + 4 * place..first + 4 * place + 4]
                        .copy_from_slice(&value.to_le_bytes());
                }
            }
            let said = read(&bytes).expect("a table of its revision");
            let filled = |value: u32| (value != u32::MAX).then_some(value);
            let expected = if layout.residencies.is_some() {
                Said::Residencies(
                    RESIDENCIES
                        .iter()
                        .zip(residencies)
                        .filter_map(|(reason, value)| Some((*reason, filled(value)?)))
                        .collect(),
                )
            } else {
                Said::Status {
                    own: filled(own),
                    independent: layout
                        .independent
                        .and((independent != u64::MAX).then_some(independent)),
                }
            };
            prop_assert_eq!(said, expected);
            // Every field lies within the structure.
            for end in [
                layout.status.map(|at| at + 4),
                layout.independent.map(|at| at + 8),
                layout.residencies.map(|at| at + 4 * RESIDENCIES.len()),
            ]
            .into_iter()
            .flatten()
            {
                prop_assert!(end <= usize::from(layout.size));
            }
        }

        /// Requirement: M7.83 -- any bytes are read or refused, never a
        /// crash, and a known revision's whole table is always read.
        /// Technique: property over arbitrary input, half of it given a
        /// known revision's header and length. Oracle: the header's length
        /// and the table of revisions.
        #[test]
        fn any_bytes_are_read_or_refused(
            bytes in proptest::collection::vec(any::<u8>(), 0..400),
            shaped in proptest::option::of(any::<proptest::sample::Index>()),
        ) {
            let mut bytes = bytes;
            if let Some(index) = &shaped {
                let layout = index.get(&LAYOUTS);
                bytes.resize(usize::from(layout.size), 0);
                bytes[..2].copy_from_slice(&layout.size.to_le_bytes());
                bytes[2] = layout.format;
                bytes[3] = layout.content;
            }
            match read(&bytes) {
                Ok(Said::Unknown { format, content }) => {
                    prop_assert_eq!([format, content], [bytes[2], bytes[3]]);
                    prop_assert!(
                        !LAYOUTS
                            .iter()
                            .any(|layout| [layout.format, layout.content] == [format, content])
                    );
                }
                Ok(_) => {
                    prop_assert_eq!(
                        usize::from(u16::from_le_bytes([bytes[0], bytes[1]])),
                        bytes.len()
                    );
                    prop_assert!(
                        LAYOUTS.iter().any(|layout| usize::from(layout.size) == bytes.len())
                    );
                }
                Err(error) => prop_assert!(shaped.is_none(), "{}", atomos_error::said(&error)),
            }
        }
    }
}
