// SPDX-License-Identifier: Apache-2.0

//! A Unified Kernel Image's sections as its stub takes them, by profile,
//! and what the stub measures of them into PCR 11: one model, which the
//! build predicts PCR 11 by (`atomos_image::pcr`) and atomos's own stub
//! measures by (`atomos-stub`), so that the value the build signs is the
//! one the stub leaves -- by construction, not by two lists kept alike.
//!
//! **Profiles** (the UAPI Group's UKI specification, systemd 257): the base
//! is every section before the first `.profile`, profile `n` the `n`th
//! `.profile`, counted from nought, and the sections after it up to the
//! next; a profile sees its own section where it carries one, else the
//! base's, the first of a name in either. An image without a `.profile` is
//! its base alone, profile nought.
//!
//! **What is measured** ([`measured`]): every section of [`MEASURED`] the
//! profile sees and that is not empty loaded, in that order -- its name
//! with its terminating nought, then its bytes as loaded -- each extended
//! into PCR 11, which starts as noughts, and logged as an event of type
//! [`EVENT`], `EV_IPL`: two events a section, the name and then the bytes,
//! each described by the section's name. The list and its order are
//! systemd 257's stub's (`UnifiedSection`, without `.pcrsig`, which cannot
//! be part of what it signs), kept so that the PCR 11 of an image is the
//! same whichever of the two stubs starts it while both are built
//! (decision 0065).
//!
//! ```
//! // A section named `.linux` is found by its name, nought-padded to
//! // eight bytes in the section table.
//! assert!(atomos_pe::uki::named(*b".linux\0\0", ".linux"));
//! assert!(!atomos_pe::uki::named(*b".linuxy\0", ".linux"));
//! ```

use alloc::vec::Vec;

use crate::Section;

/// The type of event each measurement of [`MEASURED`] is logged as:
/// `EV_IPL` (TCG PC Client Platform Firmware Profile, section 10.4.1), as
/// the UAPI Group's UKI specification ("UKI TPM PCR Measurements") and
/// systemd's stub log a UKI's sections -- two events a section, in
/// [`MEASURED`]'s order, its name with its nought and then its bytes.
pub const EVENT: u32 = 0x0000_000D;

/// The sections a stub measures into PCR 11, in the order it measures
/// them, each name with the nought it is measured with: systemd 257's
/// `UnifiedSection`, with `.pcrsig` left out -- the signature cannot be
/// part of what it signs. A section the image does not carry, or carries
/// empty loaded, is passed over.
pub const MEASURED: [&str; 13] = [
    ".linux\0",
    ".osrel\0",
    ".cmdline\0",
    ".initrd\0",
    ".ucode\0",
    ".splash\0",
    ".dtb\0",
    ".uname\0",
    ".sbat\0",
    ".pcrpkey\0",
    ".profile\0",
    ".dtbauto\0",
    ".hwids\0",
];

/// The section that begins a profile.
pub const PROFILE: &str = ".profile";

atomos_error::error! {
    /// A profile asked of an image that does not carry it.
    #[error("the image carries no profile {asked}, counted from nought; it carries {carried} in all")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct NoProfile {
        /// The profile asked for, counted from nought.
        pub asked: u32,
        /// How many it carries: one, the base alone, where it has no
        /// `.profile`.
        pub carried: u32,
    }
}

atomos_error::error! {
    /// Why an image's sections cannot be measured for a profile: each a
    /// sentence about "the image".
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// A profile asked of an image that does not carry it.
        #[error(transparent)]
        NoProfile(#[from] NoProfile),

        /// A measured section larger loaded than the image holds of it.
        #[error(
            "the section {word} is {loaded} bytes loaded and the image holds {stored} of it; the stub \
         would measure noughts nobody wrote, and an image of atomos's has no such section"
        )]
        Padded {
            /// The section's name.
            word: &'static str,
            /// Its size loaded.
            loaded: u32,
            /// What the image holds of it.
            stored: usize,
        },
    }
}

/// Whether the eight bytes of a section table's `name` say `word`.
#[must_use]
pub fn named(name: [u8; 8], word: &str) -> bool {
    let end = name.iter().position(|byte| *byte == 0).unwrap_or(8);
    name.get(..end) == Some(word.as_bytes())
}

/// How many profiles `sections` carry: as many as their `.profile`
/// sections, and one -- the base, profile nought -- where they have none.
#[must_use]
pub fn profiles(sections: &[Section<'_>]) -> u32 {
    let described = sections
        .iter()
        .filter(|section| named(section.name, PROFILE))
        .count();
    u32::try_from(described).unwrap_or(u32::MAX).max(1)
}

/// A section found by its name: the bytes the image holds of it, and how
/// large it is loaded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Located<'a> {
    /// What the image holds of it: as much of its loaded size as is there,
    /// without the padding a file aligns it with.
    pub stored: &'a [u8],
    /// Its size loaded, `VirtualSize`: past what a file stores, the loader
    /// fills it with noughts.
    pub loaded: u32,
}

/// What the image holds of `section`: as much of its loaded size as there
/// is -- what was put there is the section's own size, and a file pads it
/// to its alignment.
fn stored<'a>(section: &Section<'a>) -> Located<'a> {
    let length = section.data.len().min(section.virtual_size as usize);
    Located {
        // Within: no longer than the data the reader held to the image.
        stored: &section.data[..length],
        loaded: section.virtual_size,
    }
}

/// The section of `sections` named `word` as its profile `profile` sees it
/// -- any section of the table, the stub's own among them -- where there is
/// one.
///
/// # Errors
///
/// [`NoProfile`] for a profile the sections do not carry.
pub fn located<'a>(
    sections: &[Section<'a>],
    word: &str,
    profile: u32,
) -> Result<Option<Located<'a>>, NoProfile> {
    let starts: Vec<usize> = sections
        .iter()
        .enumerate()
        .filter(|(_, section)| named(section.name, PROFILE))
        .map(|(index, _)| index)
        .collect();
    let base = starts.first().copied().unwrap_or(sections.len());
    let own = match usize::try_from(profile).ok().and_then(|at| starts.get(at)) {
        Some(&start) => {
            let end = starts
                .iter()
                .copied()
                .find(|&next| next > start)
                .unwrap_or(sections.len());
            &sections[start..end]
        }
        None if profile == 0 && starts.is_empty() => &[],
        None => {
            return Err(NoProfile {
                asked: profile,
                carried: u32::try_from(starts.len()).unwrap_or(u32::MAX).max(1),
            });
        }
    };
    Ok(own
        .iter()
        .chain(&sections[..base])
        .find(|section| named(section.name, word))
        .map(stored))
}

/// One section measured into PCR 11: its name with its nought, extended
/// first, then its bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Measurement<'a> {
    /// The name, with the nought it is measured with, as [`MEASURED`]
    /// holds it.
    pub named: &'static str,
    /// Its bytes, as loaded.
    pub data: &'a [u8],
}

impl Measurement<'_> {
    /// The name, without its nought.
    #[must_use]
    pub fn word(&self) -> &'static str {
        self.named.trim_end_matches('\0')
    }
}

/// What the stub measures into PCR 11 of `sections` started in `profile`,
/// in its order: each section of [`MEASURED`] the profile sees and that is
/// not empty loaded. Each [`Measurement`] is two extends, its name with
/// its nought and then its bytes, each by the digest of the bank.
///
/// # Errors
///
/// [`Error::NoProfile`] for a profile the sections do not carry, and
/// [`Error::Padded`] for a measured section larger loaded than the image
/// holds.
pub fn measured<'a>(sections: &[Section<'a>], profile: u32) -> Result<Vec<Measurement<'a>>, Error> {
    let mut measurements = Vec::new();
    for named in MEASURED {
        let word = named.trim_end_matches('\0');
        // Empty loaded is not there.
        let Some(section) = located(sections, word, profile)?.filter(|section| section.loaded != 0)
        else {
            continue;
        };
        if usize::try_from(section.loaded).ok() != Some(section.stored.len()) {
            return Err(Error::Padded {
                word,
                loaded: section.loaded,
                stored: section.stored.len(),
            });
        }
        measurements.push(Measurement {
            named,
            data: section.stored,
        });
    }
    Ok(measurements)
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::{Error, Located, MEASURED, Measurement, NoProfile, located, measured, profiles};
    use crate::Section;

    /// A section named `word` holding `data`, `loaded` bytes loaded.
    fn section<'a>(word: &str, data: &'a [u8], loaded: u32) -> Section<'a> {
        let mut name = [0; 8];
        name[..word.len()].copy_from_slice(word.as_bytes());
        Section {
            at: 0,
            name,
            virtual_size: loaded,
            virtual_address: 0,
            size_of_raw_data: 0,
            pointer_to_raw_data: 0,
            characteristics: 0,
            data,
        }
    }

    /// A section that holds what it is loaded as.
    fn whole<'a>(word: &str, data: &'a [u8]) -> Section<'a> {
        section(
            word,
            data,
            u32::try_from(data.len()).expect("a small section"),
        )
    }

    /// The engine's image: a base with the kernel and the key, then the
    /// system's profile with its line and signature, then Setup's with its
    /// own line.
    fn image() -> Vec<Section<'static>> {
        Vec::from([
            whole(".linux", b"KERNEL"),
            whole(".pcrpkey", b"KEY"),
            whole(".cmdline", b"base"),
            whole(".profile", b"ID=system"),
            whole(".pcrsig", b"{}"),
            whole(".profile", b"ID=setup"),
            whole(".cmdline", b"setup"),
        ])
    }

    /// Verifies: REQ-BOOT-273. Technique: partition -- an image without a
    /// `.profile`, with two, a profile past them. Oracle: the UAPI Group's
    /// UKI specification -- as many profiles as `.profile` sections, one
    /// without; a profile sees its own section before the base's, and one
    /// it does not carry is refused, naming how many it carries.
    #[test]
    fn a_profile_sees_its_own_sections_before_the_base_s() {
        let sections = image();
        assert_eq!(profiles(&sections), 2);
        assert_eq!(profiles(&sections[..3]), 1);
        let line = |profile| {
            located(&sections, ".cmdline", profile).map(|found| found.map(|found| found.stored))
        };
        assert_eq!(line(0), Ok(Some(&b"base"[..])));
        assert_eq!(line(1), Ok(Some(&b"setup"[..])));
        assert_eq!(
            located(&sections, ".pcrsig", 0).map(|found| found.map(|found| found.stored)),
            Ok(Some(&b"{}"[..]))
        );
        assert_eq!(located(&sections, ".pcrsig", 1), Ok(None));
        assert_eq!(
            located(&sections, ".pcrpkey", 1),
            Ok(Some(Located {
                stored: b"KEY",
                loaded: 3
            }))
        );
        assert_eq!(
            located(&sections, ".linux", 2),
            Err(NoProfile {
                asked: 2,
                carried: 2
            })
        );
        assert_eq!(
            located(&sections[..3], ".linux", 0).map(|found| found.is_some()),
            Ok(true)
        );
        assert_eq!(
            located(&sections[..3], ".linux", 1),
            Err(NoProfile {
                asked: 1,
                carried: 1
            })
        );
    }

    /// Verifies: REQ-BOOT-273. Technique: scenario. Oracle: systemd 257's
    /// `UnifiedSection` order -- `.linux`, `.cmdline`, `.pcrpkey`,
    /// `.profile`, each with its nought, the profile's own line and
    /// profile section and never `.pcrsig`.
    #[test]
    fn what_is_measured_is_the_model_s_sections_in_its_order() {
        let sections = image();
        let words = |profile| -> Vec<&str> {
            measured(&sections, profile)
                .expect("measured")
                .iter()
                .map(Measurement::word)
                .collect()
        };
        assert_eq!(words(0), [".linux", ".cmdline", ".pcrpkey", ".profile"]);
        let setup = measured(&sections, 1).expect("measured");
        assert_eq!(setup[1].named, ".cmdline\0");
        assert_eq!(setup[1].data, b"setup");
        assert_eq!(setup[3].data, b"ID=setup");
        assert!(MEASURED.iter().all(|named| named.ends_with('\0')));
        assert!(!MEASURED.contains(&".pcrsig\0"));
        assert_eq!(
            measured(&sections, 5),
            Err(Error::NoProfile(NoProfile {
                asked: 5,
                carried: 2
            }))
        );
    }

    /// Verifies: REQ-BOOT-273. Technique: boundary -- a section empty
    /// loaded, one loaded as large as it holds, one padded past what the
    /// file holds, one stored past its loaded size. Oracle: the model --
    /// empty is not there, a padded one is refused, a file's alignment
    /// past the loaded size is not measured.
    #[test]
    fn an_empty_section_is_passed_over_and_a_padded_one_refused() {
        let empty = [section(".linux", b"", 0), whole(".osrel", b"ID=atomos")];
        let words: Vec<&str> = measured(&empty, 0)
            .expect("measured")
            .iter()
            .map(Measurement::word)
            .collect();
        assert_eq!(words, [".osrel"]);
        let aligned = [section(".linux", b"KERNEL\0\0", 6)];
        assert_eq!(measured(&aligned, 0).expect("measured")[0].data, b"KERNEL");
        let padded = [section(".linux", b"KERNEL", 4096)];
        let refused = measured(&padded, 0).expect_err("padded");
        assert_eq!(
            refused,
            Error::Padded {
                word: ".linux",
                loaded: 4096,
                stored: 6
            }
        );
        assert!(atomos_error::said(&refused).starts_with("the section .linux is 4096 bytes"));
        assert!(
            atomos_error::said(&Error::from(NoProfile {
                asked: 3,
                carried: 1
            }))
            .starts_with("the image carries no profile 3")
        );
    }
}
