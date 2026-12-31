// SPDX-License-Identifier: Apache-2.0

//! A Unified Kernel Image of a test's making, as small as systemd-boot 257
//! takes for an entry of its menu: a PE32+ stub for x86-64 with nothing in
//! it but its headers, an `.osrel` saying the system and its version, and a
//! `.cmdline` a test tells its copies apart by -- laid out by
//! `atomos_boot_disk::uki::open`, the writer every image's UKI is laid out
//! with, and read by `atomos_image::boot_entries`, the one model of the
//! menu. The one maker of the UKIs the tests of an ESP lay on it (roadmap
//! M9.84): a file with no `.osrel` is no entry, as it is none for
//! systemd-boot.

use atomos_boot_disk::uki::{self, Payload, Profile, Section};

/// The `.osrel` of a UKI of atomos's that says `version`: atomos's name,
/// its ID -- the sort key systemd-boot ranks by -- and the version, as
/// every image's `os-release` says them.
#[must_use]
pub fn release_of(version: &str) -> String {
    format!("PRETTY_NAME=\"atomos\"\nNAME=atomos\nID=atomos\nIMAGE_VERSION={version}\n")
}

/// A UKI of atomos's that says `version` in its `.osrel`
/// ([`release_of`]), and `said` on its command line.
#[must_use]
pub fn of_version(version: &str, said: &str) -> Vec<u8> {
    with_release(&release_of(version), said)
}

/// A UKI whose `.osrel` says `release`, whatever it says, and whose command
/// line is `said`.
#[must_use]
pub fn with_release(release: &str, said: &str) -> Vec<u8> {
    profiled(release, said, &[])
}

/// A UKI as [`with_release`] makes one, with `profiles` after its base:
/// each a `.profile` saying the first of the pair and an `.osrel` saying
/// the second, where it says one.
#[must_use]
pub fn profiled(release: &str, said: &str, profiles: &[(&str, Option<&str>)]) -> Vec<u8> {
    let sections: Vec<Vec<Payload<'_>>> = profiles
        .iter()
        .map(|(_, release)| {
            release
                .iter()
                .map(|release| Payload {
                    section: Section::OsRelease,
                    data: release.as_bytes(),
                })
                .collect()
        })
        .collect();
    let profiles: Vec<Profile<'_>> = profiles
        .iter()
        .zip(&sections)
        .map(|((metadata, _), sections)| Profile {
            metadata: metadata.as_bytes(),
            sections,
        })
        .collect();
    laid(release, &[], (Section::Cmdline, said.as_bytes()), &profiles)
}

/// A UKI whose `.osrel` says `release`, `payloads` after it in their
/// order, and last the section `last` saying `said` -- the one the writer
/// leaves open, as an image's command line is: what a test of a UKI's
/// other sections lays.
#[must_use]
pub fn sectioned(
    release: &str,
    payloads: &[Payload<'_>],
    (last, said): (Section, &[u8]),
) -> Vec<u8> {
    laid(release, payloads, (last, said), &[])
}

/// The one way the UKIs here are laid out: [`stub`], an `.osrel` saying
/// `release`, `payloads`, `last` saying `said`, and `profiles`.
///
/// # Panics
///
/// Where the writer refuses it, which it does for nothing a test gives.
fn laid(
    release: &str,
    payloads: &[Payload<'_>],
    (last, said): (Section, &[u8]),
    profiles: &[Profile<'_>],
) -> Vec<u8> {
    let payloads: Vec<Payload<'_>> = std::iter::once(Payload {
        section: Section::OsRelease,
        data: release.as_bytes(),
    })
    .chain(payloads.iter().map(|payload| Payload {
        section: payload.section,
        data: payload.data,
    }))
    .collect();
    let (mut image, open) = uki::open(&stub(), &payloads, last, profiles)
        .expect("a stub with room for a test's sections");
    image.extend_from_slice(said);
    open.close(image).expect("the image closed")
}

/// A stub of systemd's at its least, for x86-64 (`IMAGE_FILE_MACHINE_AMD64`,
/// which systemd-boot holds an image to), its headers of a kibibyte with
/// room for the sections a test adds.
#[must_use]
pub fn stub() -> Vec<u8> {
    let mut stub = vec![0u8; 1024];
    stub[0..2].copy_from_slice(b"MZ");
    stub[0x3C..0x40].copy_from_slice(&128u32.to_le_bytes());
    stub[128..132].copy_from_slice(b"PE\0\0");
    stub[132..134].copy_from_slice(&0x8664u16.to_le_bytes());
    stub[148..150].copy_from_slice(&240u16.to_le_bytes());
    stub[152..154].copy_from_slice(&0x20Bu16.to_le_bytes());
    stub[184..188].copy_from_slice(&4096u32.to_le_bytes());
    stub[188..192].copy_from_slice(&512u32.to_le_bytes());
    stub[212..216].copy_from_slice(&1024u32.to_le_bytes());
    stub
}

/// What the command line of `image`, a UKI [`of_version`] or one like it
/// made, says: how a test tells which of its copies a reader chose.
///
/// # Panics
///
/// Where `image` carries no command line of text.
#[must_use]
pub fn said(image: &[u8]) -> String {
    let line = uki::carried(image, Section::Cmdline).expect("a command line");
    String::from_utf8(line.to_vec()).expect("a command line of text")
}

#[cfg(test)]
mod tests {
    use atomos_boot_disk::uki::{self, Payload, Section};
    use atomos_image::boot_entries;

    use super::{of_version, profiled, release_of, said, sectioned};

    /// Verifies: REQ-BOOT-216. Technique: partition. Oracle: relation.
    #[test]
    fn a_test_s_uki_is_an_entry_of_its_version_that_says_what_it_was_made_to() {
        // roadmap M9.84 -- the UKIs an ESP's tests lay are
        // entries systemd-boot makes of them, by their `.osrel`. Technique:
        // round trip through the one model of the menu. Oracle: what the
        // maker was given.
        let image = of_version("20261209t0130z", "the build's");
        assert_eq!(said(&image), "the build's");
        // Other sections after the `.osrel`, and another last.
        let claims = Payload {
            section: Section::Claims,
            data: b"claimed",
        };
        let other = sectioned(
            &release_of("20261209t0131z"),
            &[claims],
            (Section::Initrd, b"held"),
        );
        assert_eq!(
            uki::carried(&other, Section::Claims).ok(),
            Some(&b"claimed"[..])
        );
        assert_eq!(
            uki::carried(&other, Section::Initrd).ok(),
            Some(&b"held"[..])
        );
        let entries = boot_entries::of_uki("atomos_20261209t0131z.efi", &other);
        assert_eq!(entries[0].version.as_deref(), Some("20261209t0131z"));
        let entries = boot_entries::of_uki("atomos_20261209t0130z.efi", &image);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].version.as_deref(), Some("20261209t0130z"));
        assert_eq!(entries[0].sort_key.as_deref(), Some("atomos"));
        assert_eq!(entries[0].title.as_deref(), Some("atomos"));
        // And two profiles after the base, as every image's UKI carries the
        // system's and atomos Setup's, each saying its ID, Setup its title.
        let image = profiled(
            &release_of("20261209t0130z"),
            "both",
            &[
                ("ID=system\n", None),
                ("ID=setup\nTITLE=atomos Setup\n", None),
            ],
        );
        let titles: Vec<_> = boot_entries::of_uki("atomos_1.efi", &image)
            .into_iter()
            .map(|entry| entry.title)
            .collect();
        assert_eq!(
            titles,
            [
                Some("atomos".to_owned()),
                Some("atomos (atomos Setup)".to_owned())
            ]
        );
    }
}
