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
    laid(
        &stub(),
        release,
        &[],
        (Section::Cmdline, said.as_bytes()),
        &profiles,
    )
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
    laid(&stub(), release, payloads, (last, said), &[])
}

/// A UKI on [`systemd_stub`] that says `version` in its `.osrel`
/// ([`release_of`]), names `pcrpkey` as the PCR policy key's public half
/// (`.pcrpkey`), and says `said` on its command line: one a db key signs,
/// and whose signed PCR policy is worked out as systemd 257's stub measures
/// it -- what a signer is handed to sign.
#[must_use]
pub fn on_systemd_stub(version: &str, pcrpkey: &[u8], said: &str) -> Vec<u8> {
    let named = Payload {
        section: Section::PcrPublicKey,
        data: pcrpkey,
    };
    laid(
        &systemd_stub(),
        &release_of(version),
        &[named],
        (Section::Cmdline, said.as_bytes()),
        &[],
    )
}

/// A UKI as [`on_systemd_stub`] makes one, its last section the initramfs
/// `initrd` in place of a command line: one whose `ready` phase's PCR
/// policy a signer is handed to sign, `initrd` ending with the archive of
/// that phase's key (`atomos_image::pcr::laid`), or not.
#[must_use]
pub fn with_initrd_on_systemd_stub(version: &str, pcrpkey: &[u8], initrd: &[u8]) -> Vec<u8> {
    let named = Payload {
        section: Section::PcrPublicKey,
        data: pcrpkey,
    };
    laid(
        &systemd_stub(),
        &release_of(version),
        &[named],
        (Section::Initrd, initrd),
        &[],
    )
}

/// The one way the UKIs here are laid out: `stub`, an `.osrel` saying
/// `release`, `payloads`, `last` saying `said`, and `profiles`.
///
/// # Panics
///
/// Where the writer refuses it, which it does for nothing a test gives.
fn laid(
    stub: &[u8],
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
    let (mut image, open) =
        uki::open(stub, &payloads, last, profiles).expect("a stub with room for a test's sections");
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

/// A stub of systemd 257's as Debian 13 ships one, at its least: a PE32+
/// file for x86-64 with one section, `.sdmagic`, naming systemd-stub 257 as
/// Debian's does -- the one stub the signed PCR policy is worked out for
/// (decision 0065) --, every data directory, the certificate table's among
/// them, which a signature hangs from (Q-405), and its headers ending where
/// Debian's stub's do, at 0x600: room for the section headers of every
/// image's UKI, its profiles' among them.
#[must_use]
pub fn systemd_stub() -> Vec<u8> {
    stub_naming(b"#### LoaderInfo: systemd-stub 257.13-1~deb13u1 ####")
}

/// [`systemd_stub`], its `.sdmagic` holding `magic`: a stub of another
/// release.
///
/// # Panics
///
/// Where `magic` is longer than the half kibibyte its section has.
#[must_use]
pub fn stub_naming(magic: &[u8]) -> Vec<u8> {
    let mut pe = vec![0u8; 0x800];
    pe[..2].copy_from_slice(b"MZ");
    pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    // Machine x86-64, one section, optional header size, characteristics.
    pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
    pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
    pe[0x94..0x96].copy_from_slice(&240u16.to_le_bytes());
    pe[0x96..0x98].copy_from_slice(&0x0002u16.to_le_bytes());
    // Optional header: PE32+ magic, then the alignments and sizes the
    // assembler reads.
    pe[0x98..0x9a].copy_from_slice(&0x20bu16.to_le_bytes());
    pe[0x98 + 8..0x98 + 12].copy_from_slice(&0x200u32.to_le_bytes()); // initialised data
    pe[0x98 + 32..0x98 + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // section alignment
    pe[0x98 + 36..0x98 + 40].copy_from_slice(&0x200u32.to_le_bytes()); // file alignment
    pe[0x98 + 56..0x98 + 60].copy_from_slice(&0x2000u32.to_le_bytes()); // size of image
    pe[0x98 + 60..0x98 + 64].copy_from_slice(&0x600u32.to_le_bytes()); // size of headers
    // Every data directory, the certificate table among them.
    pe[0x98 + 108..0x98 + 112].copy_from_slice(&16u32.to_le_bytes());
    // The one section: its name, its size loaded, where it is loaded, what
    // the file holds of it and where.
    let entry = 0x98 + 240;
    pe[entry..entry + 8].copy_from_slice(b".sdmagic");
    let loaded = u32::try_from(magic.len()).expect("short");
    pe[entry + 8..entry + 12].copy_from_slice(&loaded.to_le_bytes());
    pe[entry + 12..entry + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    pe[entry + 16..entry + 20].copy_from_slice(&0x200u32.to_le_bytes());
    pe[entry + 20..entry + 24].copy_from_slice(&0x600u32.to_le_bytes());
    pe[0x600..0x600 + magic.len()].copy_from_slice(magic);
    pe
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

    use super::{
        of_version, on_systemd_stub, profiled, release_of, said, sectioned,
        with_initrd_on_systemd_stub,
    };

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

    /// Verifies: REQ-BUILD-785. Technique: example. Oracle: specification
    /// (decision 0065: a signed PCR policy is worked out for systemd 257's
    /// stub alone; Q-405: a signature hangs from the certificate table).
    /// A UKI on systemd's stub names the key it was given, says what it was
    /// made to, is measured as systemd 257's stub measures it, and is one a
    /// signature can be laid in.
    #[test]
    fn a_uki_on_systemd_s_stub_names_its_key_and_is_measured_and_signed_as_257_s() {
        let image = on_systemd_stub("20261231t1700z", b"a key", "the build's");
        assert_eq!(
            uki::carried(&image, Section::PcrPublicKey).ok(),
            Some(&b"a key"[..])
        );
        assert_eq!(said(&image), "the build's");
        assert_eq!(
            atomos_image::pcr::stub_release(&image).ok().flatten(),
            Some(257)
        );
        atomos_image::pcr::measured(&image, atomos_image::pcr::SYSTEM_PROFILE)
            .expect("measured as systemd 257's stub measures it");
        atomos_image::authenticode::unsigned(image).expect("one a signature can be laid in");
    }

    /// Verifies: REQ-BUILD-785. Technique: example. Oracle: specification
    /// (decision 0065: the `ready` phase's key is the public half the
    /// initramfs ends with). A UKI on systemd's stub whose last section is
    /// the initramfs it was given names the key it was given, carries that
    /// initramfs whole, and is measured as systemd 257's stub measures it.
    #[test]
    fn a_uki_whose_last_section_is_its_initramfs_carries_it_whole() {
        let image = with_initrd_on_systemd_stub("20261231t1700z", b"a key", b"an initramfs");
        assert_eq!(
            uki::carried(&image, Section::PcrPublicKey).ok(),
            Some(&b"a key"[..])
        );
        assert_eq!(
            uki::carried(&image, Section::Initrd).ok(),
            Some(&b"an initramfs"[..])
        );
        atomos_image::pcr::measured(&image, atomos_image::pcr::SYSTEM_PROFILE)
            .expect("measured as systemd 257's stub measures it");
    }
}
