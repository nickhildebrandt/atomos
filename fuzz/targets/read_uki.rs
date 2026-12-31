// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-IMAGE-377, REQ-IMAGE-378. Technique: property. Oracle: invariant.
//!
//! A unified kernel image as atomos reads it, from its first byte (C-FUZZ-2,
//! the outermost reader fed raw): `atomos installer` reads the command line
//! of the UKI it is handed by `atomos_boot_disk::uki::carried` before anything
//! else of it -- after its signature where the project's db certificate is
//! there to check one, first where it is not -- and the updater the command
//! line and the `.osrel` of an update's UKI once the signed manifest's
//! SHA-256 holds; `atomos test` reads the sections of an image it is handed
//! by it, then lays the image out again on the stub it gives back
//! (`stub_of`) by the writer (`open`). Every section a UKI may carry, as the
//! first two profiles the table says it carries see it, how many it
//! carries, and the stub given back laid out again with what the image
//! holds: its base's sections, the initramfs last, and each of those
//! profiles with its own.
//!
//! Whatever the bytes say -- a file cut at a section's bound, a section table
//! that overlaps the headers or the sections' data, sections whose sizes run
//! past the file, a stub whose alignment or headers ask for gigabytes --
//! each reading ends in an answer or in an error, never in a panic or an
//! allocation the file asked for. A section read is, by its place in the
//! input, the bytes the file stores of the section systemd 257's stub takes
//! for the profile: the first of its name among the profile's own, else
//! among the base's, no longer than it is loaded -- the same for profile
//! nought as `carried` reads it; a profile past the last one is refused;
//! and the stub laid out again carries every section it was given, byte for
//! byte, as each profile sees it, and gives back a stub that lays out the
//! same bytes again. The optional header's `CheckSum` is read as a number,
//! never checked; the writer reckons it of what it lays out.
//!
//! Its seeds are a UKI laid out by atomos's writer on the tests' own stub of
//! systemd 257, with a build's sections and its two profiles, the system's
//! and atomos Setup's, their payloads stand-ins of a few bytes; that UKI cut
//! where each section's data begins and inside its section table; the same
//! UKI with its initramfs a byte past the file, its command line loaded
//! larger than the file stores it, its `.osrel`'s data over the section
//! table, its command line over the kernel's bytes, its headers a byte
//! longer than its stub, a file alignment of 2 GiB, Setup's command line
//! entered where the base's lies, a section of the stub's name after the
//! UKI's own, the stub's `.sbat` said to hold nothing in the file, a section
//! alignment of 2 GiB and of 512 MiB, and four data directories, no
//! certificate table among them; and the UKI laid out the same on Debian's
//! own stub, byte for byte the stub `stub_of` gives back, the one seed that
//! carries a file of others, whose package, digest, licence and source are
//! its row of `fuzz/provenance.tsv` (`atomos-image`'s tests,
//! `ATOMOS_BLESS=1`).
//!
//! Checksums: the Authenticode signature `atomos installer` holds a UKI to
//! where the project's db certificate is there, and the SHA-256 the signed
//! manifest names for an update's UKI, each held before a section of it is
//! read; the reader behind it called directly, `carried`.

use atomos_boot_disk::pe;
use atomos_boot_disk::uki::{self, Error, Payload, Profile, Section};

/// The profiles a run reads and lays out again: a build's image carries
/// two, and every one past them is read as they are.
const PROFILES: usize = 2;

/// The sections of a section table as systemd 257's stub groups them
/// (`pe_locate_profile_sections`): the base, every section before the first
/// `.profile`, and each profile, its `.profile` and the sections after it
/// up to the next.
struct Seen<'h, 'a> {
    /// The base's sections.
    base: &'h [pe::Section<'a>],
    /// Each profile's, its `.profile` first.
    profiles: Vec<&'h [pe::Section<'a>]>,
}

impl<'a> Seen<'_, 'a> {
    /// The sections of `headers`, grouped.
    fn of<'h>(headers: &'h pe::Headers<'a>) -> Seen<'h, 'a> {
        let sections = headers.sections.as_slice();
        let starts: Vec<usize> = (0..sections.len())
            .filter(|&index| named(sections[index].name, Section::Profile.word()))
            .collect();
        let ends = starts.iter().skip(1).copied().chain([sections.len()]);
        Seen {
            base: &sections[..starts.first().copied().unwrap_or(sections.len())],
            profiles: starts
                .iter()
                .zip(ends)
                .map(|(&start, end)| &sections[start..end])
                .collect(),
        }
    }

    /// What the file stores of the section named `word` profile `profile`
    /// takes: its own, else the base's.
    fn sees(&self, profile: usize, word: &str) -> Option<&'a [u8]> {
        let own = self.profiles.get(profile).copied().unwrap_or_default();
        first(own, word)
            .or_else(|| first(self.base, word))
            .map(stored)
    }
}

/// Whether the eight bytes of a section table's `name` say `word`.
fn named(name: [u8; 8], word: &str) -> bool {
    let end = name.iter().position(|byte| *byte == 0).unwrap_or(8);
    name[..end] == *word.as_bytes()
}

/// The first of `sections` named `word`.
fn first<'h, 'a>(sections: &'h [pe::Section<'a>], word: &str) -> Option<&'h pe::Section<'a>> {
    sections.iter().find(|section| named(section.name, word))
}

/// What the file stores of `section`: as much of its loaded size as it
/// holds.
fn stored<'a>(section: &pe::Section<'a>) -> &'a [u8] {
    &section.data[..section.data.len().min(section.virtual_size as usize)]
}

/// Whether `read` and `wanted` are the same bytes at the same place, or both
/// none.
fn same(read: Option<&[u8]>, wanted: Option<&[u8]>) -> bool {
    match (read, wanted) {
        (Some(read), Some(wanted)) => read.as_ptr_range() == wanted.as_ptr_range(),
        (read, wanted) => read.is_none() && wanted.is_none(),
    }
}

/// What `data` carries in `section` for `profile`, none where it carries
/// none: an image whose table reads is refused for nothing else.
fn read(data: &[u8], section: Section, profile: usize) -> Option<&[u8]> {
    let profile = u32::try_from(profile).expect("one of the first few");
    match uki::carried_in(data, section, profile) {
        Ok(bytes) => Some(bytes),
        Err(Error::Missing(word)) => {
            assert_eq!(word, section.word());
            None
        }
        Err(other) => panic!("{} of a table that reads: {other}", section.word()),
    }
}

/// `stub` laid out with `base`, `initrd` after it and `profiles` last: the
/// one way the writer makes a UKI.
fn laid(
    stub: &[u8],
    base: &[Payload<'_>],
    initrd: &[u8],
    profiles: &[Profile<'_>],
) -> Result<Vec<u8>, Error> {
    let (mut image, open) = uki::open(stub, base, Section::Initrd, profiles)?;
    image.extend_from_slice(initrd);
    open.close(image)
}

/// Of `sections`, the first of each name a UKI's writer is given, `.profile`
/// and `left_out` aside.
fn payloads<'a>(sections: &[pe::Section<'a>], left_out: Section) -> Vec<Payload<'a>> {
    Section::ALL
        .into_iter()
        .filter(|section| ![Section::Profile, left_out].contains(section))
        .filter_map(|section| {
            first(sections, section.word()).map(|found| Payload {
                section,
                data: stored(found),
            })
        })
        .collect()
}

/// What `payloads` give `section`, where they give it.
fn given<'a>(payloads: &[Payload<'a>], section: Section) -> Option<&'a [u8]> {
    payloads
        .iter()
        .find(|payload| payload.section == section)
        .map(|payload| payload.data)
}

/// The image `data` is, whose table `seen` groups, laid out again on the
/// stub it gives back with what it holds, and held to carry it.
fn laid_again(data: &[u8], seen: &Seen<'_, '_>) {
    let stub = match uki::stub_of(data) {
        Ok(stub) => stub,
        Err(error) => {
            let _ = error.to_string();
            return;
        }
    };
    let base = payloads(seen.base, Section::Initrd);
    let initrd = first(seen.base, Section::Initrd.word())
        .map(stored)
        .unwrap_or_default();
    let own: Vec<(&[u8], Vec<Payload<'_>>)> = seen
        .profiles
        .iter()
        .take(PROFILES)
        .map(|sections| {
            (
                stored(&sections[0]),
                payloads(&sections[1..], Section::Profile),
            )
        })
        .collect();
    let profiles: Vec<Profile<'_>> = own
        .iter()
        .map(|(metadata, sections)| Profile { metadata, sections })
        .collect();
    let image = match laid(&stub, &base, initrd, &profiles) {
        Ok(image) => image,
        Err(error) => {
            let _ = error.to_string();
            return;
        }
    };
    let in_base = |section: Section| {
        if section == Section::Initrd {
            Some(initrd)
        } else {
            given(&base, section)
        }
    };
    let count = u32::try_from(profiles.len()).expect("at most two");
    assert_eq!(uki::profiles(&image).expect("laid out"), count.max(1));
    for profile in 0..profiles.len().max(1) {
        for section in Section::ALL {
            let wanted = match (own.get(profile), section) {
                (Some((metadata, _)), Section::Profile) => Some(*metadata),
                (None, Section::Profile) => None,
                (Some((_, sections)), _) => given(sections, section).or_else(|| in_base(section)),
                (None, _) => in_base(section),
            };
            assert_eq!(
                read(&image, section, profile),
                wanted,
                "{} of profile {profile}",
                section.word()
            );
        }
    }
    // The stub it gives back lays out the same bytes again.
    let again = uki::stub_of(&image).expect("a UKI the writer made");
    assert!(
        laid(&again, &base, initrd, &profiles).expect("laid out once") == image,
        "laid out again on its own stub, other bytes"
    );
}

/// One run: the input read as a UKI, and laid out again on its stub.
fn exercise(data: &[u8]) {
    let headers = match pe::read(data) {
        Ok(headers) => headers,
        Err(error) => {
            for section in Section::ALL {
                assert!(matches!(
                    uki::carried(data, section),
                    Err(Error::Unreadable(_))
                ));
            }
            assert!(uki::profiles(data).is_err());
            let _ = uki::stub_of(data);
            let _ = error.to_string();
            return;
        }
    };
    let seen = Seen::of(&headers);
    let carried = uki::profiles(data).expect("its table reads");
    assert_eq!(
        usize::try_from(carried).expect("a count of sections"),
        seen.profiles.len().max(1)
    );
    for section in Section::ALL {
        let word = section.word();
        let read_first = uki::carried(data, section).ok();
        assert!(same(read_first, seen.sees(0, word)), "{word}");
        for profile in 0..seen.profiles.len().clamp(1, PROFILES) {
            assert!(
                same(read(data, section, profile), seen.sees(profile, word)),
                "{word} of profile {profile}"
            );
        }
    }
    assert!(matches!(
        uki::carried_in(data, Section::Cmdline, carried),
        Err(Error::NoProfile { asked, carried: said }) if asked == carried && said == carried
    ));
    laid_again(data, &seen);
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
