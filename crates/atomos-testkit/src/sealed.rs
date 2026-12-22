// SPDX-License-Identifier: Apache-2.0

//! A sealed journal file changed where only its seal notices (Q-439): the
//! breaker the oracle and the booted machine's test both use -- and
//! `journalctl` asked as the oracle of atomos's own verifier
//! (`atomos_vault::sealing`, decision 0095): its commands, and what its
//! answers say of a file ([`said`]). journalctl is never run by the
//! product; a test asks it, on the host or on a booted machine.
//!
//! A byte of an entry's text changed is caught by the file's own hash of
//! that text as surely as by its seal, so a verification that fails it
//! proves nothing about the seal. The lowest bit of an entry's wall-clock
//! time is covered by the seal alone: `journalctl` still reads the entry,
//! a microsecond off, and `journalctl --verify` with the key fails the file
//! at the tag that seals it, saying `Tag failed verification`. The entry is
//! the file's second, so that neither its head nor its tail -- each also
//! named in the file's header -- is the one changed.

/// The verification key `journalctl --setup-keys` printed for the
/// journals journald sealed for the tests (`data/journal/make-fixtures.sh`,
/// systemd 257.13): a test's own, which seals nothing else.
pub const VERIFICATION_KEY: &str = include_str!("../data/journal/verification-key");

/// A file journald put away, several epochs sealed to its last entry, one
/// field compressed.
pub const ARCHIVED: &[u8] = include_bytes!("../data/journal/archived.journal");

/// The file journald wrote after it until it stopped: its header says
/// `OFFLINE`.
pub const ACTIVE: &[u8] = include_bytes!("../data/journal/active.journal");

/// A file put away by a journald started again in the same `/run`: nobody
/// changed it, and its first tag fails all the same -- systemd 257 seals
/// the header's `seqnum_id`, then overwrites it at the first entry with the
/// one journald kept.
pub const RESTARTED: &[u8] = include_bytes!("../data/journal/restarted.journal");

/// A file put away as [`ARCHIVED`] is, by a journald told to write
/// offsets of 64 bits: entries and entry arrays as systemd wrote them
/// before version 252, not compact.
pub const WIDE: &[u8] = include_bytes!("../data/journal/wide.journal");

/// A file put away by a journald that did not seal.
pub const UNSEALED: &[u8] = include_bytes!("../data/journal/unsealed.journal");

/// A file journald put away holding what the unit that presents the
/// sealing key says (decision 0255), as journald records it under the
/// unit's name: a line, the start of sealing, the same words said by a
/// process outside the unit, a line, the end of sealing
/// (`data/journal/make-marked-fixture.sh`, systemd 257.13).
pub const MARKED: &[u8] = include_bytes!("../data/journal/marked.journal");

/// The verification key `journalctl --setup-keys` printed for [`MARKED`]: a
/// pair of its own, which seals nothing else.
pub const MARKED_KEY: &str = include_str!("../data/journal/marked-key");

/// journald's sealing key file after the sealed files' run: its header and
/// the FSPRG state of the last epoch it reached.
pub const SEALING_KEY_FILE: &[u8] = include_bytes!("../data/journal/fss");

/// What `journalctl --verify` says where a tag -- the seal -- does not
/// hold.
pub const TAG_FAILED: &str = "Tag failed verification";

/// A script for `sh` that flips the lowest bit of the wall-clock time of the
/// second entry of the journal file `file`, read from its first entry
/// array (`journal-def.h`: the array's offset at 176 of the header; the
/// array's items after its 24 bytes of object header and next offset, of
/// four bytes each where the header's incompatible flags say `COMPACT`,
/// eight otherwise; an entry's wall-clock time 24 bytes into it), and
/// prints the time it now says, in microseconds -- with `od` and `dd`
/// alone, which every image carries.
#[must_use]
pub fn realtime_flipped(file: &str) -> String {
    format!(
        "file='{file}'; \
         field() {{ od -An -tu\"$2\" -j \"$1\" -N \"$2\" \"$file\" | tr -d ' '; }}; \
         array=$(field 176 8) && flags=$(field 12 4) || exit 1; \
         if [ $((flags & 16)) -ne 0 ]; then entry=$(field $((array + 28)) 4); \
         else entry=$(field $((array + 32)) 8); fi; \
         at=$((entry + 24)); was=$(field \"$at\" 1); \
         printf \"\\\\$(printf %o $((was ^ 1)))\" | dd of=\"$file\" bs=1 seek=\"$at\" \
         conv=notrunc 2>/dev/null && field \"$at\" 8"
    )
}

/// `key`, a verification key as `journalctl --setup-keys` prints it, with
/// another seed and the same epochs: a key of another pair, which verifies
/// nothing the first sealed.
///
/// # Panics
///
/// Where `key` has no `/` between its seed and its epochs.
#[must_use]
pub fn another_key(key: &str) -> String {
    let (seed, epochs) = key.split_once('/').expect("a seed and its epochs");
    let other = if seed.starts_with("000000") {
        "ffffff-ffffff-ffffff-ffffff"
    } else {
        "000000-000000-000000-000001"
    };
    format!("{other}/{epochs}")
}

/// The sealed file `bytes`, put away, cut back to what journald would have
/// put away before its first entry: every count, offset and time of an
/// entry in its header nought, its hash tables emptied -- the seal covers
/// neither -- and its first tag its last object, which still holds. What
/// follows that tag is left in the file, where nothing reaches it.
///
/// # Panics
///
/// Where `bytes` are no sealed journal file with a tag.
#[must_use]
pub fn put_away_empty(bytes: &[u8]) -> Vec<u8> {
    let number = |bytes: &[u8], at: usize| {
        let mut field = [0u8; 8];
        field.copy_from_slice(&bytes[at..at + 8]);
        u64::from_le_bytes(field)
    };
    let index = |value: u64| usize::try_from(value).expect("an offset in memory");
    let mut emptied = bytes.to_vec();
    let mut first_tag = index(number(bytes, 88));
    let mut objects = 1u64;
    while bytes[first_tag] != 7 {
        first_tag += index((number(bytes, first_tag + 8) + 7) & !7);
        objects += 1;
    }
    // The tail entry's boot ID; the tail object, the counts, the sequence
    // numbers, the main entry array and the times; the later formats'
    // counts, the tail entry array and the tail entry.
    emptied[56..72].fill(0);
    for at in (136..240).step_by(8).chain([256, 264]) {
        emptied[at..at + 8].fill(0);
    }
    for (offset, size) in [(104, 112), (120, 128)] {
        let start = index(number(bytes, offset));
        emptied[start..start + index(number(bytes, size))].fill(0);
    }
    emptied[136..144].copy_from_slice(&(first_tag as u64).to_le_bytes());
    emptied[144..152].copy_from_slice(&objects.to_le_bytes());
    emptied[224..232].copy_from_slice(&1u64.to_le_bytes());
    emptied
}

/// The sealed file `bytes` as journald leaves it where it could not write
/// its last seals: the tags at its end cut away -- its tail object the last
/// object before them, its counts of objects and tags less theirs -- so
/// that the entries after the tag before them are sealed by none. What
/// journald leaves where `journal_file_write_final_tag` fails, in a file it
/// puts away, and what every file it still writes looks like between two
/// epochs.
///
/// # Panics
///
/// Where `bytes` are no journal file whose last object is a tag.
#[must_use]
pub fn final_seal_cut(bytes: &[u8]) -> Vec<u8> {
    let number = |at: usize| {
        let mut field = [0u8; 8];
        field.copy_from_slice(&bytes[at..at + 8]);
        u64::from_le_bytes(field)
    };
    let index = |value: u64| usize::try_from(value).expect("an offset in memory");
    let tail = index(number(136));
    let mut objects = Vec::new();
    let mut at = index(number(88));
    while at <= tail {
        objects.push(at);
        at += index((number(at + 8) + 7) & !7);
    }
    let kept = objects
        .iter()
        .rposition(|offset| bytes[*offset] != 7)
        .expect("an object before the last tags");
    let cut = objects.len() - 1 - kept;
    assert!(cut > 0, "the file does not end in a tag");
    let new_tail = objects[kept];
    let end = new_tail + index((number(new_tail + 8) + 7) & !7);
    let mut out = bytes.to_vec();
    out[end..at].fill(0);
    out[136..144].copy_from_slice(&(new_tail as u64).to_le_bytes());
    for field in [144, 224] {
        let less = number(field) - cut as u64;
        out[field..field + 8].copy_from_slice(&less.to_le_bytes());
    }
    out
}

/// A journal file's tags written again, each over what the file holds now,
/// under the key of a verification key's seed, as journald would have
/// written them (`journal-authenticate.c`): a change behind the seal, sealed
/// again, so that a verifier's checks behind the seal are reached by a file
/// whose every seal holds -- and are held to journalctl's on the same file.
///
/// This reading of what a tag covers is the tests' own, apart from the
/// verifier's (`atomos_vault::sealing`), so that a mistake in one is not
/// the other's too: the first tag covers the header's fields journald never
/// changes as it writes, `0..16`, `24..56`, `72..96` and `104..136`; every
/// tag the objects since the tag before it and itself, each by its object
/// header and the fields journald never changes once it wrote them -- a data
/// object's hash and payload, a field object's hash and payload, all of an
/// entry after its header, a tag's sequence number and epoch.
pub struct Resealer {
    /// The seed.
    seed: atomos_cryptography::secret::Bytes,
    /// The master key it gives.
    master: atomos_cryptography::fsprg::MasterKey,
    /// Each epoch's key, once sought: the files a test reseals share their
    /// epochs.
    keys: std::sync::Mutex<std::collections::HashMap<u64, atomos_cryptography::secret::Bytes>>,
}

impl std::fmt::Debug for Resealer {
    /// Nothing of the seed.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Resealer { .. }")
    }
}

/// How many tags a file is resealed with at the most: a seek apiece, and a
/// fuzzed file may claim any number.
const RESEALED_TAGS: usize = 256;

impl Resealer {
    /// The resealer of `key`, a verification key as `journalctl
    /// --setup-keys` prints it: none where its seed is not four groups of
    /// six hexadecimal digits.
    #[must_use]
    pub fn new(key: &str) -> Option<Self> {
        let (seed, _) = key.trim().split_once('/')?;
        let digits: Vec<u8> = seed.bytes().filter(|byte| *byte != b'-').collect();
        if digits.len() != 2 * atomos_cryptography::fsprg::SEED {
            return None;
        }
        let seed: Option<Vec<u8>> = digits
            .chunks(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
            .collect();
        let seed = atomos_cryptography::secret::bytes(&seed?);
        let master = atomos_cryptography::fsprg::MasterKey::generated(
            &seed,
            atomos_cryptography::fsprg::SECURITY,
        )
        .ok()?;
        Some(Self {
            seed,
            master,
            keys: std::sync::Mutex::default(),
        })
    }

    /// The MAC of `sealed` under the key of `epoch`.
    fn mac(&self, epoch: u64, sealed: &[u8]) -> Option<Vec<u8>> {
        let mut keys = self.keys.lock().ok()?;
        let key = match keys.entry(epoch) {
            std::collections::hash_map::Entry::Occupied(known) => known.into_mut(),
            std::collections::hash_map::Entry::Vacant(unknown) => {
                unknown.insert(self.master.seek(epoch, &self.seed).ok()?.key(32, 0).ok()?)
            }
        };
        atomos_cryptography::mac::Key::of(key, &atomos_cryptography::policy::JOURNAL_SEAL)
            .ok()?
            .sign(sealed)
            .ok()
    }

    /// `bytes` with every tag's MAC written again over what the file holds
    /// now: none where the file cannot be walked from its header to its
    /// tail object, or holds more than `RESEALED_TAGS` (256) tags.
    #[must_use]
    pub fn resealed(&self, bytes: &[u8]) -> Option<Vec<u8>> {
        let number = |at: usize, length: usize| -> Option<u64> {
            let mut field = [0u8; 8];
            field[..length].copy_from_slice(bytes.get(at..at.checked_add(length)?)?);
            Some(u64::from_le_bytes(field))
        };
        let index = |value: u64| usize::try_from(value).ok();
        let payload = if number(12, 4)? & 16 == 0 { 64 } else { 72 };
        let tail = index(number(136, 8)?)?;
        let mut at = index(number(88, 8)?)?;
        let mut sealed: Vec<u8> = [0..16, 24..56, 72..96, 104..136]
            .into_iter()
            .flat_map(|range| bytes.get(range).unwrap_or_default().iter().copied())
            .collect();
        let mut macs = Vec::new();
        while at <= tail && at != 0 {
            let size = index(number(at.checked_add(8)?, 8)?)?;
            if size < 16 {
                return None;
            }
            let object = bytes.get(at..at.checked_add(size)?)?;
            // A data or field object shorter than the 24 bytes its seal
            // covers before its payload is no object to seal: none, as for
            // any other that does not walk (the router VM's fuzzer,
            // 2026-12-16: twelve such files, every one a panic here).
            let covered = match object[0] {
                1 => [object.get(..24)?, object.get(payload..)?].concat(),
                2 => [object.get(..24)?, object.get(40..)?].concat(),
                3 => object.to_vec(),
                7 => object.get(..32)?.to_vec(),
                _ => object.get(..16)?.to_vec(),
            };
            sealed.extend(covered);
            if object[0] == 7 {
                if macs.len() == RESEALED_TAGS {
                    return None;
                }
                macs.push((at + 32, self.mac(number(at + 24, 8)?, &sealed)?));
                sealed.clear();
            }
            at = at.checked_add(size.checked_add(7)? & !7)?;
        }
        let mut out = bytes.to_vec();
        for (at, mac) in macs {
            out.get_mut(at..at + mac.len())?.copy_from_slice(&mac);
        }
        Some(out)
    }
}

/// The program the oracle is, by its path: never one a `PATH` finds.
pub const JOURNALCTL: &str = "/usr/bin/journalctl";

/// The environment it is asked in, and nothing else: the C locale, whose
/// words [`said`] reads, and times in UTC.
pub const ENVIRONMENT: [(&str, &str); 2] = [("LC_ALL", "C"), ("TZ", "UTC")];

/// `journalctl --verify` of `files` with the verification key `key`, as
/// `journalctl --setup-keys` printed it: its words.
#[must_use]
pub fn verification(key: &str, files: &[&str]) -> Vec<String> {
    let mut words = vec![
        JOURNALCTL.to_owned(),
        "--verify".to_owned(),
        format!("--verify-key={key}"),
    ];
    words.extend(files.iter().map(|file| format!("--file={file}")));
    words
}

/// `journalctl --header` of `file`: its words.
#[must_use]
pub fn header(file: &str) -> Vec<String> {
    vec![
        JOURNALCTL.to_owned(),
        "--header".to_owned(),
        format!("--file={file}"),
    ]
}

/// Whether a header `journalctl --header` printed names
/// `SEALED_CONTINUOUS` among its compatible flags.
#[must_use]
pub fn sealed_continuously(header: &str) -> bool {
    header.lines().any(|line| {
        line.strip_prefix("Compatible flags:").is_some_and(|flags| {
            flags
                .split_whitespace()
                .any(|flag| flag == "SEALED_CONTINUOUS")
        })
    })
}

/// The state a header says: `ARCHIVED`, `ONLINE`, `OFFLINE`.
#[must_use]
pub fn state(header: &str) -> Option<&str> {
    header
        .lines()
        .find_map(|line| line.strip_prefix("State:").map(str::trim))
}

/// What journalctl's answers about one file say of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Said {
    /// `--header` failed: no journal file it reads.
    Unread,
    /// Its header says a state other than `ARCHIVED`, which it names.
    NotArchived(String),
    /// `--verify` failed it, saying why.
    Failed(String),
    /// `--verify` passed it with nothing to say of a seal: it carries none.
    NotSealed,
    /// `--verify` passed it, with entries after its last seal.
    Unsealed,
    /// `--verify` passed it sealed to its last entry, and its header says
    /// whether it was sealed continuously.
    Sealed {
        /// `SEALED_CONTINUOUS` among its header's flags.
        continuous: bool,
    },
}

/// What journalctl's answers say of `file`: its header's, and whether
/// `--header` succeeded; its verification's -- standard output and error
/// together -- and whether `--verify` succeeded.
#[must_use]
pub fn said(
    file: &str,
    (header, read): (&str, bool),
    (verification, passed): (&str, bool),
) -> Said {
    if !read {
        return Said::Unread;
    }
    match state(header) {
        Some("ARCHIVED") => {}
        other => return Said::NotArchived(other.unwrap_or("none").to_owned()),
    }
    let lines: Vec<&str> = verification.lines().map(str::trim_end).collect();
    let named = |word: &str| {
        lines.iter().position(|line| {
            line.strip_prefix(word)
                .and_then(|rest| rest.strip_prefix(file))
                .is_some_and(|rest| rest.is_empty() || rest.starts_with(" ("))
        })
    };
    let passed_at = named("PASS: ");
    let (Some(at), true) = (passed_at, passed) else {
        let why = lines
            .iter()
            .copied()
            .filter(|line| !line.trim().is_empty())
            .collect::<Vec<_>>()
            .join("; ");
        return Said::Failed(why);
    };
    match lines.get(at + 1).and_then(|next| next.strip_prefix("=> ")) {
        Some(validated)
            if validated.starts_with("Validated from ")
                && validated.ends_with(", final 0 entries not sealed.") =>
        {
            Said::Sealed {
                continuous: sealed_continuously(header),
            }
        }
        Some(_) => Said::Unsealed,
        None => Said::NotSealed,
    }
}

/// What `journalctl --verify` said of one file, read from its words: the
/// verdict of its verification beneath the policy a header's flags and
/// state add.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Heard {
    /// It failed the file: where, and why -- `Tag failed verification` for
    /// a seal -- where it said so: the last offset it named, after any
    /// warning on the way.
    Failed(Option<(u64, String)>),
    /// It passed a file that carries no seal: it says nothing of one.
    Unsealed,
    /// It passed a sealed file, saying what it validated.
    Passed(Validated),
}

/// What `journalctl --verify` says it validated of a sealed file
/// (`journalctl-misc.c`): the second of its first entry and of the last
/// entry a seal covers, as `YYYY-MM-DD HH:MM:SS` in UTC, and whether any
/// time passed after that -- its "final ... entries not sealed".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Validated {
    /// The first entry's second and the last sealed entry's; none where
    /// no entry is sealed yet.
    pub span: Option<(String, String)>,
    /// Whether entries after the last seal span any time.
    pub after: bool,
    /// Whether the file holds an entry at all.
    pub entries: bool,
}

/// How journalctl warns, at offset 0, of a file not sealed continuously --
/// a warning it goes on after.
const OLD_JOURNALD: &str = "This log file was sealed with an old journald version";

/// What `journalctl --verify` said of `file`, its words `verification` --
/// standard output and error together -- and whether it `passed`.
#[must_use]
pub fn heard(file: &str, verification: &str, passed: bool) -> Heard {
    let lines: Vec<&str> = verification.lines().map(str::trim_end).collect();
    let pass = format!("PASS: {file}");
    let Some(at) = lines
        .iter()
        .position(|line| *line == pass)
        .filter(|_| passed)
    else {
        // The first line that names an offset and is no warning: what it
        // failed at, and first why -- the lines after it at the same offset
        // say the same in other words.
        let first = lines.iter().find_map(|line| {
            let (offset, why) = line.split_once(": ")?;
            (offset.len() >= 6
                && offset.bytes().all(|byte| byte.is_ascii_hexdigit())
                && !why.starts_with(OLD_JOURNALD))
            .then(|| Some((u64::from_str_radix(offset, 16).ok()?, why.to_owned())))
            .flatten()
        });
        return Heard::Failed(first);
    };
    let Some(said) = lines.get(at + 1).and_then(|next| next.strip_prefix("=> ")) else {
        return Heard::Unsealed;
    };
    let second = |stamp: &str| {
        let words: Vec<&str> = stamp.split_whitespace().collect();
        words.get(1..3).map(|day_and_time| day_and_time.join(" "))
    };
    let validated = said
        .strip_prefix("Validated from ")
        .and_then(|rest| rest.strip_suffix(" entries not sealed."))
        .and_then(|rest| {
            let (span, after) = rest.rsplit_once(", final ")?;
            let (from, to) = span.split_once(" to ")?;
            Some(Validated {
                span: Some((second(from)?, second(to)?)),
                after: after != "0",
                entries: true,
            })
        });
    Heard::Passed(validated.unwrap_or(Validated {
        span: None,
        after: !said.ends_with("no entries in file."),
        entries: !said.ends_with("no entries in file."),
    }))
}

#[cfg(test)]
mod tests {
    use super::{
        ACTIVE, ARCHIVED, Heard, Resealer, Said, UNSEALED, VERIFICATION_KEY, Validated, WIDE,
        another_key, final_seal_cut, header, heard, realtime_flipped, said, sealed_continuously,
        state, verification,
    };

    #[test]
    fn journald_s_own_seals_come_out_of_the_resealer_as_journald_wrote_them() {
        let resealer = Resealer::new(VERIFICATION_KEY).expect("the fixtures' key");
        assert_eq!(format!("{resealer:?}"), "Resealer { .. }");
        // Each tag's MAC, computed over the ranges read here, is journald's.
        for bytes in [ARCHIVED, WIDE, ACTIVE] {
            assert_eq!(resealer.resealed(bytes).as_deref(), Some(bytes));
        }
        // A change behind the seal is sealed again; the file is otherwise
        // as it was.
        let mut changed = ARCHIVED.to_vec();
        changed[50_000] ^= 1;
        let sealed_again = resealer.resealed(&changed).expect("resealed");
        assert_ne!(sealed_again, ARCHIVED);
        assert_eq!(sealed_again.len(), ARCHIVED.len());
        // Nothing that is no key, and nothing that does not walk.
        for key in ["no key", "00-00/1-1", "zz0000-000000-000000-000000/1-1"] {
            assert!(Resealer::new(key).is_none(), "{key}");
        }
        assert!(resealer.resealed(&ARCHIVED[..100]).is_none());
        let mut short = ARCHIVED.to_vec();
        let header = usize::try_from(u64::from_le_bytes(
            short[88..96].try_into().expect("eight bytes"),
        ))
        .expect("an offset");
        short[header + 8..header + 16].fill(0);
        assert!(resealer.resealed(&short).is_none());
        // A data object, and a field object, shorter than the part of it a
        // seal covers before its payload: no object, never a panic.
        for kind in [1u8, 2] {
            let mut bytes = vec![0u8; 288];
            bytes[88..96].copy_from_slice(&272u64.to_le_bytes());
            bytes[136..144].copy_from_slice(&272u64.to_le_bytes());
            bytes[272] = kind;
            bytes[280..288].copy_from_slice(&16u64.to_le_bytes());
            assert!(resealer.resealed(&bytes).is_none(), "object type {kind}");
        }
        // A first object claimed at the end of the address space: no
        // object, never an overflow.
        let mut far = vec![0u8; 144];
        far[88..96].copy_from_slice(&u64::MAX.to_le_bytes());
        far[136..144].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(resealer.resealed(&far).is_none());
        // And no more tags than a bound: a file may claim any number.
        let tags = |count: usize| {
            let mut bytes = vec![0u8; 272 + count * 64];
            bytes[88..96].copy_from_slice(&272u64.to_le_bytes());
            let tail = 272 + (count as u64 - 1) * 64;
            bytes[136..144].copy_from_slice(&tail.to_le_bytes());
            for at in (272..bytes.len()).step_by(64) {
                bytes[at] = 7;
                bytes[at + 8..at + 16].copy_from_slice(&64u64.to_le_bytes());
            }
            bytes
        };
        assert!(resealer.resealed(&tags(super::RESEALED_TAGS)).is_some());
        assert!(resealer.resealed(&tags(super::RESEALED_TAGS + 1)).is_none());
    }

    #[test]
    fn a_file_without_its_final_seals_ends_at_the_object_before_them() {
        let number = |bytes: &[u8], at: usize| {
            u64::from_le_bytes(bytes[at..at + 8].try_into().expect("eight bytes"))
        };
        let cut = final_seal_cut(ARCHIVED);
        assert_eq!(cut.len(), ARCHIVED.len());
        let tail = usize::try_from(number(&cut, 136)).expect("an offset");
        assert_ne!(cut[tail], 7, "its tail is no tag");
        assert!(number(&cut, 136) < number(ARCHIVED, 136));
        assert_eq!(number(&cut, 144), number(ARCHIVED, 144) - 2);
        assert_eq!(number(&cut, 224), number(ARCHIVED, 224) - 2);
        let end = tail + usize::try_from((number(&cut, tail + 8) + 7) & !7).expect("a size");
        assert!(cut[end..].iter().all(|byte| *byte == 0));
    }

    #[test]
    #[should_panic(expected = "the file does not end in a tag")]
    fn a_file_that_ends_in_no_tag_has_no_final_seal_to_cut() {
        let _ = final_seal_cut(UNSEALED);
    }

    #[test]
    fn what_journalctl_verified_is_read_from_its_words() {
        let file = "/e/a.journal";
        let validated = |span: Option<(&str, &str)>, after: bool, entries: bool| {
            Heard::Passed(Validated {
                span: span.map(|(from, to)| (from.to_owned(), to.to_owned())),
                after,
                entries,
            })
        };
        assert_eq!(
            heard(
                file,
                "PASS: /e/a.journal\n=> Validated from Wed 2026-12-16 00:43:24 UTC to Wed \
                 2026-12-16 00:43:29 UTC, final 15.836ms entries not sealed.\n",
                true
            ),
            validated(
                Some(("2026-12-16 00:43:24", "2026-12-16 00:43:29")),
                true,
                true
            )
        );
        assert_eq!(
            heard(
                file,
                "PASS: /e/a.journal\n=> Validated from Wed 2026-12-16 00:43:24 UTC to Wed \
                 2026-12-16 00:43:31 UTC, final 0 entries not sealed.\n",
                true
            ),
            validated(
                Some(("2026-12-16 00:43:24", "2026-12-16 00:43:31")),
                false,
                true
            )
        );
        assert_eq!(
            heard(
                file,
                "PASS: /e/a.journal\n=> No sealing yet, 2s of entries not sealed.\n",
                true
            ),
            validated(None, true, true)
        );
        assert_eq!(
            heard(
                file,
                "PASS: /e/a.journal\n=> No sealing yet, no entries in file.\n",
                true
            ),
            validated(None, false, false)
        );
        assert_eq!(heard(file, "PASS: /e/a.journal\n", true), Heard::Unsealed);
        assert_eq!(
            heard(
                file,
                "0095f0: Tag failed verification\nFile corruption detected at /e/a.journal:38384 \
                 (of 524288 bytes, 7%).\nFAIL: /e/a.journal (Bad message)\n",
                false
            ),
            Heard::Failed(Some((0x95f0, "Tag failed verification".to_owned())))
        );
        // Passed by its words, failed by its exit; another file's pass; and
        // a failure that names no offset.
        assert!(matches!(
            heard(file, "PASS: /e/a.journal\n", false),
            Heard::Failed(None)
        ));
        assert!(matches!(
            heard(file, "PASS: /e/a.journal~\n", true),
            Heard::Failed(None)
        ));
        assert_eq!(
            heard(file, "Failed to open /e/a.journal: Bad message\n", false),
            Heard::Failed(None)
        );
        // A warning before the failure: the failure.
        assert_eq!(
            heard(
                file,
                "000000: This log file was sealed with an old journald version\n0095f0: Tag \
                 failed verification\nFAIL: /e/a.journal (Bad message)\n",
                false
            ),
            Heard::Failed(Some((0x95f0, "Tag failed verification".to_owned())))
        );
        // A payload's hash, then the object it is in: the hash.
        assert_eq!(
            heard(
                file,
                "009690: Invalid hash (58a1fa6e1907a84c vs. 9b78f4aa946d2bff)\n009690: Invalid \
                 object contents: Bad message\nFAIL: /e/a.journal (Bad message)\n",
                false
            ),
            Heard::Failed(Some((
                0x9690,
                "Invalid hash (58a1fa6e1907a84c vs. 9b78f4aa946d2bff)".to_owned()
            )))
        );
    }

    #[test]
    fn the_script_reads_the_first_entry_array_and_writes_one_byte_of_the_named_file() {
        let script = realtime_flipped("/v/system@1.journal");
        assert!(
            script.starts_with("file='/v/system@1.journal'; "),
            "{script}"
        );
        for part in [
            "field 176 8",
            "field 12 4",
            "flags & 16",
            "array + 28)) 4",
            "array + 32)) 8",
            "entry + 24",
            "was ^ 1",
            "printf \"\\\\$(printf %o",
            "bs=1 seek=\"$at\" conv=notrunc",
        ] {
            assert!(script.contains(part), "{part} in {script}");
        }
    }

    #[test]
    fn another_key_has_another_seed_and_the_same_epochs() {
        assert_eq!(
            another_key("3c5e16-32ffb1-c4e329-a4c354/1e78e5-35a4e900"),
            "000000-000000-000000-000001/1e78e5-35a4e900"
        );
        assert_eq!(
            another_key("000000-000000-000000-000001/1e78e5-35a4e900"),
            "ffffff-ffffff-ffffff-ffffff/1e78e5-35a4e900"
        );
    }

    #[test]
    fn the_oracle_s_commands_name_the_program_by_its_path_and_each_file() {
        assert_eq!(
            verification("k/1-2", &["/e/a.journal", "/e/b.journal"]),
            [
                "/usr/bin/journalctl",
                "--verify",
                "--verify-key=k/1-2",
                "--file=/e/a.journal",
                "--file=/e/b.journal"
            ]
        );
        assert_eq!(header("/e/a.journal")[2], "--file=/e/a.journal");
    }

    /// A header as `journalctl --header` prints one, in `state`, with the
    /// compatible flags `flags`.
    fn printed(state: &str, flags: &str) -> String {
        format!("File path: /e/a.journal\nState: {state}\nCompatible flags: {flags}\n")
    }

    #[test]
    fn a_header_says_its_state_and_whether_it_was_sealed_continuously() {
        let continuous = printed("ARCHIVED", "SEALED SEALED_CONTINUOUS TAIL_ENTRY_BOOT_ID");
        assert!(sealed_continuously(&continuous));
        assert_eq!(state(&continuous), Some("ARCHIVED"));
        assert!(!sealed_continuously(&printed("ARCHIVED", "SEALED")));
        assert!(!sealed_continuously(
            "Incompatible flags: SEALED_CONTINUOUS\n"
        ));
        assert!(!sealed_continuously(&printed(
            "ARCHIVED",
            "SEALED_CONTINUOUSLY"
        )));
        assert_eq!(state("Compatible flags: X\n"), None);
    }

    #[test]
    fn what_journalctl_said_of_a_file_is_read_as_its_verdict() {
        let file = "/e/a.journal";
        let archived = printed("ARCHIVED", "SEALED SEALED_CONTINUOUS");
        let sealed = "PASS: /e/a.journal\n=> Validated from x to y, final 0 entries not sealed.\n";
        let header = (archived.as_str(), true);
        assert_eq!(
            said(file, header, (sealed, true)),
            Said::Sealed { continuous: true }
        );
        assert_eq!(
            said(file, (&printed("ARCHIVED", "SEALED"), true), (sealed, true)),
            Said::Sealed { continuous: false }
        );
        assert_eq!(said(file, (&archived, false), (sealed, true)), Said::Unread);
        assert_eq!(
            said(file, (&printed("OFFLINE", ""), true), (sealed, true)),
            Said::NotArchived("OFFLINE".to_owned())
        );
        assert_eq!(
            said(file, ("Compatible flags: SEALED\n", true), (sealed, true)),
            Said::NotArchived("none".to_owned())
        );
        assert_eq!(
            said(
                file,
                header,
                (
                    "0095f0: Tag failed verification\nFAIL: /e/a.journal (Bad message)\n",
                    false
                )
            ),
            Said::Failed(
                "0095f0: Tag failed verification; FAIL: /e/a.journal (Bad message)".to_owned()
            )
        );
        // Passed by its line and failed by its exit; another file's pass.
        assert!(matches!(
            said(file, header, (sealed, false)),
            Said::Failed(_)
        ));
        assert!(matches!(
            said(
                file,
                header,
                (
                    "PASS: /e/a.journal~\n=> Validated from x to y, final 0 entries not sealed.\n",
                    true
                )
            ),
            Said::Failed(_)
        ));
        assert_eq!(
            said(file, header, ("PASS: /e/a.journal\n", true)),
            Said::NotSealed
        );
        assert_eq!(
            said(
                file,
                header,
                (
                    "PASS: /e/a.journal\n=> Validated from x to y, final 4s entries not sealed.\n",
                    true
                )
            ),
            Said::Unsealed
        );
    }
}
