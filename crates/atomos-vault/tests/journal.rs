// SPDX-License-Identifier: Apache-2.0

//! atomos's verifier of a sealed journal (decision 0095) held to
//! journalctl's, the oracle: journals journald seals here -- several
//! epochs, files put away as journald rotates them, the active one, offsets
//! of 32 and of 64 bits, a field compressed, hashes keyed and unkeyed --
//! and every file changed in many ways, each change also sealed again under
//! the journal's key so that it reaches the checks behind the seal: every
//! byte of the header, a byte every few across the objects, every object's
//! type, flags and size, the header's flags, offsets and state, cut short,
//! two words swapped, a tag's epoch moved -- near and far ahead, to where
//! it wraps -- and the file verified with a key of another seed and of
//! other epochs. Each file is judged by atomos and by `journalctl --verify`
//! of systemd 257.13, and the two agree on what they prove: whether the
//! file fails, and at which tag where a seal fails; whether it carries a
//! seal; and from which entry's second to which the seals cover it, and
//! whether entries follow its last seal. journalctl is never run by the
//! product; this test asks it.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::SystemTime;

use atomos_testkit::sealed::{self, Heard, Resealer, Validated};
use atomos_testkit::timeout::Timeout;
use atomos_vault::sealing::{Proof, Unverified, Verdict, VerificationKey};

/// The journalctl the oracle is: systemd 257.13, Debian 13's, which the
/// verifier is ported from. Another version is another verifier.
const ORACLE_VERSION: &str = "systemd 257 (257.13-1~deb13u1)";

/// A journal journald sealed for the test: how it was asked to seal.
struct Asked {
    /// How long an epoch is, as `journalctl --setup-keys --interval` takes
    /// it.
    interval: &'static str,
    /// How many lines are logged, a little over half a second apart.
    lines: u32,
    /// After how many lines the file is put away each time; nought for
    /// never before the end.
    rotated_every: u32,
    /// Whether offsets are of 32 bits, as systemd writes them since 252.
    compact: bool,
    /// Whether hashes are keyed with the file's ID, as systemd writes them
    /// since 246.
    keyed: bool,
    /// How many bytes each line is padded to: above 512, journald
    /// compresses its data object.
    width: usize,
    /// One in how many changes of each kind is made: the files are many,
    /// each change of the cheap kinds is one run of journalctl.
    every: usize,
}

/// What journald sealed as `asked` says, in `directory`: the verification
/// key, and every file of the journal, the active one last.
fn sealed_journal(directory: &Path, asked: &Asked) -> (String, Vec<PathBuf>) {
    let journal = directory.join("journal");
    std::fs::create_dir_all(&journal).expect("a directory");
    let script = "set -e; journal=\"$1\"; interval=\"$2\"; lines=\"$3\"; every=\"$4\"; \
         width=\"$5\"; \
         mount -t tmpfs atomos /run; mount -t tmpfs atomos /etc/systemd; \
         mount -t tmpfs atomos /var/log; mkdir /var/log/journal; \
         mount --bind \"$journal\" /var/log/journal; \
         directory=/var/log/journal/$(cat /etc/machine-id); mkdir -p \"$directory\"; \
         journalctl --setup-keys --force --interval=\"$interval\" > \"$journal/key\"; \
         mkdir /etc/systemd/journald.conf.d; \
         printf '[Journal]\\nStorage=persistent\\nSeal=yes\\nSystemMaxFileSize=512K\\n' \
           > /etc/systemd/journald.conf.d/atomos.conf; \
         mkdir -p /run/systemd/journal; : > /run/systemd/journal/flushed; \
         /usr/lib/systemd/systemd-journald & journald=$!; sleep 1; \
         line=0; while [ $line -lt $lines ]; do line=$((line + 1)); \
           printf \"atomos-oracle-line $line %-${width}s\\n\" . | systemd-cat -t atomos; \
           sleep 0.6; \
           if [ $every -gt 0 ] && [ $((line % every)) -eq 0 ]; then \
             journalctl --sync; journalctl --rotate; fi; done; \
         journalctl --sync; journalctl --rotate; echo after | systemd-cat -t atomos; \
         journalctl --sync; kill $journald; wait $journald || true; \
         mv \"$directory\"/*.journal \"$journal\"/";
    let out = Command::new("timeout")
        .arg(Timeout::Start.duration().as_secs().to_string())
        .args([
            "unshare",
            "--map-root-user",
            "--mount",
            "--pid",
            "--fork",
            "--kill-child",
            "--mount-proc",
            "sh",
            "-c",
            script,
            "sh",
        ])
        .arg(&journal)
        .arg(asked.interval)
        .arg(asked.lines.to_string())
        .arg(asked.rotated_every.to_string())
        .arg(asked.width.to_string())
        .env("LANG", "C")
        .env(
            "SYSTEMD_JOURNAL_COMPACT",
            if asked.compact { "1" } else { "0" },
        )
        .env(
            "SYSTEMD_JOURNAL_KEYED_HASH",
            if asked.keyed { "1" } else { "0" },
        )
        .output()
        .expect("unshare runs; the mechanism stage checks that it is installed");
    assert!(
        out.status.success(),
        "journald did not seal a journal:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let key = std::fs::read_to_string(journal.join("key")).expect("the key");
    let mut files: Vec<PathBuf> = std::fs::read_dir(&journal)
        .expect("the journal")
        .map(|entry| entry.expect("an entry").path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "journal")
        })
        .collect();
    // Put away first, in the order journald put them away; the active one
    // -- no `@` in its name -- last.
    files.sort_by_key(|path| (!path.to_string_lossy().contains('@'), path.clone()));
    (key.trim().to_owned(), files)
}

/// What a command said, standard output and error together, and whether
/// it succeeded, within `limit`: `None` where it ran past it -- journalctl
/// walks a hash chain that loops back without end.
fn ran(words: &[String], limit: Timeout) -> Option<(String, bool)> {
    let out = Command::new("timeout")
        .arg(limit.duration().as_secs().to_string())
        .args(words)
        .envs(sealed::ENVIRONMENT)
        .output()
        .expect("timeout runs");
    (out.status.code() != Some(124)).then(|| {
        (
            format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
            out.status.success(),
        )
    })
}

/// What the oracle says of `file`, verified with `key`: asked of it alone
/// -- journalctl opens files of one journal, as copies of one file are,
/// together, and says nothing of some of them -- and whether its header
/// says it was sealed continuously.
fn oracle(key: &str, file: &Path) -> (Heard, bool) {
    let name = file.display().to_string();
    let Some((verification, passed)) = ran(&sealed::verification(key, &[&name]), Timeout::Start)
    else {
        return (Heard::Failed(None), false);
    };
    let heard = sealed::heard(&name, &verification, passed);
    let continuous = matches!(heard, Heard::Passed(_))
        && ran(&sealed::header(&name), Timeout::Start)
            .is_some_and(|(header, _)| sealed::sealed_continuously(&header));
    (heard, continuous)
}

/// What the oracle says of each of `files`, four asked at once.
fn oracles(key: &str, files: &[PathBuf]) -> Vec<(Heard, bool)> {
    let mut said: Vec<Option<(Heard, bool)>> = vec![None; files.len()];
    let chunk = files.len().div_ceil(4).max(1);
    std::thread::scope(|scope| {
        for (files, said) in files.chunks(chunk).zip(said.chunks_mut(chunk)) {
            scope.spawn(move || {
                for (file, said) in files.iter().zip(said) {
                    *said = Some(oracle(key, file));
                }
            });
        }
    });
    said.into_iter().map(|said| said.expect("asked")).collect()
}

/// `time` to its second, as journalctl says it in UTC: `YYYY-MM-DD
/// HH:MM:SS` (the civil calendar from days since 1970, H. Hinnant's
/// `civil_from_days`).
fn second(time: SystemTime) -> String {
    let seconds = time
        .duration_since(SystemTime::UNIX_EPOCH)
        .expect("after 1970")
        .as_secs();
    let (days, of_day) = (seconds / 86_400, seconds % 86_400);
    let shifted = days + 719_468;
    let era = shifted / 146_097;
    let of_era = shifted % 146_097;
    let year_of_era = (of_era - of_era / 1_460 + of_era / 36_524 - of_era / 146_096) / 365;
    let of_year = of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * of_year + 2) / 153;
    let day = of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}",
        of_day / 3_600,
        of_day / 60 % 60,
        of_day % 60
    )
}

/// What atomos proved of a file, as journalctl says what it validated
/// (`journalctl-misc.c`): from its first entry's second to the second its
/// last seal's epoch ended, and whether its last entry is later than that.
fn validated(proof: &Proof) -> Validated {
    let first = proof.sealed.or(proof.unsealed).map(|entries| entries.first);
    let last = proof.unsealed.or(proof.sealed).map(|entries| entries.last);
    Validated {
        span: first
            .zip(proof.last_seal)
            .map(|(first, sealed)| (second(first.realtime), second(sealed))),
        after: match (last, proof.last_seal) {
            (Some(last), Some(sealed)) => last.realtime > sealed,
            (last, None) => last.is_some(),
            (None, Some(_)) => false,
        },
        entries: first.is_some(),
    }
}

/// How a verdict and the oracle's stand to each other.
#[derive(Debug, PartialEq, Eq)]
enum Standing {
    /// They agree.
    Agree,
    /// They part where decision 0095 says atomos departs, stricter or on
    /// purpose: which departure.
    Departs(&'static str),
    /// They disagree: how.
    Disagree(String),
}

/// The offset of the tag a failure names, where a seal failed: `000123:
/// Tag failed verification`.
fn tag_failed(said: &str) -> Option<u64> {
    let (offset, why) = said.split_once(": ")?;
    (why == sealed::TAG_FAILED).then(|| u64::from_str_radix(offset, 16).ok())?
}

/// How the verdict on `bytes` stands to the oracle's `heard` -- and whether
/// its header says it was sealed `continuously` -- `verifier` judging the
/// file as it would judge it put away where the two part over a file
/// journald was writing. A seal that fails fails both at the same tag; a
/// file they both pass, they prove alike; a file atomos refuses for want
/// of the flag that it was sealed continuously, journalctl passes and its
/// header lacks.
fn standing(
    verifier: &atomos_vault::sealing::Verifier,
    bytes: &[u8],
    verdict: &Verdict,
    (heard, continuous): &(Heard, bool),
) -> Standing {
    let theirs = match heard {
        Heard::Failed(Some((at, why))) if why == sealed::TAG_FAILED => Some(*at),
        _ => None,
    };
    let agree = match (verdict, heard) {
        (Verdict::Unverified(Unverified::Failed { said, .. }), Heard::Failed(_)) => {
            tag_failed(said) == theirs
        }
        (Verdict::Unverified(Unverified::Unread { .. }), Heard::Failed(_)) => theirs.is_none(),
        (Verdict::Plain(_), Heard::Unsealed) => true,
        (Verdict::Unverified(Unverified::Discontinuous { .. }), Heard::Passed(_)) => !continuous,
        (
            Verdict::Sealed(proof) | Verdict::Active(proof) | Verdict::Unsealed(proof),
            Heard::Passed(validated_by_them),
        ) => *continuous && validated(proof) == *validated_by_them,
        (Verdict::Empty, Heard::Passed(validated_by_them)) => {
            *continuous && !validated_by_them.entries && validated_by_them.span.is_none()
        }
        _ => false,
    };
    if agree {
        return Standing::Agree;
    }
    // The departures decision 0095 names. atomos computes no payload's hash
    // again, and does not decompress: a payload under a seal is held by the
    // seal -- which fails at the tag after it, where journalctl fails at the
    // data object -- and one after the last seal is proved by nothing either
    // way, which the verdict says.
    if let Heard::Failed(Some((at, why))) = heard
        && (why.starts_with("Invalid hash") || why.contains("decompression failed"))
    {
        let after_it = match verdict {
            Verdict::Unverified(Unverified::Failed { said, .. }) => {
                tag_failed(said).is_some_and(|tag| tag > *at)
            }
            Verdict::Sealed(_) | Verdict::Active(_) | Verdict::Unsealed(_) | Verdict::Empty => true,
            // A file with no seal holds its payloads by nothing.
            Verdict::Plain(_) | Verdict::Unverified(_) => false,
        };
        if after_it {
            return Standing::Departs("a payload held by its seal, not by its hash");
        }
    }
    // atomos refuses an entry array
    // two data objects share, and a tag whose epoch ends past any time a
    // journal holds, which journalctl's wrapping arithmetic lets through.
    if let Verdict::Unverified(Unverified::Failed { said, .. }) = verdict {
        let passed_or_failed_there = match heard {
            Heard::Passed(_) => true,
            Heard::Failed(Some((at, _))) => said.starts_with(&format!("{at:06x}: ")),
            Heard::Failed(None) | Heard::Unsealed => false,
        };
        if passed_or_failed_there && said.contains("of more than one data object") {
            return Standing::Departs("an entry array of two data objects refused");
        }
        if passed_or_failed_there && said.contains("ends after any time a journal holds") {
            return Standing::Departs("a tag's epoch beyond any time refused");
        }
    }
    // And of a file journald was writing, atomos holds neither the
    // header's counts and tail entry nor a link past its tail object:
    // journalctl fails such a file for no seal, and atomos fails it too
    // once it is put away.
    let passed = matches!(
        verdict,
        Verdict::Sealed(_) | Verdict::Active(_) | Verdict::Unsealed(_) | Verdict::Empty
    );
    if passed && bytes.get(16) != Some(&2) && matches!(heard, Heard::Failed(_)) && theirs.is_none()
    {
        let mut put_away = bytes.to_vec();
        put_away[16] = 2;
        if matches!(
            verifier.judged(Path::new("system@put-away.journal"), &put_away),
            Verdict::Unverified(Unverified::Failed { .. })
        ) {
            return Standing::Departs("a file being written held to its seals alone");
        }
    }
    Standing::Disagree(format!(
        "atomos {verdict:?}, journalctl {heard:?} (continuous {continuous})"
    ))
}

/// A change: what was done, and the bytes it gave.
type Change = (String, Vec<u8>);

/// Every way `bytes`, a file of a journal, is changed, one change of each
/// cheap kind in `every`: a bit of every byte of the header; a bit of a
/// byte every 97 bytes after it up to the end of its last object; every
/// object's type, compression flags and size; the header's compatible and
/// incompatible flags, its size, its tail object, its main entry array and
/// its state; cut short at several lengths; two neighbouring words swapped
/// in each object; and each tag's epoch moved one on, far ahead, and to
/// where it wraps.
fn changed(bytes: &[u8], every: usize) -> Vec<Change> {
    let number = |at: usize| {
        let mut word = [0u8; 8];
        word.copy_from_slice(&bytes[at..at + 8]);
        u64::from_le_bytes(word)
    };
    let with = |at: usize, value: &[u8]| {
        let mut changed = bytes.to_vec();
        changed[at..at + value.len()].copy_from_slice(value);
        changed
    };
    let header_size = usize::try_from(number(88)).expect("a size");
    let tail = usize::try_from(number(136)).expect("an offset");
    let end = tail + usize::try_from(number(tail + 8)).expect("a size");
    let mut changes: Vec<Change> = Vec::new();
    for at in (0..header_size).chain((header_size..end).step_by(97)) {
        changes.push((
            format!("a bit of byte {at} flipped"),
            with(at, &[bytes[at] ^ 1 << (at % 8)]),
        ));
    }
    for (what, at, value) in [
        ("sealed", 8, 1u64),
        ("the tail entry's boot ID", 8, 2),
        ("sealed continuously", 8, 4),
        ("an unknown compatible flag", 8, 8),
        ("XZ", 12, 1),
        ("keyed hashes", 12, 4),
        ("compact", 12, 16),
        ("an unknown incompatible flag", 12, 32),
    ] {
        changes.push((
            format!("the header's {what} flag turned"),
            with(at, &[bytes[at] ^ u8::try_from(value).expect("a byte")]),
        ));
    }
    let header_size_word = number(88);
    for (what, at, value) in [
        ("its size eight more", 88, header_size_word + 8),
        ("its size eight less", 88, header_size_word - 8),
        ("its tail object eight on", 136, number(136) + 8),
        ("no main entry array", 176, 0),
        ("its main entry array the tail object", 176, number(136)),
    ] {
        changes.push((
            format!("the header with {what}"),
            with(at, &value.to_le_bytes()),
        ));
    }
    for state in 0..=3 {
        changes.push((format!("the header's state {state}"), with(16, &[state])));
    }
    for length in [200, header_size + 8, tail, end - 8, end / 2] {
        changes.push((format!("cut at {length}"), bytes[..length].to_vec()));
    }
    let mut at = header_size;
    while at < end {
        let size = usize::try_from(number(at + 8)).expect("a size");
        changes.push((
            format!("the object at {at} of the next type"),
            with(at, &[bytes[at] % 7 + 1]),
        ));
        changes.push((
            format!("the object at {at} compressed with Zstandard"),
            with(at + 1, &[bytes[at + 1] | 4]),
        ));
        changes.push((
            format!("the object at {at} eight bytes longer"),
            with(at + 8, &(number(at + 8) + 8).to_le_bytes()),
        ));
        if size >= 32 {
            let mut swapped = bytes.to_vec();
            swapped[at + 16..at + 32].rotate_left(8);
            changes.push((format!("two words of the object at {at} swapped"), swapped));
        }
        if bytes[at] == 7 {
            let epoch = number(at + 24);
            for (how, moved) in [
                ("one later", epoch + 1),
                ("far ahead", epoch + (1 << 40)),
                ("where it wraps", u64::MAX - epoch / 2),
            ] {
                changes.push((
                    format!("the epoch of the tag at {at} {how}"),
                    with(at + 24, &moved.to_le_bytes()),
                ));
            }
        }
        at += (size + 7) & !7;
    }
    changes
        .into_iter()
        .enumerate()
        .filter(|(index, _)| index % every == 0)
        .map(|(_, change)| change)
        .collect()
}

/// `key` with its first epoch one later, and with its epochs twice as long:
/// keys of the same seed that seal none of the epochs the file was sealed
/// in.
fn other_epochs(key: &str) -> [String; 2] {
    let (seed, epochs) = key.split_once('/').expect("a seed and its epochs");
    let (start, interval) = epochs.split_once('-').expect("its epochs");
    let start = u64::from_str_radix(start, 16).expect("hexadecimal");
    let interval = u64::from_str_radix(interval, 16).expect("hexadecimal");
    [
        format!("{seed}/{:x}-{interval:x}", start + 1),
        format!("{seed}/{start:x}-{:x}", interval * 2),
    ]
}

/// What the oracle runs on: the journals it seals, and where the files of
/// a disagreement are kept for whoever reads the failure.
struct Run {
    /// The test's directory, kept where the two disagree.
    scratch: tempfile::TempDir,
    /// How many files were compared.
    compared: usize,
    /// How many times each departure of decision 0095's was met.
    departures: std::collections::BTreeMap<&'static str, usize>,
    /// Every disagreement, named, with where its file is kept.
    disagreeing: Vec<String>,
}

impl Run {
    /// `file`, as journald left it and without its final seals -- with its
    /// `key`, a key of another seed and keys of other epochs -- and every
    /// change to it, one of each cheap kind in `every`, each also sealed
    /// again by `resealer`: compared with the oracle.
    fn every_way(&mut self, key: &str, resealer: &Resealer, file: &Path, every: usize) {
        let bytes = std::fs::read(file).expect("the file");
        let as_left = [
            ("as journald left it".to_owned(), bytes.clone()),
            (
                "its final seals cut".to_owned(),
                sealed::final_seal_cut(&bytes),
            ),
        ];
        self.compare(key, file, &as_left);
        for other in [sealed::another_key(key)]
            .into_iter()
            .chain(other_epochs(key))
        {
            self.compare(&other, file, &as_left[..1]);
        }
        let changes = changed(&bytes, every);
        let sealed_again: Vec<Change> = changes
            .iter()
            .filter_map(|(what, bytes)| {
                Some((format!("{what}, sealed again"), resealer.resealed(bytes)?))
            })
            .collect();
        for batch in changes.chunks(64).chain(sealed_again.chunks(64)) {
            self.compare(key, file, batch);
        }
    }

    /// Each of `files` -- what was done to it, and its bytes -- judged by
    /// atomos and by the oracle with `key`: every way the two part, named,
    /// and the file kept where they do.
    fn compare(&mut self, key: &str, origin: &Path, files: &[Change]) {
        let changes = self.scratch.path().join("changed");
        std::fs::create_dir_all(&changes).expect("a directory");
        let verifier = VerificationKey::read(key)
            .expect("a key")
            .verifier()
            .expect("a verifier");
        let paths: Vec<PathBuf> = files
            .iter()
            .enumerate()
            .map(|(at, (_, bytes))| {
                let path = changes.join(format!("system@{at}.journal"));
                std::fs::write(&path, bytes).expect("written");
                path
            })
            .collect();
        let said = oracles(key, &paths);
        for (((what, bytes), path), said) in files.iter().zip(&paths).zip(said) {
            self.compared += 1;
            let verdict = verifier.judged(path, bytes);
            match standing(&verifier, bytes, &verdict, &said) {
                Standing::Agree => {}
                Standing::Departs(which) => *self.departures.entry(which).or_default() += 1,
                Standing::Disagree(why) => {
                    let kept = self
                        .scratch
                        .path()
                        .join(format!("disagreeing-{}.journal", self.disagreeing.len()));
                    std::fs::copy(path, &kept).expect("kept");
                    self.disagreeing.push(format!(
                        "{}, {what} ({}, key {key}): {why}",
                        origin.display(),
                        kept.display()
                    ));
                }
            }
        }
        for path in paths {
            std::fs::remove_file(path).expect("removed");
        }
    }
}

#[test]
#[ignore = "an oracle: needs journalctl 257.13, systemd-journald, unshare and timeout, and the mechanism stage runs it"]
fn journalctl_agrees_with_atomos_on_every_file_journald_sealed_and_every_change_to_one() {
    let (version, _) = ran(
        &[sealed::JOURNALCTL.to_owned(), "--version".to_owned()],
        Timeout::Start,
    )
    .expect("journalctl says its version");
    assert_eq!(
        version.lines().next(),
        Some(ORACLE_VERSION),
        "the oracle is another journalctl than the one the verifier is ported from"
    );
    let mut run = Run {
        scratch: tempfile::Builder::new()
            .prefix("atomos-journal-oracle-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a directory of the test's own"),
        compared: 0,
        departures: std::collections::BTreeMap::new(),
        disagreeing: Vec::new(),
    };
    for (index, asked) in [
        Asked {
            interval: "1s",
            lines: 8,
            rotated_every: 3,
            compact: true,
            keyed: true,
            width: 0,
            every: 1,
        },
        Asked {
            interval: "2s",
            lines: 5,
            rotated_every: 0,
            compact: false,
            keyed: true,
            width: 0,
            every: 3,
        },
        Asked {
            interval: "1s",
            lines: 4,
            rotated_every: 0,
            compact: true,
            keyed: false,
            width: 600,
            every: 3,
        },
    ]
    .iter()
    .enumerate()
    {
        let directory = run.scratch.path().join(index.to_string());
        let (key, files) = sealed_journal(&directory, asked);
        assert!(files.len() >= 2, "{files:?}");
        let resealer = Resealer::new(&key).expect("the key journalctl printed");
        for (number, file) in files.iter().enumerate() {
            // The first file of each journal changed most densely.
            let every = if number == 0 { 1 } else { asked.every * 3 };
            run.every_way(&key, &resealer, file, every);
        }
    }
    // Enough of them that the walk, the tags and the hash table are each
    // changed many times over, on both sides of the seal.
    assert!(
        run.compared > 8_000,
        "only {} changed files compared",
        run.compared
    );
    eprintln!(
        "{} files compared with journalctl; where they part as decision 0095 says: {:?}",
        run.compared, run.departures
    );
    if !run.disagreeing.is_empty() {
        let kept = run.scratch.keep();
        panic!(
            "atomos and journalctl disagree on {} file(s), kept in {}:\n{}",
            run.disagreeing.len(),
            kept.display(),
            run.disagreeing.join("\n")
        );
    }
}

#[test]
#[ignore = "a measurement: run it with --ignored when the length of an epoch is in question, built with --release"]
fn what_an_epoch_and_a_file_cost_the_verifier() {
    use std::time::Instant;

    use atomos_cryptography::fsprg::{MasterKey, SECURITY};
    use atomos_cryptography::{mac, policy, secret};

    let key = VerificationKey::read(sealed::VERIFICATION_KEY).expect("the fixtures' key");
    let started = Instant::now();
    let verifier = key.verifier().expect("a verifier");
    let master_key = started.elapsed();

    // An epoch: the state evolved once, its key derived, and a tag's MAC
    // made under it -- what every epoch of a journal costs, entries or not.
    let digits: String = sealed::VERIFICATION_KEY
        .split('/')
        .next()
        .expect("a seed")
        .chars()
        .filter(|character| *character != '-')
        .collect();
    let seed: Vec<u8> = (0..digits.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&digits[at..at + 2], 16).expect("hexadecimal"))
        .collect();
    let seed = secret::bytes(&seed);
    let mut state = MasterKey::generated(&seed, SECURITY)
        .expect("a master key")
        .seek(0, &seed)
        .expect("a state");
    let epochs_measured = 20_000;
    let started = Instant::now();
    for _ in 0..epochs_measured {
        state.evolve().expect("evolved");
        let key = state.key(secret::KEY, 0).expect("a key");
        let _ = mac::Key::of(&key, &policy::JOURNAL_SEAL)
            .expect("a MAC key")
            .sign(&[0; 64])
            .expect("a MAC");
    }
    let epoch = started.elapsed() / epochs_measured;

    // A file: journald's own, put away, judged whole.
    let files_measured = 500;
    let started = Instant::now();
    for _ in 0..files_measured {
        let _ = verifier.judged(Path::new("system@1.journal"), sealed::ARCHIVED);
    }
    let file = started.elapsed() / files_measured;
    let content = u64::from_le_bytes(sealed::ARCHIVED[136..144].try_into().expect("eight"));

    // Ninety days of one-minute epochs, and the 4 GiB a journal holds at the
    // most on a pool (docs/modules/journal.md), at this file's cost a byte.
    let epochs = f64::from(90 * 24 * 60);
    let per_byte = file.as_secs_f64() / f64::from(u32::try_from(content).expect("small"));
    let journal = 4.0 * 1024.0 * 1024.0 * 1024.0;
    eprintln!(
        "master key {master_key:?}; an epoch {epoch:?}; a file of {content} bytes {file:?}; \
         ninety days of one-minute epochs {:.1} s; 4 GiB of files {:.1} s",
        epoch.as_secs_f64() * epochs,
        per_byte * journal
    );
}
