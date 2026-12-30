// SPDX-License-Identifier: Apache-2.0

//! A vault secret reaches only its named consumer (Q-115 §6a, decisions
//! 0032 and 0033): a security invariant of class S (decision 0279) --
//! the absence is the property. The keyring alone holds the vault open and
//! gives each secret to the one process the build named for it; a secret
//! in a record of the journal, on the console, on the disk the machine
//! wrote or in the system its image carries is one every reader of those
//! has, and cannot be taken back.
//!
//! Observed, not argued: every secret the machine's vault holds -- each
//! entry of the vault its system carries, opened with the machine's own
//! passphrase -- with that passphrase and the administrator's, each as its
//! bytes, in base64 wherever it lies in what was encoded and whether that
//! was wrapped into lines or not, and in either case of hexadecimal, is
//! searched for in each place, and
//! a control that must be found there is searched for beside them: what
//! shows that the search saw the place, so that a place read empty is a
//! failure, never a pass (the Secret Service's test has the same shape,
//! decision 0242). A secret found is said by its entry's name and its form,
//! never by its value.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::io::Read;
use std::path::Path;

use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;
use memchr::memmem::Finder;

use super::vaulted::PASSPHRASE;

/// How much of a place is searched at once.
const CHUNK: usize = 8 << 20;

/// The fewest bytes a secret has to be searched for: shorter, a match could
/// be chance -- and every secret the vault holds is longer.
const SHORTEST: usize = 16;

/// A secret, by what it is called, and each form it is searched for in.
pub(crate) struct Secret {
    /// The vault's entry, or what else it is.
    name: String,
    /// Each form, by its name, and its bytes.
    forms: Vec<(&'static str, Vec<u8>)>,
}

impl Secret {
    /// `value`, called `name`: its bytes; its base64 at each of the three
    /// places it can lie against the encoding's groups of three bytes, when
    /// it is part of what was encoded ([`base64_within`]); and its
    /// hexadecimal in small letters and in capitals.
    fn new(name: &str, value: &[u8]) -> Self {
        assert!(
            value.len() >= SHORTEST,
            "the secret {name} has {} bytes, fewer than the {SHORTEST} a search tells from chance",
            value.len()
        );
        Self {
            name: name.to_owned(),
            forms: vec![
                ("its bytes", value.to_vec()),
                ("base64", base64_within(value, 0)),
                ("base64 after one byte", base64_within(value, 1)),
                ("base64 after two bytes", base64_within(value, 2)),
                (
                    "hexadecimal",
                    atomos_hexadecimal::encode(value).into_bytes(),
                ),
                (
                    "hexadecimal in capitals",
                    atomos_hexadecimal::encode_upper(value).into_bytes(),
                ),
            ],
        }
    }
}

/// The base64 characters that `value` alone decides where it lies `after`
/// bytes past the start of a group of three -- in whatever was encoded
/// around it: each character stands for six bits, and one with a bit of
/// another byte in it is left out at either end. RFC 4648's alphabet, which
/// the vault and OpenSSL write.
fn base64_within(value: &[u8], after: usize) -> Vec<u8> {
    let placed = [vec![0u8; after], value.to_vec()].concat();
    let encoded = atomos_cryptography::base64::encode(&placed).into_bytes();
    // The first character wholly of `value`'s bits, and one past the last.
    let first = (8 * after).div_ceil(6);
    let end = 8 * placed.len() / 6;
    encoded[first..end].to_vec()
}

/// Every secret of the machine whose system the build wrote at `system`
/// (its squashfs, `image.root.raw`): each entry of the vault it carries,
/// opened with the machine's own passphrase `own` -- and `own`, and the
/// passphrase of the administrator's key that opens the project's vault.
pub(crate) fn of_the_machine(system: &Path, own: &str) -> Vec<Secret> {
    let carried = carried_vault(system);
    let vault =
        atomos_vault::Vault::open(&carried, &atomos_secret::SecretBox::from(own.to_owned()))
            .unwrap_or_else(|why| {
                panic!("the vault the system carries, with its passphrase: {why}")
            });
    let names = atomos_vault::Vault::names(&carried).expect("the carried vault's names");
    assert!(!names.is_empty(), "the carried vault holds no entry");
    let mut secrets: Vec<Secret> = names
        .iter()
        .map(|name| {
            let value = vault
                .get(name)
                .unwrap_or_else(|why| panic!("the entry {name}: {why}"));
            Secret::new(name, value.expose_secret())
        })
        .collect();
    secrets.push(Secret::new("the machine's own passphrase", own.as_bytes()));
    secrets.push(Secret::new(
        "the passphrase of the administrator's key",
        PASSPHRASE.as_bytes(),
    ));
    println!(
        "the secrets searched for: the entries {}, the machine's own passphrase and the \
         administrator's",
        names.join(", ")
    );
    secrets
}

/// The vault the system at `system` carries, as the keyring reads it.
fn carried_vault(system: &Path) -> String {
    let out = Run::new("/usr/bin/unsquashfs")
        .args([
            std::ffi::OsStr::new("-cat"),
            system.as_os_str(),
            std::ffi::OsStr::new(atomos_config::schema::vault::CARRIED.trim_start_matches('/')),
        ])
        .timeout(Timeout::Start)
        .output()
        .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why)));
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("the vault is text")
}

/// That no form of any of `secrets` is in `place` -- what `read` reads --
/// and that `control` is.
///
/// # Panics
///
/// Where the control is not found, or a secret is: said by the secret's
/// name and form.
pub(crate) fn none_in(place: &str, read: impl Read, control: &[u8], secrets: &[Secret]) {
    let needles = needles(control, secrets);
    let searched = occurring(read, &needles, CHUNK)
        .unwrap_or_else(|why| panic!("{place} could not be read: {why}"));
    nothing_disclosed_in(place, &searched, control, secrets);
}

/// [`none_in`], for the disk the file `raw` holds, read where it holds data:
/// a hole is zeros, which hold no secret, and a disk of gigabytes is mostly
/// holes. Each stretch of data is searched alone: a secret that began or
/// ended in zeros across a hole's edge is the one thing it would not see.
///
/// # Panics
///
/// As [`none_in`]; and where the file system cannot say where the data is.
pub(crate) fn none_on_the_disk(place: &str, raw: &Path, control: &[u8], secrets: &[Secret]) {
    let needles = needles(control, secrets);
    let searched = where_it_holds_data(raw, &needles, CHUNK)
        .unwrap_or_else(|why| panic!("{place} could not be read: {why}"));
    nothing_disclosed_in(place, &searched, control, secrets);
}

/// Which of `needles` occur in the file `raw`, each stretch of its data
/// read whole, from the first to the last, `chunk` bytes at a time, and
/// none of its holes.
///
/// # Errors
///
/// Where the file cannot be opened or read, or its file system cannot say
/// where its data is.
fn where_it_holds_data(raw: &Path, needles: &[&[u8]], chunk: usize) -> std::io::Result<Searched> {
    use atomos_syscall::fs::{SeekFrom, seek};
    use atomos_syscall_process::Errno;

    let file = std::fs::File::open(raw)?;
    let mut searched = Searched {
        found: vec![false; needles.len()],
        bytes: 0,
    };
    let mut at = 0;
    loop {
        let data = match seek(&file, SeekFrom::Data(at)) {
            Ok(data) => data,
            // Past the last data, and only there.
            Err(Errno::NXIO) => break,
            Err(why) => return Err(why.into()),
        };
        let hole = seek(&file, SeekFrom::Hole(data))?;
        // Seeking the hole moved the file's offset there: back to the data.
        std::io::Seek::seek(&mut &file, std::io::SeekFrom::Start(data))?;
        let here = occurring((&file).take(hole - data), needles, chunk)?;
        for (all, one) in searched.found.iter_mut().zip(here.found) {
            *all |= one;
        }
        searched.bytes += here.bytes;
        at = hole;
    }
    Ok(searched)
}

/// The control first, then every form of every secret.
fn needles<'a>(control: &'a [u8], secrets: &'a [Secret]) -> Vec<&'a [u8]> {
    std::iter::once(control)
        .chain(
            secrets
                .iter()
                .flat_map(|secret| secret.forms.iter().map(|(_, form)| form.as_slice())),
        )
        .collect()
}

/// What was found of [`needles`]' in a place, and how much of it was read.
struct Searched {
    /// Whether each needle was found.
    found: Vec<bool>,
    /// How many bytes were searched.
    bytes: u64,
}

/// What `searched` says of `place`: that it holds the control, and no form
/// of a secret, which only its consumer may hold.
fn nothing_disclosed_in(place: &str, searched: &Searched, control: &[u8], secrets: &[Secret]) {
    let found = &searched.found;
    assert!(
        found[0],
        "{place} does not hold the control {:?}: the search saw nothing of it",
        String::from_utf8_lossy(control)
    );
    let disclosed: Vec<String> = secrets
        .iter()
        .flat_map(|secret| {
            secret
                .forms
                .iter()
                .map(move |(form, _)| format!("{} ({form})", secret.name))
        })
        .zip(&found[1..])
        .filter_map(|(said, found)| found.then_some(said))
        .collect();
    assert!(
        disclosed.is_empty(),
        "{place} holds what only its consumer may: {}",
        disclosed.join(", ")
    );
    println!(
        "{place}: {} bytes searched, none of {} secrets in {} forms, and its control",
        searched.bytes,
        secrets.len(),
        found.len() - 1
    );
}

/// Which of `needles` occur in what `read` gives, as it gives it and with
/// its line ends taken out -- base64 wrapped into lines, as PEM writes it
/// at 64 characters and MIME at 76, holds a secret's form across a line's
/// end -- read `chunk` bytes at a time: one that lies across two reads is
/// found as one within a read, as the last bytes of each -- one fewer than
/// the longest needle -- are kept before the next.
///
/// # Errors
///
/// Where `read` fails.
fn occurring(mut read: impl Read, needles: &[&[u8]], chunk: usize) -> std::io::Result<Searched> {
    assert!(
        needles.iter().all(|needle| !needle.is_empty()),
        "an empty needle is in everything"
    );
    let finders: Vec<Finder<'_>> = needles.iter().map(Finder::new).collect();
    let kept = needles.iter().map(|needle| needle.len()).max().unwrap_or(1) - 1;
    let mut searched = Searched {
        found: vec![false; needles.len()],
        bytes: 0,
    };
    let mut window: Vec<u8> = Vec::with_capacity(kept + chunk);
    let mut unwrapped: Vec<u8> = Vec::with_capacity(kept + chunk);
    let mut buffer = vec![0u8; chunk];
    loop {
        let length = match read.read(&mut buffer) {
            Ok(0) => break,
            Ok(length) => length,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        let given = &buffer[..length];
        window.extend_from_slice(given);
        unwrapped.extend(given.iter().filter(|&&byte| byte != b'\n' && byte != b'\r'));
        searched.bytes += length as u64;
        for (finder, found) in finders.iter().zip(searched.found.iter_mut()) {
            *found = *found || finder.find(&window).is_some() || finder.find(&unwrapped).is_some();
        }
        for held in [&mut window, &mut unwrapped] {
            let before = held.len().saturating_sub(kept);
            held.drain(..before);
        }
    }
    Ok(searched)
}

#[cfg(test)]
mod tests {
    use std::io::{Seek, Write};

    use super::{Secret, base64_within, needles, none_in, occurring, where_it_holds_data};

    /// The message `place`'s judgment panics with, where it panics.
    fn refused(place: &str, read: &[u8], control: &[u8], secrets: &[Secret]) -> Option<String> {
        std::panic::catch_unwind(|| none_in(place, read, control, secrets))
            .err()
            .map(|payload| {
                *payload
                    .downcast::<String>()
                    .expect("a panic with a message")
            })
    }

    /// Verifies: REQ-VAULT-66, REQ-VAULT-73, REQ-VAULT-132. Technique: scenario. Oracle: specification.
    ///
    /// A disk is read in every stretch of its data, each whole, and in none
    /// of its holes: a control in the first stretch, which the machine's ID
    /// on its ESP is, says nothing of the rest, so a secret placed well
    /// inside the second and the third, past holes of megabytes, is found
    /// all the same -- and the holes, which hold nothing but zeros, are
    /// never read.
    #[test]
    fn a_disk_is_read_in_every_stretch_of_its_data_and_in_none_of_its_holes() {
        const MEBIBYTE: u64 = 1 << 20;
        let directory = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
        let raw = directory.path().join("sparse.raw");
        let mut file = std::fs::File::create(&raw).expect("the disk");
        let control: &[u8] = b"the control, at the disk's first byte";
        let second: &[u8] = b"a secret deep in the second stretch";
        let third: &[u8] = b"a secret deep in the third stretch";
        file.write_all(control).expect("written");
        for (at, secret) in [(3 * MEBIBYTE, second), (6 * MEBIBYTE, third)] {
            file.seek(std::io::SeekFrom::Start(at)).expect("moved");
            file.write_all(&vec![0xA5; 200 << 10]).expect("written");
            file.write_all(secret).expect("written");
        }
        file.set_len(9 * MEBIBYTE).expect("grown");
        drop(file);
        let absent: &[u8] = b"nowhere on this disk at all";
        let searched = where_it_holds_data(&raw, &[control, second, third, absent], 64 << 10)
            .expect("the disk read where it holds data");
        assert_eq!(searched.found, [true, true, true, false]);
        assert!(
            searched.bytes < 3 * MEBIBYTE,
            "{} bytes read: a hole was read",
            searched.bytes
        );
    }

    /// Verifies: REQ-VAULT-66, REQ-VAULT-73, REQ-VAULT-132. Technique: scenario. Oracle: specification.
    ///
    /// A place that holds a secret fails the test, which names the secret
    /// by its entry and each form found -- and never by its value, in any
    /// of its forms: the test's own output is one more place a secret must
    /// not reach. A place without its control fails as well: a place read
    /// as empty is no pass.
    #[test]
    fn a_secret_found_is_named_by_its_entry_and_form_and_never_by_its_value() {
        let value: &[u8] = b"the value only its consumer may see";
        let secret = Secret::new("the entry", value);
        let place = [
            b"the control, then ".as_slice(),
            value,
            b" and ",
            atomos_hexadecimal::encode(value).as_bytes(),
        ]
        .concat();
        let said = refused(
            "the place",
            &place,
            b"the control",
            std::slice::from_ref(&secret),
        )
        .expect("a place that holds a secret refused");
        assert!(
            said.contains(
                "the place holds what only its consumer may: the entry (its bytes), the entry \
                 (hexadecimal)"
            ),
            "{said}"
        );
        for (form, bytes) in &secret.forms {
            assert!(
                !said.contains(&*String::from_utf8_lossy(bytes)),
                "the message holds the value as {form}: {said}"
            );
        }
        let said = refused(
            "the empty place",
            b"nothing at all",
            b"the control",
            std::slice::from_ref(&secret),
        )
        .expect("a place without its control refused");
        assert!(
            said.contains("the empty place does not hold the control"),
            "{said}"
        );
        assert_eq!(
            refused(
                "a clean place",
                b"the control alone",
                b"the control",
                std::slice::from_ref(&secret)
            ),
            None
        );
    }

    /// Verifies: REQ-VAULT-66, REQ-VAULT-73, REQ-VAULT-132. Technique: boundary. Oracle: specification.
    ///
    /// A secret's base64 is found in a document that wraps its base64 into
    /// lines, as PEM does at 64 characters with `\n` and MIME at 76 with
    /// `\r\n` (RFC 7468, RFC 2045): a secret of 64 bytes has 85 characters
    /// of its own, more than a line holds, so a line's end always falls
    /// within its form -- at each place it can lie against the encoding's
    /// groups, read in pieces shorter than a line.
    #[test]
    fn a_secret_s_base64_is_found_across_the_lines_pem_and_mime_wrap_it_in() {
        let value: Vec<u8> = (0..64u8).map(|byte| byte.wrapping_mul(37) ^ 0x5C).collect();
        let secret = Secret::new("a key", &value);
        for (width, end) in [(64, "\n"), (76, "\r\n")] {
            for before in 0..3 {
                let encoded = atomos_cryptography::base64::encode(
                    &[vec![0xA5; before], value.clone(), vec![0x5A; 7]].concat(),
                );
                let mut document = format!("-----BEGIN A KEY-----{end}");
                for line in encoded.as_bytes().chunks(width) {
                    document.push_str(&String::from_utf8_lossy(line));
                    document.push_str(end);
                }
                document.push_str("-----END A KEY-----");
                document.push_str(end);
                let needles = needles(b"-----BEGIN A KEY-----", std::slice::from_ref(&secret));
                let searched =
                    occurring(document.as_bytes(), &needles, 16).expect("read from memory");
                // The control, then each form in its order: its bytes, then
                // its base64 after nought, one and two bytes.
                assert!(searched.found[0], "{width}");
                assert!(
                    searched.found[2 + before],
                    "{width} characters a line, after {before} byte(s)"
                );
            }
        }
    }

    /// Verifies: REQ-VAULT-66, REQ-VAULT-73, REQ-VAULT-132. Technique: boundary. Oracle: specification.
    ///
    /// The search the invariant's places are read with finds a needle
    /// wherever it lies against the boundary of two reads -- the one way it
    /// could miss what it is to find: every offset across the boundary, in
    /// reads of one byte, of the needle's length and of more.
    #[test]
    fn a_needle_is_found_wherever_it_lies_against_the_reads() {
        let needle = b"a secret of seventeen";
        let other = b"not here at all";
        for chunk in [1, 2, needle.len() - 1, needle.len(), 64] {
            for at in 0..96 {
                let mut haystack = vec![0u8; 96 + needle.len()];
                haystack[at..at + needle.len()].copy_from_slice(needle);
                let searched = occurring(haystack.as_slice(), &[needle, other], chunk)
                    .expect("read from memory");
                assert_eq!(
                    searched.found,
                    [true, false],
                    "at {at}, read {chunk} at a time"
                );
                assert_eq!(searched.bytes, haystack.len() as u64);
            }
        }
        // Nothing to read holds nothing.
        let searched = occurring(&[][..], &[needle], 8).expect("read");
        assert_eq!((searched.found, searched.bytes), (vec![false], 0));
    }

    /// Verifies: REQ-VAULT-66, REQ-VAULT-73, REQ-VAULT-132. Technique: exhaustive. Oracle: reference.
    ///
    /// A secret's base64 forms are found in the base64 of anything that
    /// holds it, at every place it can lie against the encoding's groups
    /// of three bytes and of every length a group leaves over, encoded by
    /// RFC 4648's encoder (OpenSSL's): none of their characters is decided
    /// by a byte around it.
    #[test]
    fn a_secret_s_base64_forms_are_in_the_base64_of_whatever_holds_it() {
        let secret = b"a secret of seventeen";
        for length in [secret.len() - 2, secret.len() - 1, secret.len()] {
            let value = &secret[..length];
            for before in 0..6 {
                for after in 0..3 {
                    let around = [vec![0xA5; before], value.to_vec(), vec![0x5A; after]].concat();
                    let encoded = atomos_cryptography::base64::encode(&around).into_bytes();
                    let form = base64_within(value, before % 3);
                    assert!(
                        encoded
                            .windows(form.len())
                            .any(|window| window == form.as_slice()),
                        "{length} bytes after {before} and before {after}"
                    );
                    // Nearly the whole secret is in it: a character or two
                    // at either end.
                    assert!(form.len() + 3 >= 4 * length / 3, "{length} after {before}");
                }
            }
        }
    }
}
