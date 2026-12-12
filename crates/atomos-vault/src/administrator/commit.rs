// SPDX-License-Identifier: Apache-2.0

//! A Git commit, signed with SSH: who signed it, and whether that is an
//! administrator of the project (decision 0057). What the Management
//! Server's push hook (M9.21) and `atomos publish` ask of every new commit.
//!
//! A commit is read as Git stores it and `git cat-file commit` prints it:
//! header lines, a blank line, the message. Git's SSH signing puts the
//! armoured signature into the header `gpgsig`, its lines after the first
//! each indented by a space, and signs the commit as it is without that
//! header -- which is what is checked here, for the namespace `git`.

use super::signature::Signature;
use super::{Administrator, Day, Error};

/// The header a commit's signature is in.
const HEADER: &str = "gpgsig";

/// The namespace Git signs commits for.
const NAMESPACE: &str = "git";

/// A commit, read: what was signed, its signature, and when it says it was
/// committed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Commit {
    /// The commit without its signature's header: what the signature is
    /// over.
    signed: Vec<u8>,
    /// The signature, armoured, where there is one.
    signature: Option<String>,
    /// The committer's time, in seconds since 1970.
    committed: i64,
}

impl Commit {
    /// A commit object as Git stores it, without the object's own header.
    ///
    /// # Errors
    ///
    /// [`Error::Commit`] for bytes that are no commit: no blank line after
    /// the header, no committer, a header line that is not text.
    pub fn read(object: &[u8]) -> Result<Self, Error> {
        let refused = |why: &str| Error::Commit {
            why: why.to_owned(),
        };
        let mut signed = Vec::with_capacity(object.len());
        let mut signature: Option<String> = None;
        let mut committed = None;
        let mut in_signature = false;
        let mut rest = object;
        loop {
            let Some(end) = rest.iter().position(|byte| *byte == b'\n') else {
                return Err(refused("its header does not end in a blank line"));
            };
            let (line, after) = rest.split_at(end + 1);
            rest = after;
            if line == b"\n" {
                signed.extend_from_slice(line);
                signed.extend_from_slice(rest);
                break;
            }
            let text = std::str::from_utf8(&line[..end])
                .map_err(|_| refused("a line of its header is not text"))?;
            if let Some(continued) = text.strip_prefix(' ') {
                if let (true, Some(signature)) = (in_signature, signature.as_mut()) {
                    signature.push('\n');
                    signature.push_str(continued);
                    continue;
                }
                signed.extend_from_slice(line);
                continue;
            }
            in_signature = false;
            if let Some(first) = text
                .strip_prefix(HEADER)
                .and_then(|rest| rest.strip_prefix(' '))
            {
                if signature.is_some() {
                    return Err(refused("it carries two signatures"));
                }
                signature = Some(first.to_owned());
                in_signature = true;
                continue;
            }
            if let Some(committer) = text.strip_prefix("committer ") {
                committed = Some(time(committer).ok_or_else(|| {
                    refused("its committer line does not end in a time and a zone")
                })?);
            }
            signed.extend_from_slice(line);
        }
        Ok(Self {
            signed,
            signature,
            committed: committed.ok_or_else(|| refused("it names no committer"))?,
        })
    }

    /// When it says it was committed, in seconds since 1970: what a
    /// signature on it is judged at where nothing else is asked.
    #[must_use]
    pub fn committed(&self) -> i64 {
        self.committed
    }

    /// The administrator of `administrators` whose signature it carries,
    /// checked: made for Git, over this commit, with a key that signs on
    /// `day` -- the day it is judged at: the push hook's today, or the day
    /// it says it was committed, for a commit read from history.
    ///
    /// # Errors
    ///
    /// [`Error::Commit`] for one that carries no signature; [`Error::Signature`]
    /// for one that does not verify; [`Error::Signer`] for a key no
    /// administrator holds; [`Error::Expired`] for one that does not sign
    /// on `day`.
    pub fn signer<'a>(
        &self,
        administrators: &'a [Administrator],
        day: Day,
    ) -> Result<&'a Administrator, Error> {
        let Some(armoured) = &self.signature else {
            return Err(Error::Commit {
                why: "it is not signed, and every commit of the project is signed by an \
                      administrator (decision 0057)"
                    .to_owned(),
            });
        };
        let signature = Signature::read(armoured)?;
        signature.verify(NAMESPACE, &self.signed)?;
        let administrator = administrators
            .iter()
            .find(|administrator| &administrator.key == signature.signer())
            .ok_or_else(|| Error::Signer {
                fingerprint: signature.signer().fingerprint(),
            })?;
        administrator.signs_on(day)?;
        Ok(administrator)
    }
}

/// The seconds of a committer line, `Name <mail> 1765000000 +0100`: the
/// next-to-last word, after the address.
fn time(committer: &str) -> Option<i64> {
    let (_, after) = committer.rsplit_once('>')?;
    let mut words = after.split_ascii_whitespace();
    let (Some(seconds), Some(zone), None) = (words.next(), words.next(), words.next()) else {
        return None;
    };
    let zoned = zone.len() == 5
        && (zone.starts_with('+') || zone.starts_with('-'))
        && zone[1..].bytes().all(|byte| byte.is_ascii_digit());
    zoned.then(|| seconds.parse().ok()).flatten()
}

#[cfg(test)]
mod tests {
    use super::{Commit, time};
    use crate::administrator::{Administrator, Day, Error, PrivateKey, Signature};

    const UNSIGNED: &[u8] = b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
author A U Thor <author@example.com> 1765500000 +0100\n\
committer C O Mitter <committer@example.com> 1765500000 +0100\n\
\n\
the message\n";

    fn administrator(key: &PrivateKey, created: &str, expires: &str) -> Administrator {
        Administrator {
            name: "nick".to_owned(),
            key: key.public().expect("public"),
            created: created.parse().expect("a day"),
            expires: expires.parse().expect("a day"),
        }
    }

    /// `object` signed by `key` as Git signs it: the signature's header put
    /// after the committer's, its lines indented by a space.
    fn signed(object: &[u8], key: &PrivateKey) -> Vec<u8> {
        let signature = Signature::made(key, "git", object)
            .expect("signed")
            .to_string();
        let text = std::str::from_utf8(object).expect("text");
        let (header, message) = text.split_once("\n\n").expect("a header");
        let indented = signature.lines().collect::<Vec<_>>().join("\n ");
        format!("{header}\ngpgsig {indented}\n\n{message}").into_bytes()
    }

    #[test]
    fn a_commit_an_administrator_signed_names_them() {
        let key = PrivateKey::generate().expect("a key");
        let list = [administrator(&key, "2025-12-01", "2026-12-01")];
        let commit = Commit::read(&signed(UNSIGNED, &key)).expect("a commit");
        assert_eq!(commit.committed(), 1_765_500_000);
        let on = Day::at(commit.committed());
        assert_eq!(commit.signer(&list, on).expect("signed").name, "nick");
        // What was signed is the commit without the signature's lines.
        assert_eq!(commit.signed, UNSIGNED);
    }

    #[test]
    fn a_commit_changed_unsigned_or_signed_by_another_is_refused() {
        let key = PrivateKey::generate().expect("a key");
        let other = PrivateKey::generate().expect("another");
        let list = [administrator(&key, "2025-12-01", "2026-12-01")];
        let on = Day::at(1_765_500_000);

        let unsigned = Commit::read(UNSIGNED).expect("a commit");
        assert!(
            matches!(unsigned.signer(&list, on), Err(Error::Commit { why }) if why.contains("not signed"))
        );

        let changed = String::from_utf8(signed(UNSIGNED, &key))
            .expect("text")
            .replace("the message", "another message");
        let changed = Commit::read(changed.as_bytes()).expect("a commit");
        assert!(matches!(
            changed.signer(&list, on),
            Err(Error::Signature { .. })
        ));

        let foreign = Commit::read(&signed(UNSIGNED, &other)).expect("a commit");
        assert!(matches!(
            foreign.signer(&list, on),
            Err(Error::Signer { fingerprint }) if fingerprint.starts_with("SHA256:")
        ));
    }

    #[test]
    fn a_key_signs_nothing_after_it_expires_nor_before_it_was_made() {
        let key = PrivateKey::generate().expect("a key");
        let list = [administrator(&key, "2025-12-13", "2025-12-14")];
        let commit = Commit::read(&signed(UNSIGNED, &key)).expect("a commit");
        // Committed on 2025-12-12, the day before the key was made.
        assert!(matches!(
            commit.signer(&list, Day::at(commit.committed())),
            Err(Error::Expired { .. })
        ));
        assert!(
            commit
                .signer(&list, "2025-12-13".parse().expect("a day"))
                .is_ok()
        );
        // The day it expires it signs nothing any more.
        let refused = commit
            .signer(&list, "2025-12-14".parse().expect("a day"))
            .expect_err("expired");
        assert!(refused.to_string().contains("2025-12-14"), "{refused}");
    }

    #[test]
    fn bytes_that_are_no_commit_say_what_is_missing() {
        let key = PrivateKey::generate().expect("a key");
        let twice = String::from_utf8(signed(UNSIGNED, &key)).expect("text");
        let (head, tail) = twice.split_once("\n\n").expect("a header");
        let gpgsig = head
            .lines()
            .skip_while(|line| !line.starts_with("gpgsig"))
            .collect::<Vec<_>>()
            .join("\n");
        let twice = format!("{head}\n{gpgsig}\n\n{tail}");
        for (object, said) in [
            (&b"tree 1\nno end"[..], "blank line"),
            (b"tree \xff\n\nmessage", "not text"),
            (b"tree 1\n\nmessage", "no committer"),
            (b"committer someone <x> soon +0100\n\n", "time and a zone"),
            (twice.as_bytes(), "two signatures"),
        ] {
            let refused = Commit::read(object).expect_err(said);
            assert!(
                matches!(&refused, Error::Commit { why } if why.contains(said)),
                "{said}: {refused}"
            );
        }
    }

    #[test]
    fn a_header_continued_outside_the_signature_is_signed_as_it_is() {
        // A merged tag's lines are continued as a signature's are, and stay.
        let object = b"tree 1\nmergetag object 2\n type commit\ncommitter C <c> 1 +0000\n\nm\n";
        let commit = Commit::read(object).expect("a commit");
        assert_eq!(commit.signed, object);
        assert_eq!(commit.committed(), 1);
    }

    #[test]
    fn a_committer_s_time_is_its_seconds_before_a_zone() {
        assert_eq!(
            time("C O Mitter <c@example.com> 1765500000 +0100"),
            Some(1_765_500_000)
        );
        assert_eq!(time("C <c> 5 -0530"), Some(5));
        for line in [
            "no address 5 +0100",
            "C <c> 5",
            "C <c> 5 +01",
            "C <c> 5 0100x",
            "C <c> 5 +01a0",
            "C <c> five +0100",
            "C <c> 5 +0100 more",
        ] {
            assert_eq!(time(line), None, "{line}");
        }
    }
}
