// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-BUILD-737, REQ-BUILD-736. Technique: fuzz. Oracle: invariant.
//! A reply of SSSD's NSS responder, read by `atomos-accounts` as
//! `libnss_sss.so` and `libsubid_sss.so` read it (roadmap M15.115; §7:
//! every parser boundary): its header, and the body of the version, a
//! user's entry or a user's ranges, the input's first byte choosing which
//! and the next sixteen the header.
//! Whatever answers at the responder's socket -- SSSD, or a process that
//! took its place -- writes these bytes. The reading ends in an answer or a
//! refusal, never in a panic; a body's announced length stays within the
//! bound, a name is a non-empty word without a NUL, and ranges read
//! written again as the responder writes them read back to themselves.
//!
//! Its seeds are Debian 13's own SSSD's replies, recorded
//! (`crates/atomos-accounts/data/sssd/debian-13.tsv`: the version, an
//! entry, no entry, no ranges), and FreeIPA's one range of each kind as
//! SSSD's sources write it. Its input comes from: whatever answers at
//! `/var/lib/sss/pipes/nss`: SSSD, or a process in its place.
//!
//! Checksums: none.

use atomos_accounts::sssd::{self, Command, HEADER, LONGEST_BODY};

/// One run: the header and the body the first byte chooses.
fn exercise(data: &[u8]) {
    let Some((&choice, rest)) = data.split_first() else {
        return;
    };
    let command =
        [Command::Version, Command::PasswdByUid, Command::SubidRanges][usize::from(choice % 3)];
    let Some((header, body)) = rest.split_first_chunk::<HEADER>() else {
        return;
    };
    if let Ok(length) = sssd::body_length(*header, command) {
        assert!(length <= LONGEST_BODY, "a body is read within the bound");
    }
    match command {
        Command::Version => {
            if let Err(sssd::Error::Version(version)) = sssd::agreed(body) {
                assert_ne!(
                    version,
                    sssd::VERSION,
                    "only another version is refused as one"
                );
            }
        }
        Command::PasswdByUid => {
            if let Ok(Some(name)) = sssd::name(body) {
                assert!(
                    !name.is_empty() && !name.contains('\0'),
                    "a name is a word without a NUL"
                );
            }
        }
        Command::SubidRanges => {
            if let Ok(ranges) = sssd::ranges(body) {
                assert!(
                    ranges.uid.len() + ranges.gid.len() < body.len() / 8,
                    "no more ranges than the body holds"
                );
                let mut again = Vec::new();
                for word in [ranges.uid.len(), ranges.gid.len()] {
                    again.extend_from_slice(&u32::try_from(word).unwrap_or(u32::MAX).to_ne_bytes());
                }
                for range in ranges.uid.iter().chain(&ranges.gid) {
                    again.extend_from_slice(&range.first.to_ne_bytes());
                    again.extend_from_slice(&range.count.to_ne_bytes());
                }
                assert_eq!(
                    sssd::ranges(&again),
                    Ok(ranges),
                    "ranges written again read back"
                );
            }
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
