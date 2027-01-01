// SPDX-License-Identifier: Apache-2.0

//! The SSH host key agent's record, as its main process reads what
//! systemd's store hands it back at a restart (the coordinator's ruling on
//! speed-r15 D-1 (a), 2026-12-31): the boot's identifier and the key's seed,
//! held to the boot it is read at and to the public half the boot's first
//! start wrote. Whatever the store hands back and whatever the file says, a
//! record of another boot counts as none, and a key is served only where it
//! is the one written: never another.
//!
//! The input: the record's 64 bytes; then a byte whose lowest bit says
//! whether it is read at the boot it names or at another; then the public
//! half's file, as text.
//!
//! Checksums: none.

use atomos_keyring::host_key::{BOOT_LENGTH, LENGTH, Recorded, Refused, read};

/// A boot no record of the seeds names.
const ANOTHER: [u8; BOOT_LENGTH] = *b"00000000000000000000000000000000";

/// One run: the record, read at a boot, held to the text.
fn exercise(data: &[u8]) {
    let Some((record, rest)) = data.split_first_chunk::<LENGTH>() else {
        return;
    };
    let Some((&which, written)) = rest.split_first() else {
        return;
    };
    let Some(named) = record.first_chunk::<BOOT_LENGTH>() else {
        return;
    };
    let boot = if which & 1 == 0 { *named } else { ANOTHER };
    let written = String::from_utf8_lossy(written);
    let first: Vec<&str> = written.split_whitespace().take(2).collect();
    match read(record, &boot, &written) {
        Ok(Recorded::AnotherBoot) => assert_ne!(named, &boot, "this boot's record let go of"),
        Ok(Recorded::This(key)) => {
            assert_eq!(named, &boot, "another boot's record served");
            assert_eq!(
                first.join(" "),
                key.line(),
                "a key served that was not written"
            );
            assert_eq!(
                key.record(&boot).expose_secret(),
                record,
                "a key served that is not the record's"
            );
        }
        Err(Refused::AnotherKey { written: said, .. }) => {
            assert_eq!(named, &boot);
            assert_eq!(said, first.join(" "));
        }
        Err(refused) => {
            assert_eq!(named, &boot);
            assert!(matches!(refused, Refused::Unmade), "{refused:?}");
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
