// SPDX-License-Identifier: Apache-2.0

//! The count the velocity brake's ledger anchor was begun at, as the TPM
//! keeps it beside the anchor (decision 0097, amended 2026-12-22).
//!
//! **Why a record.** A counter defined and counted for the first time
//! starts above every count the TPM ever had: the ledger, which asked for
//! the begin (`anchored 0`), cannot record that count before the TPM gives
//! it, and only a writer's pass that keeps the ledger records the anchor
//! above it. Until that pass, a ledger anchored at the begin under a
//! counter that holds a count is either the begin not yet taken up or a
//! copy put back from before it (the security review, finding 3). The
//! record tells them apart, and outlives a restart: a start of the writer
//! that never reaches the program -- a claim's, a sandbox that fails to be
//! set up -- or a power cut between the begin and the next pass leaves it
//! as it was. A mark in memory did not (QA's proof of 2026-12-22).
//!
//! **An ordinary NV index**, [`INDEX`], beside the counter, of
//! [`super::SIZE`] bytes, read and written by its own empty authorization
//! value, as the counter is counted, and no dictionary-attack lockout; not
//! `TPMA_NV_ORDERLY`, whose value a TPM keeps in RAM until an orderly
//! shutdown. **Reset before each begin, filled after it**: the begin takes
//! away the index there -- an earlier begin's -- and defines it unwritten,
//! once a run, before it counts the counter for the first time, and writes
//! the count it reads after ([`super::anchor_read_commands`]); a raise of
//! the counter waits until it is read written. So an unwritten record under
//! a counted counter holds a count nothing raised since: the first. One
//! write each begin -- a machine's first ledger, a TPM cleared -- and a
//! refill after a reset: as few writes as the counter's own begin.
//!
//! **Checked to be the index atomos defines**, by its Name ([`name`]); what
//! is not is named for what it is ([`Error`]) and never read as a count.

use super::{AUTHREAD, AUTHWRITE, COUNT, NO_DA, SIZE, named_as, named_of};

/// The record's handle: the anchor's ([`super::LEDGER_ANCHOR`]) and one, in
/// the owner's range of NV indices.
pub const INDEX: u32 = 0x01A7_0004;

/// Its attributes as it is defined: an ordinary index (`TPM_NT_ORDINARY`,
/// type nought), written and read by its own empty authorization value, as
/// the counter is counted, and no dictionary-attack lockout.
pub const ATTRIBUTES: u32 = AUTHWRITE | AUTHREAD | NO_DA;

/// Where the units leave its public area, as `tpm2_nvreadpublic` says it.
pub const PUBLIC: &str = "first-public";

/// Where the units leave its value, as `tpm2_nvread` writes it, where it
/// was written.
pub const VALUE: &str = "first";

/// The mark the units leave where it is defined and not yet written: a
/// begin whose count is not yet recorded.
pub const UNWRITTEN: &str = "first-unwritten";

/// The mark the units leave where the TPM holds no index at [`INDEX`]: a
/// record read and found absent, told apart from one not read yet.
pub const ABSENT: &str = "first-absent";

/// Where the units leave the step the TPM refused and what `tpm2-tools`
/// said, where it refused the record for as long as they tried.
pub const FAILED: &str = "first-failed";

/// The Name the TPM gives the record, written or not.
#[must_use]
pub fn name(written: bool) -> [u8; 34] {
    named_as(INDEX, ATTRIBUTES, &[], written)
}

/// Why what `tpm2-tools` read is not the record.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The index is another than the record atomos defines.
    #[error(
        "the NV index {INDEX:#010x} is named {found}, and the record atomos defines of the \
         count the velocity brake's ledger anchor was begun at {expected}: another program \
         defined it, and it is not read as the record"
    )]
    Foreign {
        /// The Name the TPM gives it, as hexadecimal.
        found: String,
        /// The record's, as hexadecimal.
        expected: String,
    },
    /// The value is not eight bytes.
    #[error("tpm2_nvread handed {bytes} bytes for the record, which is {SIZE}")]
    Value {
        /// How many it handed.
        bytes: usize,
    },
}

/// The record, from `public` -- what `tpm2_nvreadpublic` said of it -- and
/// `value` -- what `tpm2_nvread` wrote, none where it is unwritten: the
/// count it holds, none where it holds none yet.
///
/// # Errors
///
/// [`Error::Foreign`] where the Name is not the record's, written as
/// `value` says, and [`Error::Value`] where `value` is not [`SIZE`] bytes.
pub fn read(public: &str, value: Option<&[u8]>) -> Result<Option<u64>, Error> {
    let found = named_of(public, INDEX).unwrap_or_default();
    let expected = hex::encode(name(value.is_some()));
    if found != expected {
        return Err(Error::Foreign { found, expected });
    }
    value
        .map(|value| {
            let bytes: [u8; SIZE] = value
                .try_into()
                .map_err(|_| Error::Value { bytes: value.len() })?;
            Ok(u64::from_be_bytes(bytes))
        })
        .transpose()
}

/// The shell functions the anchor's commands call, `$d` their directory,
/// `$i` the counter's handle and `rest` their patience as
/// [`super::anchor_read_commands`] begin: `first_read` leaves what
/// the TPM holds at [`INDEX`] in `$d` -- the mark [`ABSENT`] where it holds
/// nothing there, or its public area ([`PUBLIC`]) and its value ([`VALUE`])
/// or the mark [`UNWRITTEN`], the last file left the one that makes it
/// whole -- and fails where the TPM refused, for the caller to try again;
/// `first_reset` takes away the index there and defines it unwritten, once
/// a run, and fails where the TPM refused. `first_known` tries `first_read`
/// until a patience of its own is spent, and `first_written`, where the
/// record was read unwritten, writes it with the count the counter was read
/// at ([`super::COUNT`]) the same way, and reads it again with
/// `first_known`; each leaves the step and what the TPM said in [`FAILED`]
/// where it gave up. A write whose answer was lost is tried again, which
/// writes the same count.
pub(super) fn functions() -> String {
    format!(
        "r={INDEX:#x}; \
         first_read() {{ rm -f \"$d/{PUBLIC}\" \"$d/{VALUE}\" \"$d/{UNWRITTEN}\" \"$d/{ABSENT}\"; \
         /usr/bin/tpm2_nvreadpublic >\"$d/listed\" 2>\"$d/said\" || return 1; \
         grep -qx \"$r:\" \"$d/listed\" || {{ : >\"$d/{ABSENT}\"; return 0; }}; \
         /usr/bin/tpm2_nvreadpublic \"$r\" >\"$d/{PUBLIC}\" 2>\"$d/said\" || return 1; \
         if grep -q \"[|]written\" \"$d/{PUBLIC}\"; then \
         /usr/bin/tpm2_nvread -C \"$r\" -s {SIZE} -o \"$d/{VALUE}\" \"$r\" 2>\"$d/said\"; \
         else : >\"$d/{UNWRITTEN}\"; fi; }}; \
         reset=; \
         first_reset() {{ [ -z \"$reset\" ] || return 0; \
         /usr/bin/tpm2_nvreadpublic >\"$d/listed\" 2>\"$d/said\" || return 1; \
         if grep -qx \"$r:\" \"$d/listed\"; then \
         /usr/bin/tpm2_nvundefine \"$r\" -C o 2>\"$d/said\" || return 1; fi; \
         /usr/bin/tpm2_nvdefine \"$r\" -C o -s {SIZE} -a {ATTRIBUTES:#x} >/dev/null \
         2>\"$d/said\" && reset=done; }}; \
         first_known() {{ waited=0; pause=1; until first_read; do rest && continue; \
         {{ echo first; cat \"$d/said\"; }} >\"$d/{FAILED}\"; return 1; done; }}; \
         first_written() {{ [ -e \"$d/{UNWRITTEN}\" ] || return 0; waited=0; pause=1; \
         until /usr/bin/tpm2_nvwrite -C \"$r\" -i \"$d/{COUNT}\" \"$r\" 2>\"$d/said\"; do \
         rest && continue; \
         {{ echo first; cat \"$d/said\"; }} >\"$d/{FAILED}\"; return 1; done; first_known; }}; "
    )
}

#[cfg(test)]
mod tests {
    use super::{ATTRIBUTES, Error, INDEX, name, read};

    /// What `tpm2_nvreadpublic` says of the record, its Name `named`.
    fn said(named: &[u8; 34], written: bool) -> String {
        let attributes = if written {
            ATTRIBUTES | 0x2000_0000
        } else {
            ATTRIBUTES
        };
        format!(
            "{INDEX:#x}:\n  name: {}\n  hash algorithm:\n    friendly: sha256\n    value: 0xB\n  \
             attributes:\n    value: {attributes:#x}\n  size: 8\n",
            hex::encode(named)
        )
    }

    /// Verifies: REQ-UPDATE-108. Technique: partition. Oracle: specification (the record at
    /// `0x01A70004`).
    #[test]
    fn the_record_is_an_ordinary_index_beside_the_anchor_read_by_its_own_value() {
        assert_eq!(INDEX, crate::floor::LEDGER_ANCHOR.index + 1);
        assert_eq!(ATTRIBUTES, 0x0204_0004);
        assert_ne!(name(true), name(false));
    }

    /// Verifies: REQ-UPDATE-108. Technique: partition. Oracle: specification.
    #[test]
    fn a_record_reads_as_the_count_it_holds_and_unwritten_as_none() {
        assert_eq!(
            read(&said(&name(true), true), Some(&731u64.to_be_bytes())),
            Ok(Some(731))
        );
        assert_eq!(read(&said(&name(false), false), None), Ok(None));
        assert_eq!(
            read(&said(&name(true), true), Some(&[0; 4])),
            Err(Error::Value { bytes: 4 })
        );
    }

    #[test]
    fn an_index_that_is_not_the_record_is_refused_rather_than_read() {
        // Written, said unwritten; another's Name; none said at all.
        for (public, value) in [
            (said(&name(true), true), None),
            (said(&[0xAB; 34], true), Some(&[0u8; 8][..])),
            (String::new(), Some(&[0u8; 8][..])),
        ] {
            assert!(
                matches!(read(&public, value), Err(Error::Foreign { .. })),
                "{public}"
            );
        }
        let refused = read(&said(&[0xAB; 34], false), None).expect_err("foreign");
        let told = atomos_error::said(&refused);
        assert!(told.contains("another program defined it"), "{told}");
    }
}
