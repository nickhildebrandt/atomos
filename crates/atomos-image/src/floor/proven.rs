// SPDX-License-Identifier: Apache-2.0

//! The last version proven and marked good, as the TPM keeps it beside the
//! minimum version (decision 0078, [decision 0094]): what a version is held
//! to at every start, and in the minimum's place while the minimum is ahead
//! of the clock and so not enforced.
//!
//! **An ordinary NV index**, [`INDEX`], beside the counter: the day of that
//! version, counted as the counter counts one ([`super::count`]), in
//! [`super::SIZE`] bytes, most significant first. Not a second counter: a counter defined starts
//! above every count any counter of the TPM ever had, so a TPM whose
//! counters ran ahead -- the case the record exists for -- would start this
//! one ahead too.
//!
//! **Written only under atomos's Secure Boot state** (the review of
//! 2026-12-16, finding 1): its write is authorised by a policy alone
//! (`TPMA_NV_POLICYWRITE`, no `TPMA_NV_AUTHWRITE`), `TPM2_PolicyPCR` over
//! [`PCRS`], PCR 7 -- which the firmware extends, before any system it
//! starts runs, with the Secure Boot state and the authority in `db` that
//! verified each image it started. So a system the firmware starts under
//! another authority -- one Microsoft's UEFI CA signs, a shim, Windows -- or
//! with Secure Boot off, cannot write it: the TPM refuses the write
//! (`TPM_RC_POLICY_FAIL`). What it may still do with the owner's empty
//! authorization is take the index away, or define one of its own at the
//! handle; neither reads as a record ([`read`]): a version is then held by
//! no record, and passes only where a manifest an administrator signed for
//! the machine, still taken, proves it (decision 0094). Root on an atomos
//! the firmware started -- any version, an older one among them -- holds
//! PCR 7 as atomos's and may write it: the counter's own limit.
//!
//! **Written by the raise alone, with a version's day**: once a version is
//! marked good, before the counter is raised ([`record_commands`]),
//! defining it where the TPM holds none and defining it anew where the one
//! there was written under another Secure Boot state. Nothing writes it as
//! none, and the unit that reads the minimum never makes it
//! ([`super::read_commands`]): a TPM gives the first start of a machine and
//! a start after the counter and the record were taken away the same state,
//! so a record of no version -- none there, never written, or nought -- is
//! no record, whatever made it so (decision 0094).
//!
//! **Checked to be the index atomos defines**, by its Name ([`name`]): the
//! handle, the attributes and the policy of the PCR 7 this start measured.
//! What is not is named for what it is ([`Found`], [`Error`]) and never
//! read as a day.
//!
//! [decision 0094]: ../../../../docs/decisions/0094-one-state-model.md

use super::{AUTHREAD, NO_DA, SIZE, WRITTEN, named_as, tries};

/// The record's handle: the counter's ([`super::INDEX`]) and one, in the
/// owner's range of NV indices.
pub const INDEX: u32 = 0x01A7_0002;

/// `TPMA_NV_POLICYWRITE`: written by a policy session alone.
const POLICYWRITE: u32 = 0x0000_0008;

/// Its attributes as it is defined: an ordinary index (`TPM_NT_ORDINARY`,
/// type nought), written by its policy alone and read by its own empty
/// authorization value, and no dictionary-attack lockout.
pub const ATTRIBUTES: u32 = POLICYWRITE | AUTHREAD | NO_DA;

/// The PCRs its write policy is bound to, as `tpm2-tools` names them: PCR 7
/// of the SHA-256 bank, the Secure Boot state and the authorities that
/// verified what the firmware started.
pub const PCRS: &str = "sha256:7";

/// The record's public area under [`super::DIRECTORY`], as
/// `tpm2_nvreadpublic` says it: there where the TPM holds an index at
/// [`INDEX`].
pub const PUBLIC: &str = "proven-public";

/// What `tpm2_nvread` wrote of it under [`super::DIRECTORY`]: there where
/// the index has the attributes of the record, written.
pub const VALUE: &str = "proven";

/// The policy the record is written under on this start, as
/// `tpm2_createpolicy` worked it out of [`PCRS`], under
/// [`super::DIRECTORY`]: the SHA-256 digest of `TPM2_PolicyPCR`.
pub const POLICY: &str = "proven-policy";

/// The mark under [`super::DIRECTORY`] that the TPM holds no index at
/// [`INDEX`]: its own list of NV indices did not name one.
pub const ABSENT: &str = "proven-absent";

/// The record under [`super::DIRECTORY`] of what the TPM refused as the
/// record was read: [`super::Step::Proven`] on its first line, then what
/// `tpm2-tools` said ([`super::refused`]).
pub const FAILED: &str = "proven-failed";

/// What the record is to be written as under [`super::DIRECTORY`], where
/// `atomos-update floor record` found it to be raised: [`written`] of the
/// day of the version marked good.
pub const NEXT: &str = "proven-next";

/// The mark under [`super::DIRECTORY`] that the index at [`INDEX`] is to be
/// taken away and defined anew before [`NEXT`] is written: the one there
/// was written under another Secure Boot state ([`Found::Unbound`]).
pub const REPLACE: &str = "proven-replace";

/// The Name the TPM gives the record written under `policy`, the digest
/// of its write policy -- or, where `written` is false, defined and never
/// written: the handle, the name algorithm, [`ATTRIBUTES`], the policy and
/// [`SIZE`], as for the counter ([`super::name`]).
#[must_use]
pub fn name(policy: &[u8; 32], written: bool) -> [u8; 34] {
    named_as(INDEX, ATTRIBUTES, policy, written)
}

/// Why what `tpm2-tools` read is not the record.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The public area names no index, or not the record's.
    #[error(
        "tpm2_nvreadpublic said nothing of the NV index {INDEX:#010x}, the record of the last \
         version proven beside atomos's minimum version"
    )]
    Unnamed,
    /// The index is another than the one atomos defines.
    #[error(
        "the NV index {INDEX:#010x} is named {found}, and the record atomos defines {expected}: \
         another program defined it, of other attributes or another size, and it is neither \
         read as the last version proven nor written"
    )]
    Foreign {
        /// The Name the TPM gives it, as hexadecimal.
        found: String,
        /// The record's, written under this start's policy, as hexadecimal.
        expected: String,
    },
    /// The value is not eight bytes.
    #[error(
        "tpm2_nvread handed {bytes} bytes for the record of the last version proven, which is {SIZE}"
    )]
    Size {
        /// How many it handed.
        bytes: usize,
    },
    /// The policy worked out is not a SHA-256 digest.
    #[error(
        "tpm2_createpolicy handed {bytes} bytes for the policy the record of the last version \
         proven is written under, which is a SHA-256 digest of 32"
    )]
    Policy {
        /// How many it handed.
        bytes: usize,
    },
    /// The TPM refused to say the record for as long as the unit tried.
    #[error(transparent)]
    Refused(#[from] super::Error),
    /// The unit left nothing of the record: neither its public area, nor
    /// the mark that the TPM holds none, nor a refusal.
    #[error(
        "the unit that reads the minimum left nothing of the record of the last version proven \
         under {}: neither what the TPM holds at {INDEX:#010x}, nor that it holds nothing there, \
         nor what it refused",
        super::DIRECTORY
    )]
    Unleft,
}

/// The record, as `tpm2-tools` read it: [`read`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Record {
    /// The count of the day of the last version proven and marked good, as
    /// the counter counts one; nought for none, which no version is of.
    pub count: u64,
}

impl Record {
    /// The day number -- days since 1970-01-01 -- of the last version
    /// proven and marked good; none for a record of nought, which is no
    /// record (decision 0094).
    #[must_use]
    pub fn day(self) -> Option<i64> {
        (self.count > 0).then(|| super::day(self.count))
    }
}

/// What the TPM holds at [`INDEX`] that is of the record's attributes and
/// size ([`read`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Found {
    /// The record, written under this start's policy.
    Record(Record),
    /// Defined under this start's policy, and never written: no record.
    Unwritten,
    /// Of its attributes and size, under another policy: written, or
    /// defined, under another Secure Boot state -- the firmware's `db` or
    /// `dbx` changed, Secure Boot switched, or another system that defined
    /// it of the record's shape -- and what it holds is trusted by nothing.
    /// No record; the next raise takes it away and defines it anew.
    Unbound,
}

/// What `public` -- what `tpm2_nvreadpublic` says of [`INDEX`] -- names,
/// held to [`name`] of `policy` -- the digest of `TPM2_PolicyPCR` over
/// [`PCRS`] on this start, as `tpm2_createpolicy` wrote it -- and `value`,
/// what `tpm2_nvread` wrote of it where it read it.
///
/// # Errors
///
/// [`Error::Policy`] where `policy` is not a SHA-256 digest;
/// [`Error::Unnamed`] where `public` names no Name of the index;
/// [`Error::Foreign`] where the index is not of the record's attributes and
/// size; and [`Error::Size`] where the record's `value` is not [`SIZE`]
/// bytes, or was not read.
pub fn read(public: &str, policy: &[u8], value: Option<&[u8]>) -> Result<Found, Error> {
    let policy: &[u8; 32] = policy.try_into().map_err(|_| Error::Policy {
        bytes: policy.len(),
    })?;
    let found = super::named_of(public, INDEX).ok_or(Error::Unnamed)?;
    if found == hex::encode(name(policy, true)) {
        let value = value.unwrap_or_default();
        let bytes: [u8; SIZE] = value
            .try_into()
            .map_err(|_| Error::Size { bytes: value.len() })?;
        return Ok(Found::Record(Record {
            count: u64::from_be_bytes(bytes),
        }));
    }
    if found == hex::encode(name(policy, false)) {
        return Ok(Found::Unwritten);
    }
    let shaped = super::field_of(public, INDEX, "attributes", "value")
        .and_then(|value| u32::from_str_radix(value.trim_start_matches("0x"), 16).ok())
        .is_some_and(|attributes| attributes & !WRITTEN == ATTRIBUTES)
        && super::field_of(public, INDEX, "size", "").as_deref() == Some("8");
    if shaped {
        return Ok(Found::Unbound);
    }
    Err(Error::Foreign {
        found,
        expected: hex::encode(name(policy, true)),
    })
}

/// What the record is written as for the count `count`: its [`SIZE`] bytes,
/// most significant first.
#[must_use]
pub fn written(count: u64) -> [u8; SIZE] {
    count.to_be_bytes()
}

/// The shell functions both units' commands read and make the record by,
/// after [`tries`]: `pol` works out the policy the record is written under
/// on this start into [`POLICY`], in a trial session -- which
/// `tpm2_createpolicy` 5.7 leaves loaded: the kernel's resource manager
/// flushes it as the tool closes the device, and a TPM reached without one
/// would run out of room for sessions after three (`TPM_RC_SESSION_MEMORY`,
/// seen with swtpm), so the sessions loaded are flushed after it -- the
/// resource manager shows a process its own alone; `prove` leaves what the TPM holds at
/// [`INDEX`] -- by the list of NV indices in `$d/listed` -- in the
/// directory: the mark that it holds none ([`ABSENT`]), or its public area
/// ([`PUBLIC`]) and, where it has the record's attributes and was written,
/// its value ([`VALUE`]); it fails where the TPM refused, for the caller
/// to try again.
pub(super) fn functions() -> String {
    format!(
        "pol() {{ /usr/bin/tpm2_createpolicy --policy-pcr -l {PCRS} -L \"$d/{POLICY}\" \
         >/dev/null 2>\"$d/said\" || return 1; /usr/bin/tpm2_flushcontext -l >/dev/null 2>&1; \
         return 0; }}; \
         prove() {{ rm -f \"$d/{ABSENT}\" \"$d/{PUBLIC}\" \"$d/{VALUE}\"; pol || return 1; \
         if ! grep -qx \"$p:\" \"$d/listed\"; then : >\"$d/{ABSENT}\"; return 0; fi; \
         /usr/bin/tpm2_nvreadpublic \"$p\" >\"$d/{PUBLIC}\" 2>\"$d/said\" || return 1; \
         grep -qx \"    value: {written:#x}\" \"$d/{PUBLIC}\" || return 0; \
         /usr/bin/tpm2_nvread -C \"$p\" -s {SIZE} -o \"$d/{VALUE}\" \"$p\" 2>\"$d/said\"; }}; ",
        written = ATTRIBUTES | WRITTEN,
    )
}

/// The commands the unit that raises the minimum runs before it raises it,
/// `directory` where `atomos-update floor record` left [`NEXT`] -- or did
/// not, where the record is not to be raised -- trying for `patience`
/// seconds ([`super::RAISE_PATIENCE`]): the index at [`INDEX`] taken away
/// first where the program left [`REPLACE`] -- written under another Secure
/// Boot state -- the record defined under this start's policy where the TPM
/// holds none, and written under it; then read back into `directory` as the
/// unit that reads the minimum reads it, a refusal left in [`FAILED`]. Only
/// an index the program read as the record, or one it defined, is written:
/// another program's is never touched, as `floor record` leaves nothing for
/// one. A record the TPM refuses until the patience is spent is said as a
/// warning, and the raise goes on: a version is held to the record before
/// it, and the next start writes it. POSIX `sh`; `tpm2-tools` told the TPM
/// by `TPM2TOOLS_TCTI`.
#[must_use]
pub fn record_commands(directory: &str, patience: u32) -> String {
    format!(
        "{}{}\
         [ -f \"$d/{NEXT}\" ] || exit 0; \
         while :; do \
         step=list; \
         if /usr/bin/tpm2_nvreadpublic >\"$d/listed\" 2>\"$d/said\"; then \
         if ! grep -qx \"$p:\" \"$d/listed\"; then \
         step=define; \
         pol && /usr/bin/tpm2_nvdefine \"$p\" -C o -s {SIZE} -a {ATTRIBUTES:#x} \
         -L \"$d/{POLICY}\" >/dev/null 2>\"$d/said\" && continue; \
         elif [ -f \"$d/{REPLACE}\" ]; then \
         step=replace; \
         /usr/bin/tpm2_nvundefine \"$p\" -C o 2>\"$d/said\" && rm -f \"$d/{REPLACE}\" && continue; \
         else \
         step=write; \
         /usr/bin/tpm2_nvwrite -C \"$p\" -P pcr:{PCRS} -i \"$d/{NEXT}\" \"$p\" 2>\"$d/said\" \
         && break; \
         fi; \
         fi; \
         rest && continue; \
         echo \"<4>atomos-update: the TPM refused to $step the record of the last version \
         proven for {patience} seconds of tries, and a version is held to the record before \
         it: $(cat \"$d/said\")\" >&2; \
         break; \
         done; \
         rm -f \"$d/{NEXT}\" \"$d/{REPLACE}\" \"$d/{FAILED}\"; \
         while :; do \
         /usr/bin/tpm2_nvreadpublic >\"$d/listed\" 2>\"$d/said\" && prove && break; \
         rest && continue; \
         {{ echo {proven}; cat \"$d/said\"; }} >\"$d/{FAILED}\"; \
         break; \
         done; \
         rm -f \"$d/said\" \"$d/listed\"; \
         exit 0",
        tries(super::INDEX, directory, patience),
        functions(),
        proven = super::Step::Proven.word(),
    )
}

#[cfg(test)]
mod tests {
    use super::{Error, Found, INDEX, Record, name, read, written};

    /// The policy swtpm 0.7 and `tpm2_createpolicy` 5.7 work out of PCR 7
    /// of the SHA-256 bank at its first value, all noughts -- a TPM no
    /// firmware measured into.
    const POLICY: [u8; 32] = [
        0x8B, 0x56, 0x82, 0xD8, 0x1B, 0x29, 0x43, 0x5D, 0x08, 0xD7, 0x92, 0x78, 0x15, 0x06, 0x11,
        0xDC, 0x7E, 0x59, 0x23, 0xB2, 0xFE, 0xFC, 0xCE, 0x68, 0x4A, 0x09, 0x57, 0x7B, 0x40, 0x13,
        0x0A, 0x8B,
    ];

    /// What `tpm2_nvreadpublic` 5.7 says of the record of `attributes`
    /// named `named`.
    fn said(named: &[u8; 34], attributes: u32) -> String {
        format!(
            "{INDEX:#x}:\n  name: {}\n  hash algorithm:\n    friendly: sha256\n    value: \
             0xB\n  attributes:\n    friendly: policywrite|authread|no_da|written\n    value: \
             {attributes:#x}\n  size: 8\n  authorization policy: {}\n",
            hex::encode(named),
            hex::encode_upper(POLICY)
        )
    }

    /// Verifies: REQ-UPDATE-85. Technique: partition. Oracle: reference (the Names swtpm 0.7 gave
    /// the record).
    #[test]
    fn the_record_is_an_ordinary_index_beside_the_counter_written_by_its_policy() {
        assert_eq!(INDEX, super::super::INDEX + 1);
        // Its type nought: an ordinary index, which holds what it is
        // written; the counter's type is one. Written by its policy alone.
        assert_eq!(super::ATTRIBUTES & 0xF0, 0);
        assert_eq!(super::super::ATTRIBUTES & 0xF0, 0x10);
        assert_eq!(super::ATTRIBUTES, 0x0204_0008);
        assert_eq!(
            super::ATTRIBUTES & 0x4,
            0,
            "never by its authorization value"
        );
        // The Names swtpm 0.7 gave it, defined under POLICY and written,
        // and before it was written.
        assert_eq!(
            hex::encode(name(&POLICY, true)),
            "000b991b7d4b137000992fd2f43079591bcea5a3f4f3ca43cba1b33ba8f56e953641"
        );
        assert_eq!(
            hex::encode(name(&POLICY, false)),
            "000b8f661d2514352792e887b46016d2a1c60845563fb292c53016746d096d253314"
        );
    }

    /// Verifies: REQ-UPDATE-86, REQ-UPDATE-85. Technique: partition. Oracle: specification.
    #[test]
    fn a_record_reads_as_the_day_it_holds_and_none_as_none() {
        let public = said(&name(&POLICY, true), 0x2204_0008);
        let day = super::super::EPOCH_DAY + 346;
        let count = super::super::count(day);
        let read_as = |value: &[u8]| read(&public, &POLICY, Some(value));
        assert_eq!(
            read_as(&written(count)),
            Ok(Found::Record(Record { count }))
        );
        assert_eq!(Record { count }.day(), Some(day));
        assert_eq!(Record { count: 0 }.day(), None);
        assert_eq!(read_as(&[0; 7]), Err(Error::Size { bytes: 7 }));
        // Named as written, and its value not read: refused, never none.
        assert_eq!(read(&public, &POLICY, None), Err(Error::Size { bytes: 0 }));
    }

    /// Verifies: REQ-UPDATE-86. Technique: partition. Oracle: specification.
    #[test]
    fn an_index_of_the_record_s_shape_under_another_policy_is_no_record() {
        // Defined under this start's policy and never written.
        let unwritten = said(&name(&POLICY, false), 0x0204_0008);
        assert_eq!(read(&unwritten, &POLICY, None), Ok(Found::Unwritten));
        // Written under another Secure Boot state: PCR 7 another.
        let mut other = POLICY;
        other[0] ^= 1;
        let unbound = said(&name(&other, true), 0x2204_0008);
        assert_eq!(
            read(&unbound, &POLICY, Some(&written(400))),
            Ok(Found::Unbound)
        );
        // And never written there.
        let unbound = said(&name(&other, false), 0x0204_0008);
        assert_eq!(read(&unbound, &POLICY, None), Ok(Found::Unbound));
    }

    /// Verifies: REQ-UPDATE-86. Technique: partition. Oracle: specification.
    #[test]
    fn an_index_that_is_not_the_record_is_refused_rather_than_read() {
        // The counter's attributes at the record's handle: another kind.
        let counter = said(&super::super::name(), 0x2204_0014);
        let Err(Error::Foreign { found, expected }) = read(&counter, &POLICY, Some(&written(1)))
        else {
            panic!("read");
        };
        assert_eq!(found, hex::encode(super::super::name()));
        assert_eq!(expected, hex::encode(name(&POLICY, true)));
        // Written by its authorization value, as the record was before the
        // review: anybody's to write lower, so refused.
        let open = said(&[0; 34], 0x2204_0004);
        assert!(matches!(
            read(&open, &POLICY, Some(&written(1))),
            Err(Error::Foreign { .. })
        ));
        // Of the record's attributes and another size.
        let larger = said(&[0; 34], 0x2204_0008).replace("size: 8", "size: 16");
        assert!(matches!(
            read(&larger, &POLICY, None),
            Err(Error::Foreign { .. })
        ));
        // Attributes that are no number.
        let garbled = said(&[0; 34], 0x2204_0008).replace("0x22040008", "0xZZ");
        assert!(matches!(
            read(&garbled, &POLICY, None),
            Err(Error::Foreign { .. })
        ));
        assert_eq!(read("", &POLICY, None), Err(Error::Unnamed));
        assert_eq!(
            read(&format!("{INDEX:#x}:\n  size: 8\n"), &POLICY, None),
            Err(Error::Unnamed)
        );
        assert_eq!(
            read(&counter, &POLICY[..31], None),
            Err(Error::Policy { bytes: 31 })
        );
        for error in [
            Error::Unnamed,
            Error::Size { bytes: 3 },
            Error::Policy { bytes: 3 },
            Error::Unleft,
            Error::Foreign {
                found: "00".to_owned(),
                expected: "11".to_owned(),
            },
        ] {
            let text = error.to_string();
            assert!(
                text.contains("0x01a70002") || text.contains("3 bytes"),
                "{text}"
            );
        }
        let refused = Error::from(super::super::refused("proven\nERROR: (0x923)\n"));
        assert!(
            refused
                .to_string()
                .contains("the record of the last version proven"),
            "{refused}"
        );
    }

    /// Verifies: REQ-UPDATE-85, REQ-UPDATE-91, REQ-UPDATE-82. Technique: partition.
    /// Oracle: specification (the `tpm2-tools` commands).
    #[test]
    fn the_record_is_written_only_where_it_is_to_be_raised_under_its_policy_and_read_back() {
        let commands = super::record_commands("/run/x", 300);
        assert!(commands.contains("p=0x1a70002; "), "{commands}");
        assert!(
            commands.contains("[ -f \"$d/proven-next\" ] || exit 0; "),
            "{commands}"
        );
        // Written by PCR 7's policy, defined under it, and taken away
        // first only where the program said so.
        for asked in [
            "/usr/bin/tpm2_nvwrite -C \"$p\" -P pcr:sha256:7 -i \"$d/proven-next\" \"$p\" \
             2>\"$d/said\" && break;",
            "pol && /usr/bin/tpm2_nvdefine \"$p\" -C o -s 8 -a 0x2040008 -L \
             \"$d/proven-policy\" ",
            "elif [ -f \"$d/proven-replace\" ]; then step=replace; /usr/bin/tpm2_nvundefine \
             \"$p\" -C o 2>\"$d/said\" && rm -f \"$d/proven-replace\" && continue; ",
            "/usr/bin/tpm2_createpolicy --policy-pcr -l sha256:7 -L \"$d/proven-policy\" \
             >/dev/null 2>\"$d/said\" || return 1; /usr/bin/tpm2_flushcontext -l ",
            // Read back as the unit that reads the minimum reads it.
            "/usr/bin/tpm2_nvreadpublic >\"$d/listed\" 2>\"$d/said\" && prove && break; ",
            "{ echo proven; cat \"$d/said\"; } >\"$d/proven-failed\"; ",
            "grep -qx \"    value: 0x22040008\" \"$d/proven-public\" || return 0; ",
        ] {
            assert!(commands.contains(asked), "{asked}: {commands}");
        }
        assert!(commands.contains("<4>atomos-update: the TPM refused to $step"));
        assert!(commands.ends_with("exit 0"), "{commands}");
        // Not a single quote, which the unit's command line wraps them in,
        // and no backslash, which systemd would read as an escape.
        assert!(!commands.contains(['\'', '\\']), "{commands}");
    }
}
