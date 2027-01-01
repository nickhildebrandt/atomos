// SPDX-License-Identifier: Apache-2.0

//! `.pcrsig`, the signed policies a UKI carries (decision 0065): the one
//! type of systemd-measure's short JSON of the SHA-256 bank, which the
//! image's build writes (`atomos_image::pcr::written`) and the machine
//! reads (`atomos_tpm::policy::SignedPolicy::read`), so that what one side
//! writes and the other reads cannot be two forms of the file.
//!
//! The members stand in systemd-measure's order, which a writer keeps: a
//! struct's members are written in the order they are declared. Each is
//! read with its members and no other: a member renamed or added on one
//! side is refused on the other at once, in this module's own test, never
//! first on a machine whose sealed secrets then stay shut.
//!
//! No member is passed over unread: `atomos-json` passes over the value of
//! a member it is not asked for without holding it to what it holds a
//! value it reads to -- a string UTF-8 (RFC 8259 §8.1), a `\u` escape a
//! Unicode scalar value, alone or as a surrogate pair (§8.2), a number
//! within its type --, and would read a file its own `Value` refuses.

/// `.pcrsig` as systemd-measure writes it in short JSON: the signed
/// policies of the SHA-256 bank, and no other bank or member.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Measured {
    /// The SHA-256 bank's.
    pub sha256: Vec<MeasuredPolicy>,
}

/// One signed policy of the bank: its four members, in systemd-measure's
/// order, and no other.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeasuredPolicy {
    /// The PCRs it is for.
    pub pcrs: Vec<u8>,
    /// The key's fingerprint, hexadecimal: SHA-256 of its public half as
    /// PKCS #1 writes it.
    pub pkfp: String,
    /// The approved policy, hexadecimal.
    pub pol: String,
    /// The signature, base64.
    pub sig: String,
}

#[cfg(test)]
mod tests {
    use super::{Measured, MeasuredPolicy};

    /// A `.pcrsig` of one policy for PCR 11, as systemd-measure 257 wrote
    /// one: its members in its order.
    const WRITTEN: &str =
        "{\"sha256\":[{\"pcrs\":[11],\"pkfp\":\"aa\",\"pol\":\"bb\",\"sig\":\"cc\"}]}";

    /// Verifies: REQ-TPM-3. Technique: round trip. Oracle: reference
    /// (systemd-measure 257's short JSON, its member order).
    #[test]
    fn a_pcrsig_reads_back_with_its_members_in_systemd_measure_s_order() {
        let measured = Measured {
            sha256: vec![MeasuredPolicy {
                pcrs: vec![11],
                pkfp: "aa".to_owned(),
                pol: "bb".to_owned(),
                sig: "cc".to_owned(),
            }],
        };
        let written = atomos_json::to_vec(&measured).expect("written");
        assert_eq!(String::from_utf8_lossy(&written), WRITTEN);
        let read: Measured = atomos_json::from_slice(&written).expect("read");
        assert_eq!(read, measured);
    }

    /// Verifies: REQ-TPM-3. Technique: partition. Oracle: specification
    /// (systemd-measure's members, and no other).
    #[test]
    fn a_member_of_another_name_or_a_bank_more_is_refused() {
        // Partition: a member renamed in a policy, a member more in a
        // policy, another bank beside the SHA-256 one, a member missing.
        for refused in [
            WRITTEN.replace("\"pol\"", "\"policy\""),
            WRITTEN.replace("\"sig\":\"cc\"", "\"sig\":\"cc\",\"more\":1"),
            WRITTEN.replace("{\"sha256\"", "{\"sha1\":[],\"sha256\""),
            WRITTEN.replace(",\"sig\":\"cc\"", ""),
        ] {
            assert!(
                atomos_json::from_slice::<Measured>(refused.as_bytes()).is_err(),
                "{refused}"
            );
        }
    }
}
