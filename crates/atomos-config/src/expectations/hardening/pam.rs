// SPDX-License-Identifier: Apache-2.0

//! PAM's fallback service, `other`, on every image that carries Linux-PAM:
//! a stack that refuses every service without one of its own, and says so.
//!
//! Linux-PAM reads `/etc/pam.d/other` for every service whose own stack it
//! does not find (pam.d(5)). Debian's, libpam-runtime's, includes Debian's
//! common stacks, whose `auth` begins with `pam_unix.so nullok`: every
//! service name a program asks for without a stack of its own would
//! authenticate by the account's password, an empty one where the field is
//! empty, and open Debian's sessions. So every image laid from Debian's
//! packages has this one in its place (the coordinator's ruling of
//! 2026-12-25 on the systemd recipe, roadmap M24.78, and of 2027-01-01
//! 12:37: "`pam_deny` and `pam_warn`"): each of PAM's four facilities
//! refused, the refusal said to the journal first. A base-line image carries
//! no Linux-PAM (decision 0300; the login daemon replaces it,
//! D-20261227-1044); should one ever carry it, this is its `other` as well.
//! It leaves the images with PAM itself (D-20261226-1701; the blocks
//! pamexit1 to pamexit3).

/// Where Linux-PAM reads the stack of every service without one of its own.
pub const PAM_FALLBACK: &str = "/etc/pam.d/other";

/// Why [`PAM_FALLBACK`] holds [`PAM_FALLBACK_STACK`], as the file's header
/// says it.
pub const PAM_FALLBACK_BECAUSE: &str = "every PAM service without a stack of its own refused, and \
                                        the refusal said to the journal (roadmap M4.353)";

/// The stack of [`PAM_FALLBACK`]: for each of PAM's four facilities --
/// `auth`, `account`, `password` and `session` --, `pam_warn`, which logs
/// the service, the account and the facility asked (`pam_warn(8)`), then
/// `pam_deny`, which fails it (`pam_deny(8)`), each `required`, so that
/// every module of a facility runs and the refusal is said whatever a
/// program calls. The crate's `data/`, where the PAM binding's tests read
/// it too (`atomos-pam`'s, with no edge to this crate).
pub const PAM_FALLBACK_STACK: &str = include_str!("../../../data/pam.d/other");

#[cfg(test)]
mod tests {
    use super::{PAM_FALLBACK, PAM_FALLBACK_STACK};

    /// Verifies: REQ-LOGIN-192. Technique: equivalence partitioning of PAM's
    /// four facilities, each its own class. Oracle: the coordinator's ruling
    /// of 2027-01-01 12:37 ("`pam_deny` and `pam_warn`") and pam.d(5)'s form
    /// of a rule: type, control, module.
    #[test]
    fn every_facility_of_the_fallback_is_said_then_refused() {
        assert_eq!(PAM_FALLBACK, "/etc/pam.d/other");
        // One line a rule, the last ended too: the writer adds no newline
        // to what ends in one, so the audit's bytes are the file's.
        assert!(PAM_FALLBACK_STACK.ends_with('\n'));
        let rules: Vec<Vec<&str>> = PAM_FALLBACK_STACK
            .lines()
            .map(|line| line.split('\t').collect())
            .collect();
        let mut wanted = Vec::new();
        for facility in ["auth", "account", "password", "session"] {
            for module in ["pam_warn.so", "pam_deny.so"] {
                wanted.push(vec![facility, "required", module]);
            }
        }
        assert_eq!(rules, wanted);
    }
}
