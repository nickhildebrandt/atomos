// SPDX-License-Identifier: Apache-2.0

//! What atomos's own polkit, `atomos-authority`, and the module that lays
//! it into every image (`atomos-modules`' `authority`) share ([decision
//! 0297](../../../docs/decisions/0297-one-protected-dialog-for-every-secret-and-approval.md)
//! point 4): polkit's name on the system bus, the system bus's policy of
//! that name, and where an image holds the authority's table -- held once,
//! so that the build links nothing of the program's library and the two
//! cannot name either two ways (CONTRIBUTING §5d rule 4).
//!
//! ```
//! use atomos_authority_interface::{NAME, TABLE, policy};
//!
//! // The authority's own account alone owns polkit's name; every account
//! // may call it.
//! let written = policy("atomos-authority");
//! assert!(written.contains(&format!("<allow own=\"{NAME}\"/>")));
//! assert!(written.contains(&format!("<allow send_destination=\"{NAME}\"/>")));
//! assert!(TABLE.starts_with("/usr/lib/"));
//! ```

#![forbid(unsafe_code)]

/// The authority's name on the system bus, polkit's.
pub const NAME: &str = "org.freedesktop.PolicyKit1";

/// Where the image's build lays the authority's table, compiled from the
/// image's actions and rules (`atomos_authority_model::table`), on the
/// verified root: the program's one argument, as its unit names it.
pub const TABLE: &str = "/usr/lib/atomos-authority/table.json";

/// The system bus's policy of the authority's name: the account `account`
/// alone may own it, and every account may call it -- who is answered
/// what is the authority's to judge, by the caller's pidfd.
#[must_use]
pub fn policy(account: &str) -> String {
    format!(
        "<!-- Written by atomos: who may own and call the authority's name on the system \
         bus (decision 0297). Changes here are replaced on the next build. -->\n\
         <busconfig>\n\
         \x20 <policy user=\"{account}\">\n\
         \x20   <allow own=\"{NAME}\"/>\n\
         \x20 </policy>\n\
         \x20 <policy context=\"default\">\n\
         \x20   <allow send_destination=\"{NAME}\"/>\n\
         \x20 </policy>\n\
         </busconfig>\n"
    )
}

#[cfg(test)]
mod tests {
    use super::{NAME, TABLE, policy};

    /// Verifies: REQ-SEC-242. Technique: example. Oracle: specification,
    /// polkit(8) and the D-Bus specification's bus configuration: polkit
    /// is `org.freedesktop.PolicyKit1` on the system bus, its account
    /// alone owns the name and every account may call it, and the table
    /// lies on the verified root, below `/usr`.
    #[test]
    fn the_authority_s_own_account_alone_owns_polkit_s_name_and_everyone_may_call_it() {
        assert_eq!(NAME, "org.freedesktop.PolicyKit1");
        let written = policy("atomos-authority");
        assert!(
            written.contains(
                "<policy user=\"atomos-authority\">\n    \
                 <allow own=\"org.freedesktop.PolicyKit1\"/>\n  </policy>"
            ),
            "{written}"
        );
        assert!(
            written.contains(
                "<policy context=\"default\">\n    \
                 <allow send_destination=\"org.freedesktop.PolicyKit1\"/>\n  </policy>"
            ),
            "{written}"
        );
        assert_eq!(written.matches("<allow own=").count(), 1, "{written}");
        assert_eq!(TABLE, "/usr/lib/atomos-authority/table.json");
    }
}
