// SPDX-License-Identifier: Apache-2.0

//! The authority's name on the system bus, polkit's (polkit(8)), and the
//! bus's policy of it: one definition, which the program takes its name by
//! and the build writes the image's policy and activation file with --
//! the build never links the program.

/// The authority's name on the system bus.
pub const NAME: &str = "org.freedesktop.PolicyKit1";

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
