// SPDX-License-Identifier: Apache-2.0

//! The browser an image carries: Chromium, by Debian's packages, and the one
//! way any module installs it -- a kiosk that shows a page, and a desktop
//! session, whose pages open in it.
//!
//! Chromium carries American English itself; its other languages,
//! `chromium-l10n`, come always beside it (the owner, 2026-12-20), so that
//! a person who changes the page's language, or a page that asks for its
//! own, finds it, whatever the machine's locale says.
//!
//! Every module that installs it gives it atomos's managed policy
//! ([`policy`]) beside its own: no NTLM.

/// The browser's package.
pub const PACKAGE: &str = "chromium";

/// What the browser is installed as: the browser, and Chromium in every
/// language but American English.
pub const PACKAGES: [&str; 2] = [PACKAGE, "chromium-l10n"];

/// The policy every image's browser is given as the administrator's,
/// beside a module's own: what Chromium reads at every start from
/// `/etc/chromium/policies/managed`, whichever build of it the image
/// carries.
pub const POLICY: &str = "/etc/chromium/policies/managed/atomos.json";

/// The HTTP authentication schemes the browser answers a server with:
/// Basic and Digest, never NTLM -- which Chromium builds in with no switch
/// to leave it out, so a policy turns it off (decision 0300, point 3) --
/// nor Negotiate, Kerberos's, which atomos does not build (`use_kerberos`,
/// the chromium recipe).
pub const AUTH_SCHEMES: &str = "basic,digest";

/// The policy's file: a JSON object, which takes no comment, so the file
/// is the policy and nothing else.
#[must_use]
pub fn policy() -> crate::systemfile::SystemFile {
    crate::systemfile::SystemFile {
        path: POLICY.to_owned(),
        contents: format!("{{\n  \"AuthSchemes\": \"{AUTH_SCHEMES}\"\n}}\n"),
        because: "how the browser authenticates to a server: never by NTLM (browser)".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::{AUTH_SCHEMES, POLICY, policy};

    /// Requirement: every image's browser is given the schemes it may
    /// authenticate to a server by, and NTLM is none of them (decision
    /// 0300, point 3: NTLM inside Chromium, which has no build switch for
    /// it, turned off by policy; brief chromiumbuild). Technique: the
    /// policy's file read as JSON, as Chromium reads a managed policy.
    /// Oracle: Chromium's policy `AuthSchemes`, a comma-separated list of
    /// the schemes among `basic`, `digest`, `ntlm` and `negotiate`.
    #[test]
    fn the_browser_authenticates_by_basic_and_digest_alone() {
        let file = policy();
        assert_eq!(file.path, POLICY);
        assert!(POLICY.starts_with("/etc/chromium/policies/managed/"));
        let read: atomos_json::Value =
            atomos_json::from_str(&file.contents).expect("the policy is JSON");
        let schemes = read
            .get("AuthSchemes")
            .and_then(atomos_json::Value::as_str)
            .expect("its schemes");
        assert_eq!(schemes, AUTH_SCHEMES);
        assert_eq!(schemes.split(',').collect::<Vec<_>>(), ["basic", "digest"]);
        assert_eq!(read.as_object().map(atomos_json::Map::len), Some(1));
    }
}
