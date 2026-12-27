// SPDX-License-Identifier: Apache-2.0

//! Where an entry of a lock says it is fetched from, judged by one rule for
//! every ecosystem: HTTPS, no credential, on the registry or a host the
//! project declares ([decision 0326] point 21). Only the scheme and the
//! authority are read (RFC 3986 section 3.2); the path is the registry's.
//!
//! [decision 0326]: ../../../docs/decisions/0326-a-project-s-build-time-commands.md

use crate::{Admitted, Refusal};

/// The prefixes that name version control, as npm, pip and Cargo write a
/// source that is a repository rather than a file.
const VERSION_CONTROL: [&str; 10] = [
    "git+",
    "ssh:",
    "git:",
    "git@",
    "github:",
    "gitlab:",
    "bitbucket:",
    "gist:",
    "hg+",
    "svn+",
];

/// `url`, an entry's address, admitted where it is HTTPS on `registry` or a
/// host `admitted` declares, and the refusal that says why not otherwise.
pub(crate) fn admitted(url: &str, registry: &str, admitted: &Admitted) -> Result<(), Refusal> {
    let lower = url.to_ascii_lowercase();
    // First: every other refusal says the address, and a credential in it
    // would be said with it.
    if carries_credential(&lower) {
        return Err(Refusal::Credential);
    }
    if VERSION_CONTROL
        .iter()
        .any(|prefix| lower.starts_with(prefix))
    {
        return Err(Refusal::VersionControl(url.to_owned()));
    }
    if lower.starts_with("http:") {
        return Err(Refusal::PlainHttp(url.to_owned()));
    }
    if lower.starts_with("file:") || lower.starts_with("link:") || is_path(&lower) {
        return Err(Refusal::Path(url.to_owned()));
    }
    if !url.bytes().all(allowed) {
        return Err(Refusal::Unaddressable(url.to_owned()));
    }
    let Some(rest) = lower.strip_prefix("https://") else {
        return Err(Refusal::Unaddressable(url.to_owned()));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    // As DNS compares names: without the trailing dot of a fully qualified
    // one (RFC 1034 section 3.1).
    let host = host_of(authority);
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty()
        || !host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-.".contains(&byte))
    {
        return Err(Refusal::Unaddressable(url.to_owned()));
    }
    if host == registry || admitted.declares(host) {
        Ok(())
    } else {
        Err(Refusal::UndeclaredHost(host.to_owned()))
    }
}

/// Whether `lower`, an address in lower case, carries a credential: a
/// userinfo in its authority (RFC 3986 section 3.2.1) of any scheme, but
/// SSH's login name alone -- `ssh://git@github.com/...` names an account
/// and holds no secret.
fn carries_credential(lower: &str) -> bool {
    let Some((scheme, rest)) = lower.split_once("://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    authority.rsplit_once('@').is_some_and(|(userinfo, _)| {
        userinfo.contains(':') || !matches!(scheme, "ssh" | "git+ssh" | "git")
    })
}

/// Whether `byte` may be written in a URI: unreserved, a delimiter, or the
/// `%` of a byte written in hexadecimal (RFC 3986 section 2).
fn allowed(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"-._~:/?#[]@!$&'()*+,;=%".contains(&byte)
}

/// Whether `written` is a path: absolute, relative, or the home
/// directory's.
pub(crate) fn is_path(written: &str) -> bool {
    written.starts_with('/')
        || written.starts_with("./")
        || written.starts_with("../")
        || written.starts_with('~')
        || written == "."
        || written == ".."
}

/// Whether `path`, relative to the project's root, stays inside it: no
/// absolute path, no home directory, no step above where it is, and only
/// printable ASCII, as a package's place or a module's directory is written -- no `%`, which npm
/// would read as a character written in hexadecimal, a `/` or a `.` among
/// them.
pub(crate) fn inside(path: &str) -> bool {
    let path = path.trim_start_matches("./");
    path.bytes()
        .all(|byte| byte.is_ascii_graphic() && !b"\\:%".contains(&byte))
        && !is_path(path)
        && path.split('/').all(|part| !part.is_empty() && part != "..")
}

/// The host of an authority, without its port: a name, never an IPv6
/// literal, which no registry is reached by.
fn host_of(authority: &str) -> &str {
    authority
        .rsplit_once(':')
        .filter(|(_, port)| port.bytes().all(|byte| byte.is_ascii_digit()))
        .map_or(authority, |(host, _)| host)
}

#[cfg(test)]
mod tests {
    use super::{admitted, inside};
    use crate::{Admitted, Platform, Refusal};

    const REGISTRY: &str = "registry.npmjs.org";

    /// A refusal of the address it is given.
    type OfTheAddress = fn(String) -> Refusal;

    /// Verifies: REQ-ECOSYSTEM-3. Technique: partition, boundary -- an
    /// address of each class decision 0326 point 21 admits, and the
    /// boundaries of a host: its case, a port, a declared one written with
    /// a trailing dot, a character written as `%` and two hexadecimal
    /// digits. Oracle: specification -- decision 0326 point 21 and RFC 3986
    /// sections 2 and 3.2.
    #[test]
    fn an_address_over_https_on_the_registry_or_a_declared_host_is_admitted() {
        let none = Admitted::registry_alone();
        let declared = Admitted::new(["NPM.example.org."], Platform::BUILD);
        for (url, admitting) in [
            ("https://registry.npmjs.org/a/-/a-1.0.0.tgz", &none),
            ("HTTPS://Registry.NPMJS.org/a/-/a-1.0.0.tgz", &none),
            ("https://registry.npmjs.org:443/a/-/a-1.0.0.tgz", &none),
            ("https://registry.npmjs.org./a/-/a-1.0.0.tgz", &none),
            ("https://registry.npmjs.org/@s%2fa/-/a-1.0.0.tgz", &none),
            ("https://npm.example.org/a.tgz", &declared),
        ] {
            assert_eq!(admitted(url, REGISTRY, admitting), Ok(()), "for {url}");
        }
    }

    /// Verifies: REQ-ECOSYSTEM-3. Technique: partition, boundary -- an
    /// address of each class decision 0326 point 21 refuses, and the
    /// boundaries of a host: none, an IPv6 literal, a character RFC 3986
    /// does not allow. Oracle: specification -- decision 0326 point 21 and
    /// RFC 3986 sections 2 and 3.2.
    #[test]
    fn every_other_address_is_refused_by_its_class() {
        let refused: [(&str, OfTheAddress); 14] = [
            ("http://registry.npmjs.org/a.tgz", Refusal::PlainHttp),
            ("http:registry.npmjs.org/a.tgz", Refusal::PlainHttp),
            (
                "git+https://github.com/a/b.git#0123",
                Refusal::VersionControl,
            ),
            ("github:a/b", Refusal::VersionControl),
            ("ssh://git@github.com/a/b.git", Refusal::VersionControl),
            ("file:../a", Refusal::Path),
            ("link:a", Refusal::Path),
            ("/srv/a.tgz", Refusal::Path),
            ("ftp://registry.npmjs.org/a.tgz", Refusal::Unaddressable),
            ("https://[::1]/a.tgz", Refusal::Unaddressable),
            ("https://./a.tgz", Refusal::Unaddressable),
            ("https:///a.tgz", Refusal::Unaddressable),
            ("https://registry.npmjs.org/a b.tgz", Refusal::Unaddressable),
            (
                "https://registry.npmjs.org/a\u{1b}[2J.tgz",
                Refusal::Unaddressable,
            ),
        ];
        let none = Admitted::registry_alone();
        for (url, refusal) in refused {
            assert_eq!(
                admitted(url, REGISTRY, &none),
                Err(refusal(url.to_owned())),
                "for {url}"
            );
        }
        assert_eq!(
            admitted("https://npm.example.org/a.tgz", REGISTRY, &none),
            Err(Refusal::UndeclaredHost("npm.example.org".to_owned()))
        );
        // A credential is refused as one, whatever else would refuse the
        // address, so that no refusal says it.
        for url in [
            "https://token:secret@registry.npmjs.org/a.tgz",
            "https://token@registry.npmjs.org/a.tgz",
            "http://user:secret@registry.npmjs.org/a.tgz",
            "git+https://token@github.com/a/b.git",
            "ssh://git:secret@github.com/a/b.git",
            "ftp://token@registry.npmjs.org/a.tgz",
        ] {
            assert_eq!(
                admitted(url, REGISTRY, &none),
                Err(Refusal::Credential),
                "for {url}"
            );
        }
    }

    /// Verifies: REQ-ECOSYSTEM-1, REQ-ECOSYSTEM-12. Technique: partition --
    /// places inside the tree, and each way out of it. Oracle: specification -- decision
    /// 0326 point 21, a path refused where atomos or the command would
    /// follow it outside the project.
    #[test]
    fn a_place_is_inside_the_project_only_without_a_step_above_or_a_root() {
        for place in ["node_modules/a", "packages/web", "./packages/web", "a/b/c"] {
            assert!(inside(place), "{place}");
        }
        for place in [
            "",
            "..",
            "../a",
            "a/../../b",
            "/srv/a",
            "~/a",
            "a//b",
            "c:/a",
            "a\\b",
            "./",
            "a b",
            "a\nb",
            "caf\u{e9}",
            "vendor%2F..%2Fsecret.tgz",
            "%2e%2e/x.tgz",
        ] {
            assert!(!inside(place), "{place:?}");
        }
    }
}
