// SPDX-License-Identifier: Apache-2.0

//! Where an entry of a lock says it is fetched from, judged by one rule for
//! every ecosystem: HTTPS, no credential, on the registry or a host the
//! project declares ([decision 0326] point 21). The address is read by
//! atomos's one reader of URI references (RFC 3986), and only its scheme
//! and its authority are judged (section 3.2); the path is the registry's.
//!
//! [decision 0326]: ../../../docs/decisions/0326-a-project-s-build-time-commands.md

use atomos_uri::{Authority, Host, Reference};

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
    // First: an address that does not read is said by why alone, and one
    // that carries a credential by that alone -- every other refusal says
    // the address, and a credential in it would be said with it.
    let read = Reference::read(url).map_err(Refusal::Unread)?;
    if carries_credential(&read) {
        return Err(Refusal::Credential);
    }
    let lower = url.to_ascii_lowercase();
    if VERSION_CONTROL
        .iter()
        .any(|prefix| lower.starts_with(prefix))
    {
        return Err(Refusal::VersionControl(url.to_owned()));
    }
    let scheme = read.scheme();
    if scheme == Some("http") {
        return Err(Refusal::PlainHttp(url.to_owned()));
    }
    if matches!(scheme, Some("file" | "link")) || is_path(&lower) {
        return Err(Refusal::Path(url.to_owned()));
    }
    // A name or an address, canonical: in lower case and without the
    // trailing dot of a fully qualified name (RFC 1034 section 3.1), as DNS
    // compares names; never an IPv6 literal, which no registry is reached
    // by.
    let host = read
        .authority()
        .and_then(Authority::host)
        .filter(|host| scheme == Some("https") && !matches!(host, Host::V6(_)))
        .ok_or_else(|| Refusal::Unaddressable(url.to_owned()))?
        .to_string();
    if host == registry || admitted.declares(&host) {
        Ok(())
    } else {
        Err(Refusal::UndeclaredHost(host))
    }
}

/// Whether `read`, an address, carries a credential: a userinfo in its
/// authority (RFC 3986 section 3.2.1) of any scheme, but SSH's login name
/// alone -- `ssh://git@github.com/...` names an account and holds no
/// secret.
fn carries_credential(read: &Reference) -> bool {
    read.authority()
        .and_then(Authority::userinfo)
        .is_some_and(|userinfo| {
            userinfo.contains(':') || !matches!(read.scheme(), Some("ssh" | "git+ssh" | "git"))
        })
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

#[cfg(test)]
mod tests {
    use atomos_uri::{Component, Error, Fault};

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
        let none = Admitted::new([], Platform::BUILD);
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
    /// boundaries of a host: none, an IPv6 literal read as one, with a port
    /// or without. Oracle: specification -- decision 0326 point 21 and RFC
    /// 3986 sections 2 and 3.2.
    #[test]
    fn every_other_address_is_refused_by_its_class() {
        let refused: [(&str, OfTheAddress); 12] = [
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
            ("https://[2001:db8::1]:443/a.tgz", Refusal::Unaddressable),
            ("https:///a.tgz", Refusal::Unaddressable),
        ];
        let none = Admitted::new([], Platform::BUILD);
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

    /// Verifies: REQ-ECOSYSTEM-3. Technique: partition -- each part of an
    /// address that does not read: its host, its path, a scheme that is
    /// none, and one that carries a credential. Oracle: specification --
    /// RFC 3986's grammar (appendix A) and its host (section 3.2.2), and
    /// decision 0326 point 9: no refusal says a credential.
    #[test]
    fn an_address_that_does_not_read_is_refused_by_why_alone() {
        let none = Admitted::new([], Platform::BUILD);
        for (url, fault, offset) in [
            ("https://./a.tgz", Fault::EmptyLabel, 8),
            (
                "https://registry.npmjs.org/a b.tgz",
                Fault::Byte {
                    component: Component::Path,
                    byte: b' ',
                },
                28,
            ),
            (
                "https://registry.npmjs.org/a\u{1b}[2J.tgz",
                Fault::Byte {
                    component: Component::Path,
                    byte: 0x1b,
                },
                28,
            ),
            ("git@github.com:a/b.git", Fault::SchemeByte(b'@'), 3),
        ] {
            assert_eq!(
                admitted(url, REGISTRY, &none),
                Err(Refusal::Unread(Error { fault, offset })),
                "for {url}"
            );
        }
        let refused = admitted(
            "https://token:secret@registry.npmjs.org/a b.tgz",
            REGISTRY,
            &none,
        )
        .expect_err("refused");
        let said = atomos_error::said(&refused);
        assert!(!said.contains("secret"), "{said}");
        assert_eq!(
            said,
            "its address is no URI reference: the path holds the byte 0x20, a byte it does not \
             take, at byte 41"
        );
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
