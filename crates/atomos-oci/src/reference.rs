// SPDX-License-Identifier: Apache-2.0

//! Naming an image.
//!
//! `debian:trixie-slim` is three things written as one: a registry, a
//! repository inside it, and a version. Two of the three are usually left out,
//! and what they default to is not obvious — `debian` means
//! `registry-1.docker.io/library/debian:latest`, and every part of that
//! expansion is a convention rather than a rule.
//!
//! So a reference is parsed into its parts once, here, and everything
//! afterwards works with the parts. A string that is passed around and
//! re-split is a string that is split differently in two places eventually.
//!
//! Every part is held to the distribution specification's grammar
//! (`distribution/reference`, which Podman and Docker implement): a registry
//! a host name with an optional port, each part of the path lowercase letters
//! and digits joined by `.`, `_`, `__` or dashes, a tag a word character and
//! up to 127 more, and the name at most 255 characters. What a reader of a
//! narrower kind needs -- an image of the computer that builds, named by its
//! tag ([`crate::local`]) -- it asks of the parts and of [`Written`], never of
//! the string again.

/// Where an image is, and which one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reference {
    /// The registry's host, with a port if one was given.
    pub registry: String,
    /// The repository path inside it, `library/debian` and not `debian`.
    pub repository: String,
    /// Which version: a tag, or a digest that names the content exactly.
    pub version: Version,
}

/// Which version of a repository is meant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Version {
    /// A name somebody can move. What a person writes.
    Tag(String),
    /// A digest: what pins an image, because it cannot be moved -- a
    /// workload names its image by one (Q-401).
    Digest(String),
}

/// The registry a bare name means.
const DEFAULT_REGISTRY: &str = "registry-1.docker.io";

/// What that registry is called where an image is named: by Podman, Docker
/// and whoever writes `docker.io/library/redis`. Its API is not served
/// there, so the name is read as the registry above.
const DOCKER_HUB: [&str; 2] = ["docker.io", "index.docker.io"];

/// The namespace a single-part repository means on that registry.
const DEFAULT_NAMESPACE: &str = "library";

/// The tag a reference without one means.
const DEFAULT_TAG: &str = "latest";

/// The longest name the grammar admits, registry and path together
/// (`distribution/reference`'s `NameTotalLengthMax`).
const NAME_LENGTH: usize = 255;

/// The longest tag the grammar admits: a word character and up to 127 more.
const TAG_LENGTH: usize = 128;

/// What a reference wrote of itself, beside what the reader filled in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Written {
    /// Whether a tag was written: `false` where the reader means
    /// `latest`, and for a digest.
    pub tag: bool,
}

/// Why a reference cannot be used.
#[derive(Debug, thiserror::Error)]
#[error("{reference:?} is not a usable image reference: {why}")]
pub struct Error {
    /// The reference as it was written.
    pub reference: String,
    /// What is wrong with it.
    pub why: &'static str,
}

impl Reference {
    /// Read a reference as people write them.
    ///
    /// # Errors
    ///
    /// [`Error`], naming what is wrong rather than reporting that parsing
    /// failed.
    pub fn read(reference: &str) -> Result<Self, Error> {
        Self::read_written(reference).map(|(read, _)| read)
    }

    /// Read a reference as [`Self::read`] does, and say what it wrote of
    /// itself.
    ///
    /// # Errors
    ///
    /// [`Error`], as [`Self::read`].
    pub fn read_written(reference: &str) -> Result<(Self, Written), Error> {
        let refuse = |why| {
            Err(Error {
                reference: reference.to_owned(),
                why,
            })
        };
        if reference.is_empty() {
            return refuse("it names nothing");
        }

        // The digest form is unambiguous, so it is taken first: an `@` cannot
        // appear in a tag, and a digest contains a `:` that would otherwise
        // read as the start of one.
        let (name, version, tag) = match reference.split_once('@') {
            // The digest's own rule, hexadecimal included: one that is not
            // would otherwise reach a URL.
            Some((name, digest)) => match crate::digest::Digest::read(digest) {
                Ok(_) => (name, Version::Digest(digest.to_owned()), false),
                Err(_) => return refuse("the part after @ is not a sha256 digest"),
            },
            None => split_tag(reference)?,
        };
        if name.len() > NAME_LENGTH {
            return refuse("its name is longer than the 255 characters a name may have");
        }
        if let Version::Tag(tag) = &version
            && !is_tag(tag)
        {
            return refuse(
                "its tag is not one: a letter, a digit or `_`, then up to 127 of those, `.` and \
                 `-`",
            );
        }

        let (host, path) = written_registry(name);
        if host.is_some_and(|host| !is_host(host)) {
            return refuse("its registry is not a host name with an optional port");
        }
        if host.is_some() && path.is_empty() {
            return refuse("it names a registry and no repository");
        }
        for part in path.split('/') {
            if part.is_empty() {
                return refuse("an empty path component in the repository");
            }
            if !is_component(part) {
                return refuse(
                    "a part of its path is not one: lowercase letters and digits, joined by \
                     `.`, `_`, `__` or dashes",
                );
            }
        }

        let (registry, repository) = expanded(host, path);
        Ok((
            Self {
                registry,
                repository,
                version,
            },
            Written { tag },
        ))
    }

    /// The image's whole name, as Podman and Docker write it: Docker Hub
    /// called `docker.io`, and the tag or the digest after the repository --
    /// `docker.io/library/redis:7-alpine`.
    #[must_use]
    pub fn named(&self) -> String {
        let registry = if self.registry == DEFAULT_REGISTRY {
            DOCKER_HUB[0]
        } else {
            &self.registry
        };
        match &self.version {
            Version::Tag(tag) => format!("{registry}/{}:{tag}", self.repository),
            Version::Digest(digest) => format!("{registry}/{}@{digest}", self.repository),
        }
    }
}

/// Split a tag off the end, leaving the name, and whether one was written.
fn split_tag(reference: &str) -> Result<(&str, Version, bool), Error> {
    // A colon is a tag separator only after the last slash: `localhost:5000/x`
    // has a port, not a tag.
    let after_slash = reference.rfind('/').map_or(0, |at| at + 1);
    match reference[after_slash..].rfind(':') {
        Some(at) => {
            let at = after_slash + at;
            let tag = &reference[at + 1..];
            if tag.is_empty() {
                return Err(Error {
                    reference: reference.to_owned(),
                    why: "a colon with no tag after it",
                });
            }
            Ok((&reference[..at], Version::Tag(tag.to_owned()), true))
        }
        None => Ok((reference, Version::Tag(DEFAULT_TAG.to_owned()), false)),
    }
}

/// The registry a name writes, where its first part is one, and its path.
///
/// The first part is a registry when it looks like a host -- it has a dot,
/// a colon, is `localhost`, or has a capital, which no path has. That is the
/// rule every registry client uses, and it is a heuristic rather than a
/// specification: `debian` is a repository and `debian.org/x` is a host.
fn written_registry(name: &str) -> (Option<&str>, &str) {
    match name.split_once('/') {
        Some((head, rest)) if is_registry(head) => (Some(head), rest),
        _ => (None, name),
    }
}

/// The registry and the repository a name means, filling in what was left
/// out: Docker Hub where no registry is written, or by its name, and its
/// `library` namespace for a path of one part there.
fn expanded(host: Option<&str>, path: &str) -> (String, String) {
    let on_hub = |path: &str| {
        let repository = if path.contains('/') {
            path.to_owned()
        } else {
            format!("{DEFAULT_NAMESPACE}/{path}")
        };
        (DEFAULT_REGISTRY.to_owned(), repository)
    };
    match host {
        Some(host) if DOCKER_HUB.contains(&host) => on_hub(path),
        Some(host) => (host.to_owned(), path.to_owned()),
        None => on_hub(path),
    }
}

/// Whether a name's first part is a registry rather than a path's: one with
/// a dot or a port, `localhost`, or one with a capital, which no path has.
fn is_registry(component: &str) -> bool {
    component.contains(['.', ':'])
        || component == "localhost"
        || component.bytes().any(|byte| byte.is_ascii_uppercase())
}

/// A registry: a host name of labels joined by dots, each held by DNS's
/// one check of a host's label (RFC 1123: letters, digits and inner
/// dashes, at most 63 bytes), or a bracketed IPv6 address; and an optional
/// port of digits.
fn is_host(host: &str) -> bool {
    // A bracketed IPv6 address, as the grammar writes one, a port after.
    if let Some(rest) = host.strip_prefix('[') {
        return rest.split_once(']').is_some_and(|(address, after)| {
            address.parse::<std::net::Ipv6Addr>().is_ok()
                && (after.is_empty() || after.strip_prefix(':').is_some_and(is_port))
        });
    }
    let (name, port) = match host.split_once(':') {
        Some((name, port)) => (name, Some(port)),
        None => (host, None),
    };
    name.split('.')
        .all(|label| atomos_dns::name::is_host_label(label.as_bytes()))
        && port.is_none_or(is_port)
}

/// A port: one digit or more.
fn is_port(port: &str) -> bool {
    !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit())
}

/// A path's part: runs of lowercase letters and digits, joined by one `.`,
/// one or two `_`, or any number of `-`.
fn is_component(component: &str) -> bool {
    let bytes = component.as_bytes();
    let alphanumeric = |byte: &u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    if !bytes.first().is_some_and(alphanumeric) || !bytes.last().is_some_and(alphanumeric) {
        return false;
    }
    let mut at = 0;
    while at < bytes.len() {
        if alphanumeric(&bytes[at]) {
            at += 1;
            continue;
        }
        let run = bytes[at..]
            .iter()
            .take_while(|byte| !alphanumeric(byte))
            .count();
        let separator = &bytes[at..at + run];
        let joins =
            matches!(separator, b"." | b"_" | b"__") || separator.iter().all(|b| *b == b'-');
        if !joins {
            return false;
        }
        at += run;
    }
    true
}

/// A tag: a word character, then up to 127 word characters, dots and
/// dashes.
fn is_tag(tag: &str) -> bool {
    let word = |byte: &u8| byte.is_ascii_alphanumeric() || *byte == b'_';
    let bytes = tag.as_bytes();
    bytes.len() <= TAG_LENGTH
        && bytes.first().is_some_and(word)
        && bytes
            .iter()
            .all(|byte| word(byte) || *byte == b'.' || *byte == b'-')
}

#[cfg(test)]
mod tests {
    use super::{Reference, Version, Written};

    fn read(reference: &str) -> Reference {
        Reference::read(reference).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    #[test]
    fn a_bare_name_expands_the_way_every_registry_client_expands_it() {
        // None of this is obvious, which is why it is done once and here.
        let reference = read("debian");
        assert_eq!(reference.registry, "registry-1.docker.io");
        assert_eq!(reference.repository, "library/debian");
        assert_eq!(reference.version, Version::Tag("latest".to_owned()));
    }

    #[test]
    fn a_tag_is_taken_from_the_end() {
        assert_eq!(
            read("debian:trixie-slim").version,
            Version::Tag("trixie-slim".to_owned())
        );
    }

    #[test]
    fn a_colon_in_a_host_is_a_port_and_not_a_tag() {
        // The case that makes a naive split wrong.
        let reference = read("localhost:5000/base");
        assert_eq!(reference.registry, "localhost:5000");
        assert_eq!(reference.repository, "base");
        assert_eq!(reference.version, Version::Tag("latest".to_owned()));
    }

    #[test]
    fn a_first_component_that_looks_like_a_host_is_one() {
        for (written, registry, repository) in [
            ("ghcr.io/atomos/base", "ghcr.io", "atomos/base"),
            ("localhost/base", "localhost", "base"),
            ("library/debian", "registry-1.docker.io", "library/debian"),
            ("atomos/base", "registry-1.docker.io", "atomos/base"),
        ] {
            let reference = read(written);
            assert_eq!(
                (reference.registry.as_str(), reference.repository.as_str()),
                (registry, repository),
                "for {written}"
            );
        }
    }

    #[test]
    fn docker_hub_by_the_name_it_is_written_as_is_the_registry_that_serves_it() {
        for written in [
            "docker.io/redis",
            "docker.io/library/redis",
            "index.docker.io/redis",
        ] {
            let reference = read(written);
            assert_eq!(
                (reference.registry.as_str(), reference.repository.as_str()),
                ("registry-1.docker.io", "library/redis"),
                "for {written}"
            );
        }
        assert_eq!(
            read("docker.io/traefik/whoami").repository,
            "traefik/whoami"
        );
    }

    #[test]
    fn the_name_is_written_as_podman_writes_it() {
        let digest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        for (written, named) in [
            (
                "redis:7-alpine",
                "docker.io/library/redis:7-alpine".to_owned(),
            ),
            (
                "docker.io/traefik/whoami",
                "docker.io/traefik/whoami:latest".to_owned(),
            ),
            ("ghcr.io/a/b:1", "ghcr.io/a/b:1".to_owned()),
            (
                "localhost:5000/base",
                "localhost:5000/base:latest".to_owned(),
            ),
            (
                &format!("redis@{digest}")[..],
                format!("docker.io/library/redis@{digest}"),
            ),
        ] {
            assert_eq!(read(written).named(), named, "for {written}");
        }
    }

    #[test]
    fn a_digest_is_recognised_before_anything_else() {
        // It contains a colon that would otherwise read as the start of a tag.
        let digest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let reference = read(&format!("debian@{digest}"));
        assert_eq!(reference.version, Version::Digest(digest.to_owned()));
        assert_eq!(reference.repository, "library/debian");
    }

    #[test]
    fn a_reference_that_cannot_mean_anything_says_which_part_is_wrong() {
        for (written, expected) in [
            ("", "names nothing"),
            ("debian:", "no tag after it"),
            ("debian@sha256:short", "not a sha256 digest"),
            ("debian@md5:0123", "not a sha256 digest"),
            (
                "debian@sha256:../../../../etc/passwd/0123456789abcdef0123456789abcdef0123456789a",
                "not a sha256 digest",
            ),
            ("ghcr.io/", "no repository"),
            ("ghcr.io/a//b", "empty path component"),
        ] {
            let Err(error) = Reference::read(written) else {
                panic!("{written:?} should be refused");
            };
            assert!(
                error.why.contains(expected),
                "for {written:?} expected {expected:?}, got: {}",
                atomos_error::said(&error)
            );
        }
    }

    /// Requirement: every reference is held to the distribution
    /// specification's grammar, part by part, and a refusal names the part.
    /// Technique: equivalence partitioning of each part, with the length
    /// bounds' boundaries. Oracle: `distribution/reference`'s grammar.
    #[test]
    fn every_part_is_held_to_the_grammar_and_a_refusal_names_it() {
        for written in [
            "registry.example.org/team/shop_web__x:v2",
            "Registry.Example.org/a--b/c.d:_tag",
            "localhost:5000/team/shop:1.4-rc.1",
        ] {
            assert!(Reference::read(written).is_ok(), "{written}");
        }
        for (written, why) in [
            ("-shop:1", "a part of its path"),
            ("Shop:1", "a part of its path"),
            ("shop/X:1", "a part of its path"),
            ("shop._x:1", "a part of its path"),
            ("shop___x:1", "a part of its path"),
            ("shop:-1", "tag is not one"),
            ("localhost:/shop:1", "registry is not"),
            ("-x.org/shop:1", "registry is not"),
            ("a..b.org/shop:1", "registry is not"),
            ("localhost:5x/shop:1", "registry is not"),
            (":1", "empty path component"),
        ] {
            let Err(error) = Reference::read(written) else {
                panic!("{written:?} should be refused");
            };
            assert!(
                error.why.contains(why),
                "for {written:?} expected {why:?}, got: {}",
                atomos_error::said(&error)
            );
        }
        // A registry's host: a bracketed IPv6 address with or without a
        // port, and a label at RFC 1123's 63 bytes and one past them.
        let digest = format!("sha256:{}", "0".repeat(64));
        for written in [
            &format!("[fd00::5]:5000/shop@{digest}")[..],
            "[fd00::5]/shop:1",
            &format!("{}.example.org/shop:1", "a".repeat(63))[..],
        ] {
            assert!(Reference::read(written).is_ok(), "{written}");
        }
        for written in [
            "[fd00::5:5000/shop:1",
            "[not-an-address]:5000/shop:1",
            "[fd00::5]x/shop:1",
            "[fd00::5]:/shop:1",
            &format!("{}.example.org/shop:1", "a".repeat(64))[..],
        ] {
            let refused = Reference::read(written).expect_err(written);
            assert!(
                refused.why.contains("registry is not"),
                "{written}: {}",
                refused.why
            );
        }
        assert_eq!(
            read(&format!("[fd00::5]:5000/shop@{digest}")).registry,
            "[fd00::5]:5000"
        );
        let at_most = format!("localhost/{}", "a".repeat(245));
        assert!(Reference::read(&format!("{at_most}:1")).is_ok());
        let refused = Reference::read(&format!("{at_most}a:1")).expect_err("past the bound");
        assert!(refused.why.contains("255"), "{}", refused.why);
        assert!(Reference::read(&format!("a:{}", "b".repeat(128))).is_ok());
        assert!(Reference::read(&format!("a:{}", "b".repeat(129))).is_err());
    }

    /// Requirement: a first part with a capital is a host, as every client
    /// reads it, since no path has one. Technique: example-based, the case
    /// that tells the heuristic's capital rule apart. Oracle:
    /// `distribution/reference`'s domain rule.
    #[test]
    fn a_first_part_with_a_capital_is_a_host() {
        let reference = read("Myhost/shop:1");
        assert_eq!(reference.registry, "Myhost");
        assert_eq!(reference.repository, "shop");
    }

    /// Requirement: what a reference wrote of itself is said beside what the
    /// reader filled in: a tag.
    /// Technique: partition of written and filled-in parts. Oracle: the
    /// text as written.
    #[test]
    fn what_was_written_is_told_from_what_was_filled_in() {
        let digest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        for (written, tag) in [
            ("debian", false),
            ("debian:latest", true),
            ("docker.io/traefik/whoami:3", true),
            ("library/debian:1", true),
            ("localhost/shop", false),
            ("localhost/shop:1.4", true),
            (&format!("ghcr.io/a/b@{digest}")[..], false),
        ] {
            let (_, as_written) = Reference::read_written(written).expect(written);
            assert_eq!(as_written, Written { tag }, "for {written}");
        }
    }
}
