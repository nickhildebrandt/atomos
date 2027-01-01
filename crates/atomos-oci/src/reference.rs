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

atomos_error::error! {
    /// Why a reference cannot be used.
    #[error("{reference:?} is not a usable image reference: {why}")]
    #[derive(Debug)]
    pub struct Error {
        /// The reference as it was written.
        pub reference: String,
        /// What is wrong with it.
        pub why: &'static str,
    }
}

impl Reference {
    /// Read a reference as people write them.
    ///
    /// # Errors
    ///
    /// [`Error`], naming what is wrong rather than reporting that parsing
    /// failed.
    pub fn read(reference: &str) -> Result<Self, Error> {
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
        let (name, version) = match reference.split_once('@') {
            // The digest's own rule, hexadecimal included: one that is not
            // would otherwise reach a URL.
            Some((name, digest)) => match crate::digest::Digest::read(digest) {
                Ok(_) => (name, Version::Digest(digest.to_owned())),
                Err(_) => return refuse("the part after @ is not a sha256 digest"),
            },
            None => split_tag(reference)?,
        };

        let (registry, repository) = split_registry(name);
        if repository.is_empty() {
            return refuse("it names a registry and no repository");
        }
        for part in repository.split('/') {
            if part.is_empty() {
                return refuse("an empty path component in the repository");
            }
        }

        Ok(Self {
            registry,
            repository,
            version,
        })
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

/// Split a tag off the end, leaving the name.
fn split_tag(reference: &str) -> Result<(&str, Version), Error> {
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
            Ok((&reference[..at], Version::Tag(tag.to_owned())))
        }
        None => Ok((reference, Version::Tag(DEFAULT_TAG.to_owned()))),
    }
}

/// Split the registry off the front, filling in what was left out.
///
/// The first component is a registry when it looks like a host — it has a dot,
/// a colon, or is `localhost`. That is the rule every registry client uses,
/// and it is a heuristic rather than a specification: `debian` is a repository
/// and `debian.org/x` is a host.
fn split_registry(name: &str) -> (String, String) {
    let Some((head, rest)) = name.split_once('/') else {
        return (
            DEFAULT_REGISTRY.to_owned(),
            format!("{DEFAULT_NAMESPACE}/{name}"),
        );
    };

    if DOCKER_HUB.contains(&head) {
        let repository = if rest.contains('/') {
            rest.to_owned()
        } else {
            format!("{DEFAULT_NAMESPACE}/{rest}")
        };
        return (DEFAULT_REGISTRY.to_owned(), repository);
    }
    if head.contains('.') || head.contains(':') || head == "localhost" {
        return (head.to_owned(), rest.to_owned());
    }
    // Two components and no host: `library/debian` on the default registry.
    (DEFAULT_REGISTRY.to_owned(), name.to_owned())
}

#[cfg(test)]
mod tests {
    use super::{Reference, Version};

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
}
