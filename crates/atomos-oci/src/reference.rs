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
    /// A digest. What a lockfile holds, because it cannot be moved.
    Digest(String),
}

/// The registry a bare name means.
const DEFAULT_REGISTRY: &str = "registry-1.docker.io";

/// The namespace a single-part repository means on that registry.
const DEFAULT_NAMESPACE: &str = "library";

/// The tag a reference without one means.
const DEFAULT_TAG: &str = "latest";

/// Why a reference cannot be used.
#[derive(Debug, thiserror::Error)]
#[error("{reference:?} is not a usable image reference: {why}")]
pub struct ParseError {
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
    /// [`ParseError`], naming what is wrong rather than reporting that parsing
    /// failed.
    pub fn parse(reference: &str) -> Result<Self, ParseError> {
        let refuse = |why| {
            Err(ParseError {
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
            Some((name, digest)) => {
                if !digest.starts_with("sha256:") || digest.len() != 71 {
                    return refuse("the part after @ is not a sha256 digest");
                }
                (name, Version::Digest(digest.to_owned()))
            }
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

    /// The reference as it would be written back, fully expanded.
    #[must_use]
    pub fn expanded(&self) -> String {
        match &self.version {
            Version::Tag(tag) => format!("{}/{}:{tag}", self.registry, self.repository),
            Version::Digest(digest) => format!("{}/{}@{digest}", self.registry, self.repository),
        }
    }

    /// The same image, pinned to a digest.
    ///
    /// What a lockfile stores: a tag can be moved under a build, and a digest
    /// cannot (§13).
    #[must_use]
    pub fn pinned(&self, digest: &str) -> Self {
        Self {
            registry: self.registry.clone(),
            repository: self.repository.clone(),
            version: Version::Digest(digest.to_owned()),
        }
    }
}

/// Split a tag off the end, leaving the name.
fn split_tag(reference: &str) -> Result<(&str, Version), ParseError> {
    // A colon is a tag separator only after the last slash: `localhost:5000/x`
    // has a port, not a tag.
    let after_slash = reference.rfind('/').map_or(0, |at| at + 1);
    match reference[after_slash..].rfind(':') {
        Some(at) => {
            let at = after_slash + at;
            let tag = &reference[at + 1..];
            if tag.is_empty() {
                return Err(ParseError {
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

    if head.contains('.') || head.contains(':') || head == "localhost" {
        return (head.to_owned(), rest.to_owned());
    }
    // Two components and no host: `library/debian` on the default registry.
    (DEFAULT_REGISTRY.to_owned(), name.to_owned())
}

#[cfg(test)]
mod tests {
    use super::{Reference, Version};

    fn parse(reference: &str) -> Reference {
        Reference::parse(reference).unwrap_or_else(|error| panic!("{error}"))
    }

    #[test]
    fn a_bare_name_expands_the_way_every_registry_client_expands_it() {
        // None of this is obvious, which is why it is done once and here.
        let reference = parse("debian");
        assert_eq!(reference.registry, "registry-1.docker.io");
        assert_eq!(reference.repository, "library/debian");
        assert_eq!(reference.version, Version::Tag("latest".to_owned()));
        assert_eq!(
            reference.expanded(),
            "registry-1.docker.io/library/debian:latest"
        );
    }

    #[test]
    fn a_tag_is_taken_from_the_end() {
        assert_eq!(
            parse("debian:trixie-slim").version,
            Version::Tag("trixie-slim".to_owned())
        );
    }

    #[test]
    fn a_colon_in_a_host_is_a_port_and_not_a_tag() {
        // The case that makes a naive split wrong.
        let reference = parse("localhost:5000/base");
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
            let reference = parse(written);
            assert_eq!(
                (reference.registry.as_str(), reference.repository.as_str()),
                (registry, repository),
                "for {written}"
            );
        }
    }

    #[test]
    fn a_digest_is_recognised_before_anything_else() {
        // It contains a colon that would otherwise read as the start of a tag.
        let digest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let reference = parse(&format!("debian@{digest}"));
        assert_eq!(reference.version, Version::Digest(digest.to_owned()));
        assert_eq!(reference.repository, "library/debian");
        assert!(reference.expanded().ends_with(digest));
    }

    #[test]
    fn pinning_replaces_the_tag_and_keeps_everything_else() {
        let digest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let pinned = parse("ghcr.io/atomos/base:v1").pinned(digest);
        assert_eq!(pinned.registry, "ghcr.io");
        assert_eq!(pinned.repository, "atomos/base");
        assert_eq!(pinned.version, Version::Digest(digest.to_owned()));
    }

    #[test]
    fn a_reference_that_cannot_mean_anything_says_which_part_is_wrong() {
        for (written, expected) in [
            ("", "names nothing"),
            ("debian:", "no tag after it"),
            ("debian@sha256:short", "not a sha256 digest"),
            ("debian@md5:0123", "not a sha256 digest"),
            ("ghcr.io/", "no repository"),
            ("ghcr.io/a//b", "empty path component"),
        ] {
            let Err(error) = Reference::parse(written) else {
                panic!("{written:?} should be refused");
            };
            assert!(
                error.why.contains(expected),
                "for {written:?} expected {expected:?}, got: {error}"
            );
        }
    }
}
