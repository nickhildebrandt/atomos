// SPDX-License-Identifier: Apache-2.0

//! A package URL, as purl's specification writes one (ECMA-427):
//! `pkg:<type>/<namespace>/<name>@<version>?<qualifiers>#<subpath>`.
//!
//! What a bill of materials names a package by -- an image's Debian packages
//! `pkg:deb/debian/libssl3t64@3.5.1-1?arch=amd64&distro=trixie`, and the
//! source package each was built from `pkg:deb/debian/openssl@3.5.1-1?arch=source`
//! -- and what a scan of a container image or of atomos's own crates will
//! name theirs by (`apk`, `cargo`).
//!
//! Read as the specification parses one: the subpath split off at the last
//! `#`, the qualifiers at the last `?`, the scheme and the type at the front,
//! the version at the last `@`, the name as the last segment and the
//! namespace as those before it, each component percent-decoded. The type and
//! the qualifiers' keys are lowercase by the specification, and a key or a
//! component that breaks it is refused rather than mended.

use std::collections::BTreeMap;

/// The most namespace segments one package URL is read with. Go's deepest
/// module paths name a handful; a text of thousands of `/` would otherwise
/// cost a string each, beyond what the document's bound on its entries
/// counts (the precondition of roadmap M4.104's review).
pub const SEGMENTS: usize = 64;

/// The most qualifiers one package URL is read with, for the same reason:
/// the specification's known keys are a dozen.
pub const QUALIFIERS: usize = 64;

/// A package URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Purl {
    /// The package's type: `deb`, `apk`, `cargo`.
    pub kind: String,
    /// The namespace's segments: `["debian"]`; none for a type without one.
    pub namespace: Vec<String>,
    /// The package's name.
    pub name: String,
    /// Its version, where one is named.
    pub version: Option<String>,
    /// The qualifiers, by key: `arch`, `distro`.
    pub qualifiers: BTreeMap<String, String>,
    /// The subpath, where one is named.
    pub subpath: Option<String>,
}

/// Why a text is no package URL.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// It does not begin with the scheme `pkg:`.
    #[error("a package URL begins with `pkg:`")]
    Scheme,
    /// Its type is missing, or not letters, digits, `.`, `+` and `-`
    /// beginning with a letter.
    #[error("a package URL's type is letters, digits, `.`, `+` and `-`, beginning with a letter")]
    Kind,
    /// It names no package.
    #[error("a package URL names a package after its type")]
    Name,
    /// A `%` that is not followed by two hexadecimal digits, or what they
    /// make is not UTF-8.
    #[error("a package URL's `%` is followed by two hexadecimal digits of UTF-8")]
    Escape,
    /// A qualifier that is not `key=value`, a key out of the specification's
    /// grammar, or a key given twice.
    #[error("the qualifier `{0}` is not a lowercase key, `=` and a value, each key once")]
    Qualifier(String),
    /// More namespace segments than [`SEGMENTS`].
    #[error("a package URL's namespace is {SEGMENTS} segments at most")]
    Segments,
    /// More qualifiers than [`QUALIFIERS`].
    #[error("a package URL names {QUALIFIERS} qualifiers at most")]
    Qualifiers,
}

/// The package URL `text` names.
///
/// # Errors
///
/// [`Error`], for a text that is no package URL.
pub fn read(text: &str) -> Result<Purl, Error> {
    let (rest, subpath) = match text.rsplit_once('#') {
        Some((rest, subpath)) => (rest, Some(subpath)),
        None => (text, None),
    };
    let (rest, qualifiers) = match rest.rsplit_once('?') {
        Some((rest, qualifiers)) => (rest, Some(qualifiers)),
        None => (rest, None),
    };
    let rest = rest
        .get(..4)
        .filter(|scheme| scheme.eq_ignore_ascii_case("pkg:"))
        .map(|_| rest[4..].trim_start_matches('/'))
        .ok_or(Error::Scheme)?;
    let (kind, rest) = rest.split_once('/').ok_or(Error::Name)?;
    let kind = kind.to_ascii_lowercase();
    if !kind.starts_with(|first: char| first.is_ascii_alphabetic())
        || !kind
            .chars()
            .all(|one| one.is_ascii_alphanumeric() || matches!(one, '.' | '+' | '-'))
    {
        return Err(Error::Kind);
    }
    let (path, version) = match rest.rsplit_once('@') {
        Some((path, version)) => (path, Some(decoded(version)?)),
        None => (rest, None),
    };
    // Counted before a string of any is made: the namespace's segments and
    // the name.
    let written = path
        .trim_end_matches('/')
        .split('/')
        .filter(|segment| !segment.is_empty());
    if written.clone().nth(SEGMENTS + 1).is_some() {
        return Err(Error::Segments);
    }
    let mut segments = written.map(decoded).collect::<Result<Vec<_>, _>>()?;
    let name = segments.pop().ok_or(Error::Name)?;
    Ok(Purl {
        kind,
        namespace: segments,
        name,
        version,
        qualifiers: qualifiers.map_or_else(|| Ok(BTreeMap::new()), qualified)?,
        subpath: subpath.map(decoded).transpose()?,
    })
}

/// The qualifiers `text` names, `key=value` between `&`: a value that is
/// empty names nothing (the specification's own rule).
fn qualified(text: &str) -> Result<BTreeMap<String, String>, Error> {
    let mut qualifiers = BTreeMap::new();
    let pairs = text.split('&').filter(|pair| !pair.is_empty());
    if pairs.clone().nth(QUALIFIERS).is_some() {
        return Err(Error::Qualifiers);
    }
    for pair in pairs {
        let refused = || Error::Qualifier(pair.to_owned());
        let (key, value) = pair.split_once('=').ok_or_else(refused)?;
        if !key.starts_with(|first: char| first.is_ascii_lowercase())
            || !key.chars().all(|one| {
                one.is_ascii_lowercase() || one.is_ascii_digit() || matches!(one, '.' | '-' | '_')
            })
        {
            return Err(refused());
        }
        let value = decoded(value)?;
        if !value.is_empty() && qualifiers.insert(key.to_owned(), value).is_some() {
            return Err(refused());
        }
    }
    Ok(qualifiers)
}

/// `text` with each `%XX` made the byte it stands for.
fn decoded(text: &str) -> Result<String, Error> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        if byte == b'%' {
            let pair = bytes
                .get(at + 1..at + 3)
                .and_then(|pair| std::str::from_utf8(pair).ok())
                .and_then(|pair| u8::from_str_radix(pair, 16).ok())
                .ok_or(Error::Escape)?;
            out.push(pair);
            at += 3;
        } else {
            out.push(byte);
            at += 1;
        }
    }
    String::from_utf8(out).map_err(|_| Error::Escape)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, proptest};

    use super::{Error, Purl, QUALIFIERS, SEGMENTS, read};

    #[test]
    fn a_debian_package_and_its_source_are_read_as_purl_writes_them() {
        let binary = read(
            "pkg:deb/debian/zlib1g@1%3A1.3.dfsg%2Breally1.3.1-1%2Bb1?arch=amd64&distro=trixie",
        )
        .expect("a purl");
        assert_eq!(binary.kind, "deb");
        assert_eq!(binary.namespace, ["debian"]);
        assert_eq!(binary.name, "zlib1g");
        assert_eq!(
            binary.version.as_deref(),
            Some("1:1.3.dfsg+really1.3.1-1+b1")
        );
        assert_eq!(binary.qualifiers["arch"], "amd64");
        assert_eq!(binary.qualifiers["distro"], "trixie");
        assert_eq!(binary.subpath, None);
        let source = read("PKG:///deb/debian/openssl@3.5.1-1?arch=source").expect("a purl");
        assert_eq!(
            (source.name.as_str(), source.qualifiers["arch"].as_str()),
            ("openssl", "source"),
            "the scheme in any case, slashes after it passed over"
        );
    }

    #[test]
    fn the_specifications_own_examples_are_read_whole() {
        assert_eq!(
            read(
                "pkg:maven/org.apache.xmlgraphics/batik-anim@1.9.1?repository_url=repo.spring.io%2Frelease#sub/path"
            ),
            Ok(Purl {
                kind: "maven".to_owned(),
                namespace: vec!["org.apache.xmlgraphics".to_owned()],
                name: "batik-anim".to_owned(),
                version: Some("1.9.1".to_owned()),
                qualifiers: [(
                    "repository_url".to_owned(),
                    "repo.spring.io/release".to_owned()
                )]
                .into_iter()
                .collect(),
                subpath: Some("sub/path".to_owned()),
            })
        );
        let crate_named = read("pkg:cargo/rand@0.7.2?").expect("a purl");
        assert!(crate_named.namespace.is_empty() && crate_named.qualifiers.is_empty());
        let unversioned = read("pkg:GOLANG/github.com/gorilla/context/").expect("a purl");
        assert_eq!(unversioned.kind, "golang", "the type is lowercase");
        assert_eq!(unversioned.namespace, ["github.com", "gorilla"]);
        assert_eq!(unversioned.version, None);
        assert!(
            read("pkg:deb/debian/a?arch=")
                .expect("a purl")
                .qualifiers
                .is_empty(),
            "an empty value names nothing"
        );
    }

    #[test]
    fn what_is_no_package_url_is_refused_by_what_it_lacks() {
        for (text, refused) in [
            ("deb/debian/a", Error::Scheme),
            ("pk", Error::Scheme),
            ("pkg:deb", Error::Name),
            ("pkg:deb/", Error::Name),
            ("pkg:1deb/a", Error::Kind),
            ("pkg:d_b/a", Error::Kind),
            ("pkg:deb/a%2", Error::Escape),
            ("pkg:deb/a%zz", Error::Escape),
            ("pkg:deb/a%ff", Error::Escape),
            ("pkg:deb/a#%", Error::Escape),
            ("pkg:deb/a@1%", Error::Escape),
            ("pkg:deb/a?arch=%", Error::Escape),
            ("pkg:deb/a?arch", Error::Qualifier("arch".to_owned())),
            ("pkg:deb/a?Arch=x", Error::Qualifier("Arch=x".to_owned())),
            ("pkg:deb/a?a!=x", Error::Qualifier("a!=x".to_owned())),
            ("pkg:deb/a?a=x&a=y", Error::Qualifier("a=y".to_owned())),
        ] {
            assert_eq!(read(text), Err(refused.clone()), "{text}");
            assert_ne!(refused.to_string(), "");
        }
    }

    #[test]
    fn a_namespace_and_qualifiers_are_read_to_their_bound_and_refused_past_it() {
        // Requirement: a document's memory is bounded by its entries, so a
        // package URL is read with a bounded number of segments and
        // qualifiers (roadmap M4.104's review; M4.105). Technique: boundary
        // values -- at the bound, one past it. Oracle: the bounds as
        // written.
        let namespace = |count: usize| format!("pkg:golang/{}name@1", "a/".repeat(count));
        assert_eq!(
            read(&namespace(SEGMENTS)).map(|read| read.namespace.len()),
            Ok(SEGMENTS)
        );
        assert_eq!(read(&namespace(SEGMENTS + 1)), Err(Error::Segments));
        let qualified = |count: usize| {
            let pairs: Vec<String> = (0..count).map(|key| format!("k{key}=v")).collect();
            format!("pkg:cargo/a@1?{}", pairs.join("&"))
        };
        assert_eq!(
            read(&qualified(QUALIFIERS)).map(|read| read.qualifiers.len()),
            Ok(QUALIFIERS)
        );
        assert_eq!(read(&qualified(QUALIFIERS + 1)), Err(Error::Qualifiers));
        for refused in [Error::Segments, Error::Qualifiers] {
            assert!(refused.to_string().contains("64"), "{refused}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_text_is_read_or_refused_and_never_panics(text in any::<String>()) {
            let _ = read(&text);
        }
    }
}
