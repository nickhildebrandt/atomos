// SPDX-License-Identifier: Apache-2.0

//! A type's description in the person's languages: its `comment` in the
//! type's document beside the cache, `<media>/<subtype>.xml`, read by the
//! one XML reader, the comment of the first of the person's languages it
//! has, else the one of no language.

use atomos_xml::{Bounds, Spaces};

/// The namespace of the database's documents.
pub(crate) const NAMESPACE: &str = "http://www.freedesktop.org/standards/shared-mime-info";

/// The namespace `xml:lang` is in (Namespaces in XML, section 3).
pub(crate) const XML: &str = "http://www.w3.org/XML/1998/namespace";

/// What a type's document may make its reader hold: one type's
/// descriptions in every language, with room to spare.
const BOUNDS: Bounds = Bounds {
    bytes: 1024 * 1024,
    depth: 8,
    elements: 10_000,
    attributes: 16,
    declarations: 16,
    text: 64 * 1024,
    namespaces: 16,
    definitions: 0,
};

/// The namespaces the database's documents are read in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Space {
    /// shared-mime-info's, [`NAMESPACE`].
    Mime,
    /// XML's own, of `xml:lang`.
    Xml,
    /// None: an attribute's without a prefix.
    None,
    /// Any other.
    Other,
}

impl Spaces for Space {
    fn named(namespace: Option<&[u8]>) -> Self {
        match namespace {
            Some(namespace) if namespace == NAMESPACE.as_bytes() => Self::Mime,
            Some(namespace) if namespace == XML.as_bytes() => Self::Xml,
            Some(_) => Self::Other,
            None => Self::None,
        }
    }
}

atomos_error::error! {
    /// Why a type's document could not be read.
    #[derive(Debug)]
    pub enum Undescribed {
        /// What atomos's XML reader refuses; it says where and why.
        #[error("in the type's document")]
        Unread(#[source] atomos_xml::Error),
        /// Its root is no `mime-type` element of shared-mime-info's namespace.
        #[error("the type's document is rooted in `{0}`, where shared-mime-info's `mime-type` is read")]
        Rooted(String),
    }
}

/// The path of the document of `mime_type` below the database's
/// directory: `<media>/<subtype>.xml`, in lower case as
/// update-mime-database writes it.
#[must_use]
pub fn document(mime_type: &str) -> String {
    format!("{}.xml", mime_type.to_ascii_lowercase())
}

/// The description a type's `document` gives in the first of `languages`
/// it has a comment in, else its comment of no language; none where it has
/// neither. A language is a locale's name, `pt_BR.UTF-8` or
/// `sr_RS@latin`, or a language tag, `pt-BR`: it matches a comment of its
/// language, script and region first, then of its language and script,
/// then of its language and region, then of its language alone, letters
/// in either case and a `_` taken for a `-` (a comment's `xml:lang` is a
/// language tag, BCP 47).
///
/// # Errors
///
/// [`Undescribed`], where the document is no XML or no type's document.
pub fn comment(document: &[u8], languages: &[&str]) -> Result<Option<String>, Undescribed> {
    let root: atomos_xml::Element<Space> =
        atomos_xml::read(document, &BOUNDS).map_err(Undescribed::Unread)?;
    if !root.is(Space::Mime, "mime-type") {
        return Err(Undescribed::Rooted(root.name));
    }
    let comments: Vec<(Option<&str>, &str)> = root
        .all(Space::Mime, "comment")
        .map(|comment| {
            let language = comment
                .attributes
                .iter()
                .find(|attribute| attribute.space == Space::Xml && attribute.name == "lang")
                .map(|attribute| attribute.value.as_str());
            (language, comment.text.as_str())
        })
        .collect();
    let chosen = languages
        .iter()
        .flat_map(|language| tags(language))
        .find_map(|tag| {
            comments.iter().find_map(|(language, text)| {
                language
                    .is_some_and(|language| same(language, &tag))
                    .then_some(*text)
            })
        })
        .or_else(|| {
            comments
                .iter()
                .find_map(|(language, text)| language.is_none().then_some(*text))
        });
    Ok(chosen.map(str::to_owned))
}

/// Whether the language tags `one` and `other` are the same, letters in
/// either case and a `_` for a `-`, as a definition may write one
/// (`zh_CN`).
fn same(one: &str, other: &str) -> bool {
    let folded = |tag: &str| tag.to_ascii_lowercase().replace('_', "-");
    folded(one) == folded(other)
}

/// The language tags `language` matches, most particular first: of a
/// locale's name, its language, a script its modifier names (`latin`,
/// `cyrillic`) and its region, without its encoding.
fn tags(language: &str) -> Vec<String> {
    let (rest, modifier) = language.split_once('@').unwrap_or((language, ""));
    let rest = rest.split_once('.').map_or(rest, |(name, _)| name);
    let mut parts = rest.split(['_', '-']);
    let own = parts.next().unwrap_or_default().to_owned();
    let mut script = match modifier {
        "latin" => Some("Latn".to_owned()),
        "cyrillic" => Some("Cyrl".to_owned()),
        _ => None,
    };
    let mut region = None;
    for part in parts {
        if part.len() == 4
            && part
                .chars()
                .all(|character| character.is_ascii_alphabetic())
        {
            script = Some(part.to_owned());
        } else {
            region = Some(part.to_owned());
        }
    }
    let mut tags = Vec::new();
    if let (Some(script), Some(region)) = (&script, &region) {
        tags.push(format!("{own}-{script}-{region}"));
    }
    if let Some(script) = &script {
        tags.push(format!("{own}-{script}"));
    }
    if let Some(region) = &region {
        tags.push(format!("{own}-{region}"));
    }
    tags.push(own);
    tags
}

#[cfg(test)]
mod tests;
