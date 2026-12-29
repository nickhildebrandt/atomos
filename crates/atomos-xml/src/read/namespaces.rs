// SPDX-License-Identifier: Apache-2.0
//
// From quick-xml 0.43.0's `src/name.rs` and `src/reader/ns_reader.rs` by
// Johann Tuffe and the quick-xml contributors, under the MIT licence
// (ATTRIBUTION.md); a declaration's namespace as its normalised value, a
// prefix declared empty refused, and the declarations' scope by depth,
// are atomos's own.

//! The namespaces in scope as the reader goes through a document
//! (Namespaces in XML 1.0, sections 3 and 6): each declaration bound at
//! the element that makes it and out of scope where that element ends, a
//! prefixed name resolved by the innermost declaration of its prefix, an
//! element's unprefixed name by the innermost default one, an attribute's
//! by none. The prefixes `xml` and `xmlns` are bound from the start and
//! held to their namespaces both ways.

use std::borrow::Cow;

use crate::characters::is_unqualified_name;
use crate::error::{Invalid, Malformed};
use crate::read::abridged;

/// The namespace the prefix `xml` is bound to, and no other prefix.
pub(crate) const XML: &str = "http://www.w3.org/XML/1998/namespace";

/// The namespace of a namespace declaration, which no prefix is bound to.
pub(crate) const XMLNS: &str = "http://www.w3.org/2000/xmlns/";

/// A namespace declaration in scope.
struct Binding<'a> {
    /// Its prefix; none for the default namespace.
    prefix: Option<&'a str>,
    /// The namespace's URI; empty where the default namespace is taken
    /// away (`xmlns=""`).
    namespace: Cow<'a, str>,
    /// The depth of the element that declares it, the root's 1.
    depth: usize,
}

/// The declarations in scope, innermost last.
#[derive(Default)]
pub(crate) struct Namespaces<'a> {
    /// Each declaration in scope.
    bindings: Vec<Binding<'a>>,
}

/// What a namespace declaration declares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Declared<'a> {
    /// The default namespace, by `xmlns`.
    Default,
    /// A prefix's, by `xmlns:prefix`.
    Prefix(&'a str),
}

impl<'a> Declared<'a> {
    /// The prefix it binds; none for the default namespace.
    pub(crate) const fn prefix(self) -> Option<&'a str> {
        match self {
            Self::Default => None,
            Self::Prefix(prefix) => Some(prefix),
        }
    }
}

/// What an attribute's name declares, where it is a namespace
/// declaration.
pub(crate) fn declared(name: &str) -> Option<Declared<'_>> {
    match name.strip_prefix("xmlns") {
        Some("") => Some(Declared::Default),
        Some(rest) => rest.strip_prefix(':').map(Declared::Prefix),
        None => None,
    }
}

/// `name`'s prefix, where it has one, and its local name (Namespaces in
/// XML 1.0, production 7, `QName`).
///
/// # Errors
///
/// [`Invalid::Syntax`] for a colon at its start or end, more than one, or
/// a prefix or local name that is no name without a colon.
pub(crate) fn qualified(name: &str) -> Result<(Option<&str>, &str), Invalid> {
    let refused = || Invalid::Syntax(Malformed::Qualified(abridged(name)));
    match name.split_once(':') {
        None => Ok((None, name)),
        Some((prefix, local)) if is_unqualified_name(prefix) && is_unqualified_name(local) => {
            Ok((Some(prefix), local))
        }
        Some(_) => Err(refused()),
    }
}

impl<'a> Namespaces<'a> {
    /// `prefix` bound to `namespace` by an element at `depth`.
    ///
    /// # Errors
    ///
    /// [`Invalid::Reserved`] for a declaration Namespaces in XML 1.0
    /// forbids: `xmlns` declared, `xml` bound to another namespace or its
    /// namespace to another prefix, either reserved namespace made the
    /// default, a prefix bound to none; [`Invalid::Syntax`] for a prefix
    /// that is no name without a colon.
    pub(crate) fn bind(
        &mut self,
        prefix: Option<&'a str>,
        namespace: Cow<'a, str>,
        depth: usize,
    ) -> Result<(), Invalid> {
        let declaration = || Invalid::Reserved(abridged(&declaration_name(prefix)));
        let reserved = namespace == XML || namespace == XMLNS;
        match prefix {
            Some(prefix) if !is_unqualified_name(prefix) => {
                return Err(Invalid::Syntax(Malformed::Qualified(abridged(
                    &declaration_name(Some(prefix)),
                ))));
            }
            Some("xml") if namespace == XML => return Ok(()),
            Some("xml" | "xmlns") => return Err(declaration()),
            Some(_) if reserved || namespace.is_empty() => return Err(declaration()),
            None if reserved => return Err(declaration()),
            _ => {}
        }
        self.bindings.push(Binding {
            prefix,
            namespace,
            depth,
        });
        Ok(())
    }

    /// The declarations the element at `depth` makes, innermost in scope,
    /// in the order it makes them: each prefix, none for the default
    /// namespace, and its namespace, empty where the default is taken
    /// away.
    pub(crate) fn made(&self, depth: usize) -> impl Iterator<Item = (Option<&'a str>, &str)> {
        let first = self
            .bindings
            .iter()
            .rposition(|binding| binding.depth < depth)
            .map_or(0, |last| last + 1);
        self.bindings[first..]
            .iter()
            .map(|binding| (binding.prefix, binding.namespace.as_ref()))
    }

    /// The declarations of the elements at `depth` and deeper out of
    /// scope.
    pub(crate) fn ended(&mut self, depth: usize) {
        let kept = self
            .bindings
            .iter()
            .rposition(|binding| binding.depth < depth)
            .map_or(0, |last| last + 1);
        self.bindings.truncate(kept);
    }

    /// The namespace an element's `prefix` names: the default one where it
    /// has none; none for a name in no namespace.
    ///
    /// # Errors
    ///
    /// [`Invalid::Unbound`] for a prefix no declaration binds,
    /// [`Invalid::Reserved`] for `xmlns`, which no element has.
    pub(crate) fn element(&self, prefix: Option<&str>) -> Result<Option<&str>, Invalid> {
        match prefix {
            Some("xmlns") => Err(Invalid::Reserved("xmlns:".to_owned())),
            Some(prefix) => self.prefixed(prefix),
            None => Ok(self
                .bindings
                .iter()
                .rev()
                .find(|binding| binding.prefix.is_none())
                .map(|binding| binding.namespace.as_ref())
                .filter(|namespace| !namespace.is_empty())),
        }
    }

    /// The namespace an attribute's `prefix` names: none where it has none,
    /// whatever its element's is.
    ///
    /// # Errors
    ///
    /// [`Invalid::Unbound`] for a prefix no declaration binds.
    pub(crate) fn attribute(&self, prefix: Option<&str>) -> Result<Option<&str>, Invalid> {
        prefix.map_or(Ok(None), |prefix| self.prefixed(prefix))
    }

    /// The namespace `prefix` is bound to.
    fn prefixed(&self, prefix: &str) -> Result<Option<&str>, Invalid> {
        if prefix == "xml" {
            return Ok(Some(XML));
        }
        self.bindings
            .iter()
            .rev()
            .find(|binding| binding.prefix == Some(prefix))
            .map(|binding| Some(binding.namespace.as_ref()))
            .ok_or_else(|| Invalid::Unbound(abridged(prefix)))
    }
}

/// The attribute's name that declares `prefix`.
fn declaration_name(prefix: Option<&str>) -> String {
    prefix.map_or_else(|| "xmlns".to_owned(), |prefix| format!("xmlns:{prefix}"))
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use super::{Declared, Namespaces, XML, XMLNS, declared, qualified};
    use crate::error::{Invalid, Malformed};

    #[test]
    fn a_declaration_is_named_xmlns_or_xmlns_and_a_prefix() {
        assert_eq!(declared("xmlns"), Some(Declared::Default));
        assert_eq!(declared("xmlns:p"), Some(Declared::Prefix("p")));
        assert_eq!(Declared::Default.prefix(), None);
        assert_eq!(Declared::Prefix("p").prefix(), Some("p"));
        assert_eq!(declared("xmlnsp"), None);
        assert_eq!(declared("p:xmlns"), None);
        assert_eq!(declared("x"), None);
    }

    #[test]
    fn a_qualified_name_is_one_colon_between_two_names_or_none() {
        assert_eq!(qualified("a").ok(), Some((None, "a")));
        assert_eq!(qualified("p:a").ok(), Some((Some("p"), "a")));
        for refused in [":a", "a:", "a:b:c", "p::a", "p:9a", "9p:a", "p:-a"] {
            assert!(
                matches!(qualified(refused), Err(Invalid::Syntax(Malformed::Qualified(name))) if name == refused),
                "{refused}"
            );
        }
    }

    #[test]
    fn a_prefix_names_its_innermost_declaration_until_its_element_ends() {
        let mut namespaces = Namespaces::default();
        namespaces
            .bind(Some("p"), Cow::Borrowed("urn:1"), 1)
            .expect("bound");
        namespaces
            .bind(None, Cow::Borrowed("urn:d"), 1)
            .expect("bound");
        namespaces
            .bind(Some("p"), Cow::Borrowed("urn:2"), 2)
            .expect("bound");
        namespaces.bind(None, Cow::Borrowed(""), 3).expect("bound");
        assert_eq!(namespaces.element(Some("p")).ok(), Some(Some("urn:2")));
        assert_eq!(namespaces.element(None).ok(), Some(None));
        assert_eq!(namespaces.attribute(None).ok(), Some(None));
        assert_eq!(namespaces.attribute(Some("xml")).ok(), Some(Some(XML)));
        namespaces.ended(3);
        assert_eq!(namespaces.element(None).ok(), Some(Some("urn:d")));
        namespaces.ended(2);
        assert_eq!(namespaces.attribute(Some("p")).ok(), Some(Some("urn:1")));
        namespaces.ended(1);
        assert!(
            matches!(namespaces.element(Some("p")), Err(Invalid::Unbound(prefix)) if prefix == "p")
        );
        assert!(matches!(
            namespaces.element(Some("xmlns")),
            Err(Invalid::Reserved(_))
        ));
    }

    #[test]
    fn an_element_s_declarations_are_the_bindings_its_depth_made() {
        let mut namespaces = Namespaces::default();
        namespaces
            .bind(Some("p"), Cow::Borrowed("urn:1"), 1)
            .expect("bound");
        assert_eq!(namespaces.made(2).count(), 0);
        namespaces
            .bind(None, Cow::Borrowed("urn:d"), 2)
            .expect("bound");
        namespaces
            .bind(Some("xml"), Cow::Borrowed(XML), 2)
            .expect("bound");
        namespaces
            .bind(Some("q"), Cow::Borrowed("urn:2"), 2)
            .expect("bound");
        assert_eq!(
            namespaces.made(2).collect::<Vec<_>>(),
            [(None, "urn:d"), (Some("q"), "urn:2")]
        );
        namespaces.ended(2);
        assert_eq!(
            namespaces.made(1).collect::<Vec<_>>(),
            [(Some("p"), "urn:1")]
        );
    }

    #[test]
    fn the_reserved_prefixes_and_namespaces_are_held_to_each_other() {
        let mut namespaces = Namespaces::default();
        assert!(namespaces.bind(Some("xml"), Cow::Borrowed(XML), 1).is_ok());
        for (prefix, namespace, name) in [
            (Some("xml"), "urn:x", "xmlns:xml"),
            (Some("xmlns"), XMLNS, "xmlns:xmlns"),
            (Some("p"), XML, "xmlns:p"),
            (Some("p"), XMLNS, "xmlns:p"),
            (None, XML, "xmlns"),
            (None, XMLNS, "xmlns"),
            (Some("p"), "", "xmlns:p"),
        ] {
            assert!(
                matches!(namespaces.bind(prefix, Cow::Borrowed(namespace), 1), Err(Invalid::Reserved(found)) if found == name),
                "{name}={namespace}"
            );
        }
        assert!(matches!(
            namespaces.bind(Some("a:b"), Cow::Borrowed("urn:x"), 1),
            Err(Invalid::Syntax(Malformed::Qualified(name))) if name == "xmlns:a:b"
        ));
        assert!(
            namespaces
                .bind(Some(""), Cow::Borrowed("urn:x"), 1)
                .is_err()
        );
    }
}
