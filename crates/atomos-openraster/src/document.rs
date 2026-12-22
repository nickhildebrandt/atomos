// SPDX-License-Identifier: Apache-2.0

//! What a project's two kinds of document, the layer stack and a drawing,
//! share: the namespaces atomos's one XML reader resolves their names into,
//! and the escaping of what they write.

use atomos_xml::{Spaces, escaped, holds};

use crate::svg::SVG;
use crate::{NAMESPACE, Unwritable, unwritable};

/// XML's own namespace, of `xml:space`.
const XML: &[u8] = b"http://www.w3.org/XML/1998/namespace";

/// The namespaces a project's documents are read in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Space {
    /// None: OpenRaster's names, and an attribute without a prefix.
    None,
    /// atomos's ([`NAMESPACE`]).
    Atomos,
    /// SVG's ([`SVG`]).
    Svg,
    /// XML's own.
    Xml,
    /// Any other program's.
    Other,
}

impl Spaces for Space {
    fn named(namespace: Option<&[u8]>) -> Self {
        match namespace {
            None => Self::None,
            Some(namespace) if namespace == NAMESPACE.as_bytes() => Self::Atomos,
            Some(namespace) if namespace == SVG.as_bytes() => Self::Svg,
            Some(XML) => Self::Xml,
            Some(_) => Self::Other,
        }
    }
}

/// An element of a project's document.
pub(crate) type Element = atomos_xml::Element<Space>;

/// `text` as XML holds it, escaped, for an attribute's value or an
/// element's text; refused, as what `what` names, where it holds a
/// character XML cannot.
pub(crate) fn held(what: &str, text: &str) -> Result<String, Unwritable> {
    if text.chars().all(holds) {
        Ok(escaped(text).into_owned())
    } else {
        Err(unwritable(what, "holds a character XML cannot hold"))
    }
}

#[cfg(test)]
mod tests {
    use atomos_xml::Spaces;

    use super::{Space, held};
    use crate::NAMESPACE;
    use crate::svg::SVG;

    #[test]
    fn each_namespace_is_told_by_its_uri() {
        assert_eq!(Space::named(None), Space::None);
        assert_eq!(Space::named(Some(NAMESPACE.as_bytes())), Space::Atomos);
        assert_eq!(Space::named(Some(SVG.as_bytes())), Space::Svg);
        assert_eq!(
            Space::named(Some(b"http://www.w3.org/XML/1998/namespace")),
            Space::Xml
        );
        assert_eq!(
            Space::named(Some(b"http://mypaint.org/ns/openraster")),
            Space::Other
        );
    }

    #[test]
    fn text_xml_cannot_hold_is_not_written() {
        assert_eq!(held("a name", "a<b").as_deref(), Ok("a&lt;b"));
        let refused = held("a name", "a\u{1}").expect_err("refused");
        assert_eq!(
            refused.to_string(),
            "a name holds a character XML cannot hold"
        );
    }
}
