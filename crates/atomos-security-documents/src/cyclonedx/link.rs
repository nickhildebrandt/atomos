// SPDX-License-Identifier: Apache-2.0

//! A BOM-Link to an element of another document (CycloneDX's
//! `bomLinkElementType`): `urn:cdx:<serial>/<version>#<bom-ref>`, the
//! document by its serial number and version, the element by its
//! reference there, percent-encoded.
//!
//! A link names a document by the serial number it claims, which anyone
//! may write: it is kept as written and resolved, where it is at all, only
//! against a document the subject it is read for holds (roadmap M4.105),
//! never against one of atomos's own by its number alone.

use std::fmt;

/// A link to an element of another document.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Link {
    /// The document's serial number, a UUID as RFC 9562 writes one, in
    /// lowercase.
    pub serial: String,
    /// The document's version: one or more.
    pub version: u64,
    /// The element's reference there, as written, percent-encoding and
    /// all.
    pub reference: String,
}

atomos_error::error! {
    /// Why a text is no BOM-Link to an element.
    #[error(
        "`{0}` is no BOM-Link to an element: `urn:cdx:`, a lowercase UUID, `/`, a version of one or \
         more, `#` and a reference"
    )]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Malformed(pub String);
}

/// Whether `text` is a UUID as the schema's pattern writes one:
/// lowercase hexadecimal in groups of 8, 4, 4, 4 and 12.
fn uuid(text: &str) -> bool {
    let groups: Vec<&str> = text.split('-').collect();
    groups.len() == 5
        && groups.iter().zip([8, 4, 4, 4, 12]).all(|(group, length)| {
            group.len() == length
                && group
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
}

/// A BOM-Link as the schema's `bomLinkElementType` writes one.
impl std::str::FromStr for Link {
    type Err = Malformed;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let malformed = || Malformed(text.to_owned());
        let rest = text.strip_prefix("urn:cdx:").ok_or_else(malformed)?;
        let (document, reference) = rest.split_once('#').ok_or_else(malformed)?;
        let (serial, version) = document.split_once('/').ok_or_else(malformed)?;
        let leading = version.bytes().next();
        let version = version
            .parse::<u64>()
            .ok()
            .filter(|_| matches!(leading, Some(b'1'..=b'9')))
            .ok_or_else(malformed)?;
        if !uuid(serial) || reference.is_empty() {
            return Err(malformed());
        }
        Ok(Self {
            serial: serial.to_owned(),
            version,
            reference: reference.to_owned(),
        })
    }
}

/// The link as CycloneDX writes it.
impl fmt::Display for Link {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "urn:cdx:{}/{}#{}",
            self.serial, self.version, self.reference
        )
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, proptest};

    use super::{Link, Malformed};

    /// The serial number of CycloneDX's own example of a BOM-Link.
    const SERIAL: &str = "3e671687-395b-41f5-a30f-a58921a69b79";

    #[test]
    fn a_link_names_a_document_s_serial_its_version_and_an_element() {
        // Requirement: `affects` reaches another document's element only by
        // a well-formed BOM-Link (decision 0281, R2). Technique: the valid
        // form and each malformed partition. Oracle: CycloneDX 1.7's
        // `bomLinkElementType` pattern.
        let text = format!("urn:cdx:{SERIAL}/1#pkg%3Adeb%2Fdebian%2Fopenssl");
        let link: Link = text.parse().expect("a link");
        assert_eq!(
            link,
            Link {
                serial: SERIAL.to_owned(),
                version: 1,
                reference: "pkg%3Adeb%2Fdebian%2Fopenssl".to_owned(),
            }
        );
        assert_eq!(link.to_string(), text);
        assert_eq!(
            format!("urn:cdx:{SERIAL}/12#image")
                .parse::<Link>()
                .map(|link| link.version),
            Ok(12)
        );
        for malformed in [
            format!("urn:uuid:{SERIAL}/1#image"),
            format!("urn:cdx:{SERIAL}/1"),
            format!("urn:cdx:{SERIAL}#image"),
            format!("urn:cdx:{SERIAL}/0#image"),
            format!("urn:cdx:{SERIAL}/01#image"),
            format!("urn:cdx:{SERIAL}/+1#image"),
            format!("urn:cdx:{SERIAL}/1#"),
            format!("urn:cdx:{}/1#image", SERIAL.to_uppercase()),
            format!("urn:cdx:{}/1#image", SERIAL.replace('-', "")),
            "urn:cdx:3e671687-395b-41f5-a30f-a58921a69b7/1#image".to_owned(),
            "urn:cdx:3e671687-395b-41f5-a30f-a58921a69b7g/1#image".to_owned(),
            "urn:cdx:/1#image".to_owned(),
            "image".to_owned(),
        ] {
            assert_eq!(
                malformed.parse::<Link>(),
                Err(Malformed(malformed.clone())),
                "{malformed}"
            );
        }
        assert_eq!(
            Malformed("image".to_owned()).to_string(),
            "`image` is no BOM-Link to an element: `urn:cdx:`, a lowercase UUID, `/`, a version \
             of one or more, `#` and a reference"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_link_reads_back_as_it_is_written(version in 1u64.., reference in "[^#]{1,20}") {
            // Requirement: a link is kept as written (decision 0281, R2).
            // Technique: property, written and read back. Oracle: the
            // identity.
            let link = Link { serial: SERIAL.to_owned(), version, reference };
            proptest::prop_assert_eq!(link.to_string().parse::<Link>(), Ok(link));
        }

        #[test]
        fn any_text_is_a_link_or_refused(text in any::<String>()) {
            // Requirement: no input makes the reader panic (CONTRIBUTING
            // §7). Technique: property over arbitrary text. Oracle: the
            // reader returns.
            let _ = text.parse::<Link>();
        }
    }
}
