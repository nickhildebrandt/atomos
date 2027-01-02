// SPDX-License-Identifier: Apache-2.0

//! An OSCAL catalogue, read from its JSON form (OSCAL 1.x, the catalog
//! model): its metadata and every control, flattened in document order --
//! a group's controls where the group stands, each control's enhancements
//! right after it, each naming its parent.
//!
//! Read are the parts a caller of atomos keys on: a control's identifier,
//! class, title and properties. A statement's prose and its parts, a
//! group's own fields, parameters, links and the back matter are the
//! publisher's text, which no caller of atomos needs to read; they are
//! passed over as OSCAL allows a reader to.
//!
//! What OSCAL fixes is held: the version is 1, as a major version a
//! reader of 1 reads ([`Error::Version`]); a control's identifier is a
//! token, OSCAL's `token` data type ([`Error::Identifier`]), and unique in
//! the document ([`Error::Repeated`]). A document larger than [`MOST`] is
//! refused before it is read: the largest catalogue atomos reads, the
//! BSI's Grundschutz++ of 2026-12-18, is 6.0 MB.

use std::collections::BTreeSet;

use serde::Deserialize;

/// The most bytes a catalogue may have: ten times the largest one atomos
/// reads.
pub const MOST: usize = 64 << 20;

/// The namespace OSCAL's own property names are in, which a property
/// without a namespace is in too.
pub const OSCAL_NAMESPACE: &str = "http://csrc.nist.gov/ns/oscal";

/// A catalogue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Catalogue {
    /// The document's UUID.
    pub uuid: String,
    /// What the document says of itself.
    pub metadata: Metadata,
    /// Every control, in document order: a group's where the group
    /// stands, a control's enhancements right after it.
    pub controls: Vec<Control>,
}

/// A document's metadata, as far as a reader keys on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Metadata {
    /// Its title.
    pub title: String,
    /// When it was last changed, as OSCAL's date-time with a time zone.
    pub last_modified: String,
    /// The publisher's version of the document.
    pub version: String,
    /// The version of OSCAL it is written in.
    pub oscal_version: String,
}

/// A control.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Control {
    /// Its identifier, unique in the document.
    pub id: String,
    /// Its class, where the publisher gives one.
    pub class: Option<String>,
    /// Its title, in the publisher's words.
    pub title: String,
    /// Its properties, in document order.
    pub properties: Vec<Property>,
    /// The index in [`Catalogue::controls`] of the control it enhances,
    /// none for a control of a group or of the catalogue itself.
    pub parent: Option<usize>,
}

impl Control {
    /// The value of its first property named `name` in OSCAL's own
    /// namespace -- `label`, `alt-identifier`, `sort-id`, `status` --
    /// none where it has none.
    #[must_use]
    pub fn property(&self, name: &str) -> Option<&str> {
        self.properties
            .iter()
            .find(|property| {
                property.name == name
                    && property
                        .namespace
                        .as_deref()
                        .is_none_or(|namespace| namespace == OSCAL_NAMESPACE)
            })
            .map(|property| property.value.as_str())
    }
}

/// A property: a name, its namespace and a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Property {
    /// Its name.
    pub name: String,
    /// The namespace the name is in, none for OSCAL's own.
    pub namespace: Option<String>,
    /// Its value.
    pub value: String,
}

atomos_error::error! {
    /// Why a document is no catalogue this reader reads.
    #[derive(Debug)]
    pub enum Error {
        /// It is larger than [`MOST`].
        #[error("the document has {bytes} bytes, more than the {MOST} a catalogue may have")]
        TooLarge {
            /// Its size.
            bytes: usize,
        },
        /// It is not JSON, or not an OSCAL catalogue's JSON: a field missing,
        /// one of another type. Its message names the line and the column.
        #[error("the document is no OSCAL catalogue")]
        Syntax(#[source] atomos_json::Error),
        /// It is written in a version of OSCAL other than 1.
        #[error("the document is written in OSCAL {found}, and only OSCAL 1 is read")]
        Version {
            /// The version it names.
            found: String,
        },
        /// A control's identifier is no OSCAL token.
        #[error("the control identifier {id:?} is no OSCAL token")]
        Identifier {
            /// The identifier.
            id: String,
        },
        /// Two controls have one identifier.
        #[error("two controls are identified as {id:?}")]
        Repeated {
            /// The identifier.
            id: String,
        },
    }
}

/// The document as JSON writes it.
#[derive(Deserialize)]
struct Document {
    /// Its one model: a catalogue, under the key OSCAL names it by.
    #[serde(rename = "catalog")]
    catalogue: Written,
}

/// A catalogue, as JSON writes it.
#[derive(Deserialize)]
struct Written {
    /// Its UUID.
    uuid: String,
    /// Its metadata.
    metadata: WrittenMetadata,
    /// Its groups.
    #[serde(default)]
    groups: Vec<Group>,
    /// Its controls outside any group.
    #[serde(default)]
    controls: Vec<WrittenControl>,
}

/// Metadata, as JSON writes it.
#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct WrittenMetadata {
    /// Its title.
    title: String,
    /// When it was last changed.
    last_modified: String,
    /// The publisher's version.
    version: String,
    /// OSCAL's version.
    oscal_version: String,
}

/// A group, as JSON writes it: the groups and controls under it.
#[derive(Deserialize)]
struct Group {
    /// Its groups.
    #[serde(default)]
    groups: Vec<Group>,
    /// Its controls.
    #[serde(default)]
    controls: Vec<WrittenControl>,
}

/// A control, as JSON writes it.
#[derive(Deserialize)]
struct WrittenControl {
    /// Its identifier.
    id: String,
    /// Its class.
    class: Option<String>,
    /// Its title.
    title: String,
    /// Its properties.
    #[serde(default)]
    props: Vec<WrittenProperty>,
    /// Its enhancements.
    #[serde(default)]
    controls: Vec<WrittenControl>,
}

/// A property, as JSON writes it.
#[derive(Deserialize)]
struct WrittenProperty {
    /// Its name.
    name: String,
    /// Its namespace.
    ns: Option<String>,
    /// Its value.
    value: String,
}

/// The catalogue `text` holds.
///
/// # Errors
///
/// [`Error::TooLarge`] for a text larger than [`MOST`], [`Error::Syntax`]
/// for one that is no OSCAL catalogue's JSON, [`Error::Version`] for one
/// in another major version of OSCAL, [`Error::Identifier`] and
/// [`Error::Repeated`] for a control's identifier that is no token or is
/// another's.
pub fn read(text: &str) -> Result<Catalogue, Error> {
    if text.len() > MOST {
        return Err(Error::TooLarge { bytes: text.len() });
    }
    let document: Document = atomos_json::from_str(text).map_err(Error::Syntax)?;
    let written = document.catalogue;
    let oscal_version = written.metadata.oscal_version;
    if oscal_version.split('.').next() != Some("1") {
        return Err(Error::Version {
            found: oscal_version,
        });
    }
    let mut controls = Vec::new();
    laid(written.controls, None, &mut controls);
    for group in written.groups {
        grouped(group, &mut controls);
    }
    let mut seen = BTreeSet::new();
    for control in &controls {
        if !is_token(&control.id) {
            return Err(Error::Identifier {
                id: control.id.clone(),
            });
        }
        if !seen.insert(control.id.as_str()) {
            return Err(Error::Repeated {
                id: control.id.clone(),
            });
        }
    }
    Ok(Catalogue {
        uuid: written.uuid,
        metadata: Metadata {
            title: written.metadata.title,
            last_modified: written.metadata.last_modified,
            version: written.metadata.version,
            oscal_version,
        },
        controls,
    })
}

/// `group`'s controls, then its groups', laid onto `controls`.
fn grouped(group: Group, controls: &mut Vec<Control>) {
    laid(group.controls, None, controls);
    for inner in group.groups {
        grouped(inner, controls);
    }
}

/// Each of `written`, enhancing the control at `parent`, laid onto
/// `controls`, its own enhancements right after it.
fn laid(written: Vec<WrittenControl>, parent: Option<usize>, controls: &mut Vec<Control>) {
    for control in written {
        let index = controls.len();
        controls.push(Control {
            id: control.id,
            class: control.class,
            title: control.title,
            properties: control
                .props
                .into_iter()
                .map(|property| Property {
                    name: property.name,
                    namespace: property.ns,
                    value: property.value,
                })
                .collect(),
            parent,
        });
        laid(control.controls, Some(index), controls);
    }
}

/// Whether `id` is an OSCAL token: a letter or an underscore, then
/// letters, digits, full stops, hyphens and underscores -- letters and
/// digits as Unicode's Alphabetic and Numeric properties have them: every
/// character of OSCAL's `\p{L}` and `\p{N}`, and a few more (a combining
/// mark Alphabetic counts), which no catalogue's identifier is written in;
/// Rust's standard library knows no general category.
fn is_token(id: &str) -> bool {
    let mut characters = id.chars();
    characters
        .next()
        .is_some_and(|first| first.is_alphabetic() || first == '_')
        && characters.all(|character| character.is_alphanumeric() || ".-_".contains(character))
}
