// SPDX-License-Identifier: Apache-2.0

//! An actions' file, `/usr/share/polkit-1/actions/*.policy`, as packages
//! ship it, read at build by the one XML reader: polkit's DTD
//! (`policyconfig.dtd`), its document type declared by its external
//! identifier alone and taken, every element and attribute it does not
//! define refused. Nothing reads one at run time: the build compiles the
//! image's files into the authority's table ([`crate::table`]).
//!
//! ```xml
//! <policyconfig>
//!   <vendor>...</vendor>            <!-- the file's, for its actions -->
//!   <action id="org.example.do">
//!     <description>...</description>
//!     <description xml:lang="de">...</description>
//!     <message>...</message>
//!     <defaults>
//!       <allow_any>no</allow_any>
//!       <allow_inactive>no</allow_inactive>
//!       <allow_active>auth_admin_keep</allow_active>
//!     </defaults>
//!     <annotate key="org.freedesktop.policykit.imply">org.example.other</annotate>
//!   </action>
//! </policyconfig>
//! ```
//!
//! A `gettext-domain` on the file, an action or a text names the domain
//! the text is translated in at run time, as polkit 0.119 and later read
//! it. An implicit authorisation a file does not give is `no`, as polkit(8)
//! says. `org.freedesktop.policykit.imply` names actions apart by
//! whitespace, and `org.freedesktop.policykit.owner` users as
//! `unix-user:<name>`, resolved to their uid against the image's accounts
//! when the table is compiled.

use std::collections::{BTreeMap, BTreeSet};

use atomos_xml::{Bounds, Element, Spaces};

use crate::action::{self, Action, Defaults, Implicit, Texts};

/// The annotation naming the actions an action implies.
pub const IMPLY: &str = "org.freedesktop.policykit.imply";

/// The annotation naming the users who may check an action for others.
pub const OWNER: &str = "org.freedesktop.policykit.owner";

/// What an actions' file may make its reader hold: polkit's own files are
/// a few kilobytes, its largest (udisks2's) under 64, and declare their
/// document type by its external identifier alone, with room for an
/// internal subset of some attribute definitions.
const BOUNDS: Bounds = Bounds {
    bytes: 1 << 20,
    depth: 4,
    elements: 1 << 14,
    attributes: 4,
    declarations: 4,
    text: 1 << 13,
    namespaces: 4,
    definitions: 64,
};

/// The namespaces an actions' file uses: none, and XML's own, of
/// `xml:lang`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Space {
    /// No namespace: every element and attribute of the DTD.
    None,
    /// XML's own.
    Xml,
    /// Any other, which the DTD does not know.
    Other,
}

impl Spaces for Space {
    fn named(namespace: Option<&[u8]>) -> Self {
        match namespace {
            None => Self::None,
            Some(b"http://www.w3.org/XML/1998/namespace") => Self::Xml,
            Some(_) => Self::Other,
        }
    }
}

/// An action as its file declares it: compiled but for its owners, named
/// as the file names them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Declared {
    /// Its identifier.
    pub identifier: String,
    /// The action, without its owners.
    pub action: Action,
    /// Its owners' names, `unix-user:<name>` without its prefix.
    pub owners: Vec<String>,
}

atomos_error::error! {
    /// Why an actions' file does not read.
    #[derive(Debug)]
    pub enum Error {
        /// No well-formed XML, or none the reader takes -- of another document
        /// type among it: said as the reader says it, the place and then the
        /// reason, whose file it is said by the caller.
        #[error(transparent)]
        Xml(atomos_xml::Error),
        /// The root element is not `policyconfig`.
        #[error("its root element is {0:?}, where polkit's is policyconfig")]
        Root(String),
        /// An element the DTD does not have where it stands.
        #[error("{within} holds {found:?}, which polkit's DTD does not have there")]
        Element {
            /// The element it is in.
            within: &'static str,
            /// Its name.
            found: String,
        },
        /// An attribute the DTD does not have.
        #[error("{within} has the attribute {found:?}, which polkit's DTD does not have there")]
        Attribute {
            /// The element it is on.
            within: &'static str,
            /// Its name.
            found: String,
        },
        /// An action without its identifier, or with one that is none.
        #[error(
            "an action's identifier {0:?} is none: words of letters, digits, - and _ apart by dots"
        )]
        Identifier(String),
        /// An element the DTD has once given twice.
        #[error("{action} gives its {element} twice")]
        Twice {
            /// The action.
            action: String,
            /// The element, or the annotation's key.
            element: String,
        },
        /// An action without its description or its message.
        #[error("{action} has no {element}")]
        Missing {
            /// The action.
            action: String,
            /// The element.
            element: &'static str,
        },
        /// An implicit authorisation that is none.
        #[error("{action}'s {element} says {found:?}")]
        Implicit {
            /// The action.
            action: String,
            /// The element.
            element: &'static str,
            /// What it says.
            found: String,
            /// Why it is none.
            #[source]
            why: action::Unknown,
        },
        /// An action implied that is no identifier.
        #[error("{action} implies {found:?}, which is no action's identifier")]
        Implied {
            /// The action.
            action: String,
            /// What it names.
            found: String,
        },
        /// An owner that is no `unix-user:<name>`.
        #[error("{action}'s owner {found:?} is no unix-user:<name>")]
        Owner {
            /// The action.
            action: String,
            /// What it names.
            found: String,
        },
        /// The same action twice in the file.
        #[error("{0} is declared twice")]
        Duplicate(String),
    }
}

/// The actions `file` declares, in its order.
///
/// # Errors
///
/// [`Error`]: no XML of the DTD, an element, attribute or value it does
/// not define, an action declared twice.
pub fn read(file: &[u8]) -> Result<Vec<Declared>, Error> {
    let root: Element<Space> =
        atomos_xml::read_declared(file, &BOUNDS, "policyconfig").map_err(Error::Xml)?;
    if !root.is(Space::None, "policyconfig") {
        return Err(Error::Root(root.name));
    }
    attributes(&root, "policyconfig", &[DOMAIN])?;
    let mut vendor = Inherited {
        domain: root.attribute(DOMAIN).map(str::to_owned),
        ..Inherited::default()
    };
    let mut declared: Vec<Declared> = Vec::new();
    for child in &root.children {
        match child.name.as_str() {
            "vendor" | "vendor_url" | "icon_name" if child.space == Space::None => {
                attributes(child, "policyconfig", &[])?;
                vendor.set(child, "the file")?;
            }
            "action" if child.space == Space::None => {
                let action = declared_action(child, &vendor)?;
                if declared
                    .iter()
                    .any(|earlier| earlier.identifier == action.identifier)
                {
                    return Err(Error::Duplicate(action.identifier));
                }
                declared.push(action);
            }
            _ => {
                return Err(Error::Element {
                    within: "policyconfig",
                    found: child.name.clone(),
                });
            }
        }
    }
    Ok(declared)
}

/// The attribute naming the gettext domain of a file's, an action's or a
/// text's translations.
const DOMAIN: &str = "gettext-domain";

/// What a file gives its actions and an action its texts: the vendor, its
/// address, the icon and the gettext domain.
#[derive(Debug, Clone, Default)]
struct Inherited {
    /// `gettext-domain`.
    domain: Option<String>,
    /// `<vendor>`.
    vendor: Option<String>,
    /// `<vendor_url>`.
    vendor_url: Option<String>,
    /// `<icon_name>`.
    icon_name: Option<String>,
}

impl Inherited {
    /// `element`, one of the three, set where `owner` gave none yet.
    fn set(&mut self, element: &Element<Space>, owner: &str) -> Result<(), Error> {
        let place = match element.name.as_str() {
            "vendor" => &mut self.vendor,
            "vendor_url" => &mut self.vendor_url,
            _ => &mut self.icon_name,
        };
        if place.is_some() {
            return Err(Error::Twice {
                action: owner.to_owned(),
                element: element.name.clone(),
            });
        }
        *place = Some(element.text.trim().to_owned());
        Ok(())
    }
}

/// Nothing, where `element`'s attributes are among `allowed`, each in no
/// namespace.
fn attributes(
    element: &Element<Space>,
    within: &'static str,
    allowed: &[&str],
) -> Result<(), Error> {
    match element.attributes.iter().find(|attribute| {
        attribute.space != Space::None || !allowed.contains(&attribute.name.as_str())
    }) {
        Some(attribute) => Err(Error::Attribute {
            within,
            found: attribute.name.clone(),
        }),
        None => Ok(()),
    }
}

/// The action `element` declares, the file's `vendor` where it names none.
fn declared_action(element: &Element<Space>, file: &Inherited) -> Result<Declared, Error> {
    attributes(element, "action", &["id", DOMAIN])?;
    let identifier = element.attribute("id").unwrap_or_default().to_owned();
    if !action::identifier(&identifier) {
        return Err(Error::Identifier(identifier));
    }
    let mut description = None;
    let mut message = None;
    let mut vendor = Inherited {
        domain: element
            .attribute(DOMAIN)
            .map(str::to_owned)
            .or_else(|| file.domain.clone()),
        ..Inherited::default()
    };
    let mut defaults = None;
    let mut annotations = BTreeMap::new();
    for child in &element.children {
        if child.space != Space::None {
            return Err(Error::Element {
                within: "action",
                found: child.name.clone(),
            });
        }
        match child.name.as_str() {
            "description" => translated(&mut description, child, &identifier, &vendor)?,
            "message" => translated(&mut message, child, &identifier, &vendor)?,
            "vendor" | "vendor_url" | "icon_name" => {
                attributes(child, "action", &[])?;
                vendor.set(child, &identifier)?;
            }
            "defaults" => {
                if defaults.is_some() {
                    return Err(twice(&identifier, "defaults"));
                }
                defaults = Some(read_defaults(child, &identifier)?);
            }
            "annotate" => {
                attributes(child, "annotate", &["key"])?;
                let key = child.attribute("key").unwrap_or_default().to_owned();
                let value = child.text.trim().to_owned();
                if annotations.insert(key.clone(), value).is_some() {
                    return Err(twice(&identifier, &key));
                }
            }
            _ => {
                return Err(Error::Element {
                    within: "action",
                    found: child.name.clone(),
                });
            }
        }
    }
    let (implies, owners) = annotated(&identifier, &mut annotations)?;
    let missing = |element| Error::Missing {
        action: identifier.clone(),
        element,
    };
    let action = Action {
        description: written(description).ok_or_else(|| missing("description"))?,
        message: written(message).ok_or_else(|| missing("message"))?,
        vendor: vendor
            .vendor
            .or_else(|| file.vendor.clone())
            .unwrap_or_default(),
        vendor_url: vendor
            .vendor_url
            .or_else(|| file.vendor_url.clone())
            .unwrap_or_default(),
        icon_name: vendor
            .icon_name
            .or_else(|| file.icon_name.clone())
            .unwrap_or_default(),
        defaults: defaults.unwrap_or(Defaults {
            any: Implicit::No,
            inactive: Implicit::No,
            active: Implicit::No,
        }),
        implies,
        owners: BTreeSet::new(),
        annotations,
    };
    Ok(Declared {
        identifier,
        action,
        owners,
    })
}

/// The actions `annotations` say an action `identifier` implies, and its
/// owners' names, each annotation taken out of them.
fn annotated(
    identifier: &str,
    annotations: &mut BTreeMap<String, String>,
) -> Result<(BTreeSet<String>, Vec<String>), Error> {
    let implies = annotations
        .remove(IMPLY)
        .unwrap_or_default()
        .split_ascii_whitespace()
        .map(|implied| {
            if action::identifier(implied) {
                Ok(implied.to_owned())
            } else {
                Err(Error::Implied {
                    action: identifier.to_owned(),
                    found: implied.to_owned(),
                })
            }
        })
        .collect::<Result<BTreeSet<String>, Error>>()?;
    let owners = annotations
        .remove(OWNER)
        .unwrap_or_default()
        .split_ascii_whitespace()
        .map(|owner| match owner.strip_prefix("unix-user:") {
            Some(name) if !name.is_empty() => Ok(name.to_owned()),
            _ => Err(Error::Owner {
                action: identifier.to_owned(),
                found: owner.to_owned(),
            }),
        })
        .collect::<Result<Vec<String>, Error>>()?;
    Ok((implies, owners))
}

/// `texts`, where they hold a text without `xml:lang`: translations alone,
/// or an empty text, are none.
fn written(texts: Option<Texts>) -> Option<Texts> {
    texts.filter(|texts| !texts.text.is_empty())
}

/// The error of `element` given twice in `action`.
fn twice(action: &str, element: &str) -> Error {
    Error::Twice {
        action: action.to_owned(),
        element: element.to_owned(),
    }
}

/// `element`, a `<description>` or a `<message>`, added to `texts`: its
/// text without `xml:lang`, or translated into the language it names; its
/// gettext domain its own, else `action`'s.
fn translated(
    texts: &mut Option<Texts>,
    element: &Element<Space>,
    identifier: &str,
    action: &Inherited,
) -> Result<(), Error> {
    let within = if element.name == "description" {
        "description"
    } else {
        "message"
    };
    let language = element
        .attributes
        .iter()
        .find(|attribute| attribute.space == Space::Xml && attribute.name == "lang")
        .map(|attribute| attribute.value.clone());
    if let Some(other) = element.attributes.iter().find(|attribute| {
        let known = (attribute.space == Space::Xml && attribute.name == "lang")
            || (attribute.space == Space::None && attribute.name == DOMAIN);
        !known
    }) {
        return Err(Error::Attribute {
            within,
            found: other.name.clone(),
        });
    }
    if let Some(child) = element.children.first() {
        return Err(Error::Element {
            within,
            found: child.name.clone(),
        });
    }
    let text = element.text.trim().to_owned();
    let texts = texts.get_or_insert_with(Texts::default);
    let repeated = match language {
        None => {
            texts.domain = element
                .attribute(DOMAIN)
                .map(str::to_owned)
                .or_else(|| action.domain.clone())
                .unwrap_or_default();
            !std::mem::replace(&mut texts.text, text).is_empty()
        }
        Some(language) => texts.translated.insert(language, text).is_some(),
    };
    if repeated {
        return Err(twice(identifier, within));
    }
    Ok(())
}

/// The implicit authorisations `element`, a `<defaults>`, gives.
fn read_defaults(element: &Element<Space>, action: &str) -> Result<Defaults, Error> {
    attributes(element, "defaults", &[])?;
    let mut given: [Option<Implicit>; 3] = [None; 3];
    for child in &element.children {
        let (index, name) = match (child.space, child.name.as_str()) {
            (Space::None, "allow_any") => (0, "allow_any"),
            (Space::None, "allow_inactive") => (1, "allow_inactive"),
            (Space::None, "allow_active") => (2, "allow_active"),
            _ => {
                return Err(Error::Element {
                    within: "defaults",
                    found: child.name.clone(),
                });
            }
        };
        attributes(child, "defaults", &[])?;
        let found = child.text.trim();
        let implicit = found.parse().map_err(|why| Error::Implicit {
            action: action.to_owned(),
            element: name,
            found: found.to_owned(),
            why,
        })?;
        if given[index].replace(implicit).is_some() {
            return Err(twice(action, name));
        }
    }
    let [any, inactive, active] = given.map(|implicit| implicit.unwrap_or(Implicit::No));
    Ok(Defaults {
        any,
        inactive,
        active,
    })
}
