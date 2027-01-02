// SPDX-License-Identifier: Apache-2.0

//! The database made from the packages' definitions, `packages/*.xml`, as
//! the specification's `update-mime-database` makes it: the files read in
//! their names' order, `Override.xml` last, a later definition adding to
//! an earlier one or replacing what it gives once -- an alias's type, an
//! icon, a comment of one language; the cache written from them, each
//! type's document, the elements of its definitions a reader of the
//! document is given (its comments, acronyms, globs, aliases, parents and
//! icons), and the volumes' tree magic in update-mime-database's own text
//! form, which GIO reads beside the cache. Every definition is read by the
//! one XML reader, and one that
//! update-mime-database would pass over with a warning stops the
//! compilation here, naming its package and place.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use atomos_text_location::Location;
use atomos_xml::{Bounds, Element};

use crate::cache::written;
use crate::comment::{NAMESPACE, Space, document};
use crate::database::{DEEPEST, Database, Glob, Kind, Magic, Matchlet, NO_GLOBS, NO_MAGIC};

/// What a package may make its reader hold: freedesktop.org.xml, the
/// largest, is 2.5 MB of some 60,000 elements, and its internal subset
/// defines 24 attributes.
const BOUNDS: Bounds = Bounds {
    bytes: 64 * 1024 * 1024,
    depth: 32,
    elements: 4_000_000,
    attributes: 16,
    declarations: 16,
    text: 64 * 1024,
    namespaces: 16,
    definitions: 64,
};

/// The package read last, whatever its name: a person's or an image's
/// own corrections (the specification's "Override.xml").
const OVERRIDE: &str = "Override.xml";

/// The cache's path below the database's directory.
const CACHE: &str = "mime.cache";

/// The path of the volumes' tree magic below the database's directory.
const TREE_MAGIC: &str = "treemagic";

/// The path of the list of types below the database's directory.
const TYPES: &str = "types";

/// The media update-mime-database knows (its `media_types`).
const MEDIA: [&str; 14] = [
    "application",
    "audio",
    "chemical",
    "font",
    "image",
    "inode",
    "message",
    "model",
    "multipart",
    "text",
    "video",
    "x-content",
    "x-epoc",
    "x-scheme-handler",
];

/// The first line of the `treemagic` file, its NUL included.
const TREE_MAGIC_HEADER: &[u8] = b"MIME-TreeMagic\0\n";

/// A glob's weight and a rule's priority where a definition gives none.
const DEFAULT_WEIGHT: u8 = 50;

atomos_error::error! {
    /// Why the packages could not be compiled.
    #[derive(Debug)]
    pub enum Undefined {
        /// A package's definition, at its place.
        #[error("the MIME package {package}, at {at}")]
        Package {
            /// The package's file name.
            package: String,
            /// Where in it.
            at: Location,
            /// What is wrong.
            #[source]
            why: Flaw,
        },
        /// The cache would be larger than its offsets reach.
        #[error("the MIME cache would be larger than the 4 GiB its offsets reach")]
        Large,
    }
}

atomos_error::error! {
    /// What is wrong with a definition.
    #[derive(Debug)]
    pub enum Flaw {
        /// What atomos's XML reader refuses, at the place the package's
        /// refusal names: boxed, as the reader's refusals are large.
        #[error(transparent)]
        Unread(Box<atomos_xml::Refused>),
        /// Its root is no `mime-info` of shared-mime-info's namespace.
        #[error("its root is `{0}`, where shared-mime-info's `mime-info` is read")]
        Rooted(String),
        /// An element where another is read.
        #[error("it holds `{found}` where {wanted} is read")]
        Unexpected {
            /// The element found.
            found: String,
            /// What is read there.
            wanted: &'static str,
        },
        /// An attribute that is missing, or empty.
        #[error("its `{element}` has no `{attribute}`")]
        Missing {
            /// The element.
            element: String,
            /// The attribute.
            attribute: &'static str,
        },
        /// A type's name that is not a media, a `/` and a subtype.
        #[error("`{0}` is no type's name, a media, a `/` and a subtype")]
        Named(String),
        /// A type of a media none of update-mime-database's.
        #[error("`{0}` is of a media update-mime-database knows none of")]
        Media(String),
        /// A weight or a priority that is no number from 0 to 100.
        #[error("its {what} `{value}` is no number from 0 to 100")]
        Weighed {
            /// Which it is.
            what: &'static str,
            /// What it is.
            value: String,
        },
        /// A glob of `*` alone, which matches every name.
        #[error("its glob `*` matches every name")]
        Everything,
        /// A glob of `*` and a suffix of more characters than a cache's
        /// reader follows its tree down.
        #[error("its glob `{0}` has a suffix longer than the 256 characters a cache's tree holds")]
        Long(String),
        /// A `root-XML` whose namespace and local name are both empty, or
        /// either holds a space or a line feed.
        #[error("its root-XML `{namespace}` `{local}` names no root element")]
        RootElement {
            /// Its namespace.
            namespace: String,
            /// Its local name.
            local: String,
        },
        /// A `magic` with no `match`.
        #[error("its magic matches nothing")]
        Incomplete,
        /// A match's offset that is not `<start>` or `<start>:<end>`.
        #[error("its match's offset `{0}` is no offset or range of offsets")]
        Offset(String),
        /// A match's type of none of the eight kinds.
        #[error(
            "its match's type `{0}` is none of string, byte, big16, big32, little16, little32, host16 and host32"
        )]
        Kind(String),
        /// A match's value or mask that is no number of its width.
        #[error("its match's {what} `{value}` is no number its type holds")]
        Number {
            /// Value or mask.
            what: &'static str,
            /// What it is.
            value: String,
        },
        /// A string's mask that is no hexadecimal number starting `0x` and no
        /// longer than its value.
        #[error("its match's mask `{0}` is no hexadecimal mask of its value's length")]
        Mask(String),
        /// A `treematch` whose type is none of a file, a directory and a link,
        /// or whose path or type breaks the line the `treemagic` file holds it
        /// on.
        #[error("its treematch's {what} `{value}` is none the treemagic file holds")]
        Volume {
            /// Its path, its type, or the type it names.
            what: &'static str,
            /// What it is.
            value: String,
        },
    }
}

/// A rule of tree magic: the type of a volume -- a disc, a card -- whose
/// tree holds what one of its matches names (the specification's
/// `treemagic`), which GIO's guess of a mounted volume's type reads from
/// the `treemagic` file.
#[derive(Debug, Clone, PartialEq, Eq)]
struct TreeMagic {
    /// Its priority, from 0 to 100.
    priority: u8,
    /// The type.
    mime_type: String,
    /// Its matches.
    matches: Vec<TreeMatch>,
}

/// A `treematch`: a path below the volume's root, what it must be, and the
/// matches of which one must match as well.
#[derive(Debug, Clone, PartialEq, Eq)]
struct TreeMatch {
    /// The path.
    path: String,
    /// What it is: `any`, `file`, `directory` or `link`.
    kind: &'static str,
    /// Whether the path matches only in its own case.
    match_case: bool,
    /// Whether it must be executable.
    executable: bool,
    /// Whether, a directory, it must hold something.
    non_empty: bool,
    /// The type a file there must be, where one is named.
    mime_type: Option<String>,
    /// The matches of which one must match as well.
    children: Vec<TreeMatch>,
}

/// The database's files made from `packages`, each a package's file name
/// and its contents -- those whose names end `.xml` read, the rest passed
/// over -- by their paths below the database's directory: `mime.cache`,
/// each type's document ([`document`]), `treemagic`, the volumes' rules
/// GIO guesses a mounted volume's type by, and `types`, the list of every
/// type Qt's reader takes.
///
/// # Errors
///
/// [`Undefined`], naming the package and the place in it of a definition
/// update-mime-database would refuse or pass over.
pub fn compiled(packages: &[(&str, &[u8])]) -> Result<BTreeMap<String, Vec<u8>>, Undefined> {
    let mut ordered: Vec<&(&str, &[u8])> = packages
        .iter()
        .filter(|(name, _)| {
            std::path::Path::new(name)
                .extension()
                .is_some_and(|extension| extension == "xml")
        })
        .collect();
    ordered.sort_by_key(|(name, _)| (*name == OVERRIDE, *name));
    let mut compiling = Compiling::default();
    for (package, contents) in ordered {
        let defined = |(at, why)| Undefined::Package {
            package: (*package).to_owned(),
            at,
            why,
        };
        let root: Element<Space> = atomos_xml::read_declared(contents, &BOUNDS, "mime-info")
            .map_err(|error| (error.at, Flaw::Unread(Box::new(error.why))))
            .map_err(defined)?;
        compiling.package(&root).map_err(defined)?;
    }
    compiling.files()
}

/// An element a type's document is given: its name, its attributes in no
/// namespace and its language, and its text.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Copied {
    /// Its local name.
    name: String,
    /// Its attributes, `xml:lang` among them, in order.
    attributes: Vec<(String, String)>,
    /// Its text.
    text: String,
}

impl Copied {
    /// Its `xml:lang`, where it has one.
    fn language(&self) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(name, _)| name == "xml:lang")
            .map(|(_, value)| value.as_str())
    }
}

/// The packages compiled so far.
#[derive(Default)]
struct Compiling {
    /// The database.
    database: Database,
    /// Each type's document's elements.
    documents: BTreeMap<String, Vec<Copied>>,
    /// The rules of tree magic, in the order read.
    tree_magic: Vec<TreeMagic>,
}

/// A refusal at its place.
type Refused = (Location, Flaw);

impl Compiling {
    /// The definitions of the package whose root is `root`.
    fn package(&mut self, root: &Element<Space>) -> Result<(), Refused> {
        if !root.is(Space::Mime, "mime-info") {
            return Err((root.at, Flaw::Rooted(root.name.clone())));
        }
        for definition in &root.children {
            if !definition.is(Space::Mime, "mime-type") {
                return Err((
                    definition.at,
                    Flaw::Unexpected {
                        found: definition.name.clone(),
                        wanted: "a mime-type",
                    },
                ));
            }
            self.definition(definition)?;
        }
        Ok(())
    }

    /// One `mime-type`'s definition.
    fn definition(&mut self, definition: &Element<Space>) -> Result<(), Refused> {
        let mime_type = required(definition, "type")?;
        // Each half a name of the type's document's path, `.` and `..` none.
        let named = mime_type.split_once('/').is_some_and(|(media, subtype)| {
            [media, subtype]
                .iter()
                .all(|half| !half.is_empty() && *half != "." && *half != "..")
                && !subtype.contains('/')
        });
        if !named {
            return Err((definition.at, Flaw::Named(mime_type.to_owned())));
        }
        // Of a media update-mime-database knows, as it warns of any other --
        // and so no type's document among the database's own files.
        if !mime_type
            .split_once('/')
            .is_some_and(|(media, _)| MEDIA.contains(&media))
        {
            return Err((definition.at, Flaw::Media(mime_type.to_owned())));
        }
        self.database.types.insert(mime_type.to_owned());
        self.documents.entry(mime_type.to_owned()).or_default();
        for field in definition
            .children
            .iter()
            .filter(|field| field.space == Space::Mime)
        {
            let copied = self.field(mime_type, field)?;
            if copied {
                self.copied(mime_type, field);
            }
        }
        Ok(())
    }

    /// One element of `mime_type`'s definition taken in: whether its
    /// document is given it.
    fn field(&mut self, mime_type: &str, field: &Element<Space>) -> Result<bool, Refused> {
        let database = &mut self.database;
        match field.name.as_str() {
            "glob" => {
                let weight = weighed(field, "weight")?;
                let case_sensitive = field.attribute("case-sensitive") == Some("true");
                let pattern = required(field, "pattern")?;
                if pattern == "*" {
                    return Err((field.at, Flaw::Everything));
                }
                if Kind::of(pattern) == Kind::Suffix && pattern.chars().count() - 1 > DEEPEST {
                    return Err((field.at, Flaw::Long(pattern.to_owned())));
                }
                database.globs.push(Glob {
                    pattern: if case_sensitive {
                        pattern.to_owned()
                    } else {
                        pattern.to_ascii_lowercase()
                    },
                    mime_type: mime_type.to_owned(),
                    weight,
                    case_sensitive,
                });
                Ok(true)
            }
            "glob-deleteall" => {
                database.globs.push(Glob {
                    pattern: NO_GLOBS.to_owned(),
                    mime_type: mime_type.to_owned(),
                    weight: 0,
                    case_sensitive: false,
                });
                Ok(true)
            }
            "magic" => {
                database.magic.push(magic(mime_type, field)?);
                Ok(false)
            }
            "magic-deleteall" => {
                database.magic.push(Magic {
                    priority: 0,
                    mime_type: mime_type.to_owned(),
                    matchlets: vec![Matchlet {
                        offset: 0,
                        range: 1,
                        word_size: 1,
                        value: NO_MAGIC.to_vec(),
                        mask: None,
                        children: Vec::new(),
                    }],
                });
                Ok(false)
            }
            "comment" | "acronym" | "expanded-acronym" => Ok(true),
            "alias" | "sub-class-of" => {
                let other = required(field, "type")?;
                if !other.contains('/') {
                    return Err((field.at, Flaw::Named(other.to_owned())));
                }
                if field.name == "alias" {
                    database
                        .aliases
                        .insert(other.to_owned(), mime_type.to_owned());
                } else {
                    database
                        .parents
                        .entry(mime_type.to_owned())
                        .or_default()
                        .push(other.to_owned());
                }
                Ok(true)
            }
            "root-XML" => {
                database
                    .namespaces
                    .insert(root_element(field)?, mime_type.to_owned());
                Ok(false)
            }
            "icon" | "generic-icon" => {
                let Some(icon) = field.attribute("name") else {
                    return Ok(false);
                };
                let icons = if field.name == "icon" {
                    &mut database.icons
                } else {
                    &mut database.generic_icons
                };
                icons.insert(mime_type.to_owned(), icon.to_owned());
                Ok(true)
            }
            "treemagic" => {
                self.tree_magic.push(TreeMagic {
                    priority: weighed(field, "priority")?,
                    mime_type: mime_type.to_owned(),
                    matches: tree_matches(field)?,
                });
                Ok(false)
            }
            // An element the specification does not name is no reader's.
            _ => Ok(false),
        }
    }

    /// `field` given to `mime_type`'s document: a comment in place of one
    /// of its language given before.
    fn copied(&mut self, mime_type: &str, field: &Element<Space>) {
        let copied = Copied {
            name: field.name.clone(),
            attributes: field
                .attributes
                .iter()
                .filter_map(|attribute| match attribute.space {
                    Space::None => Some((attribute.name.clone(), attribute.value.clone())),
                    Space::Xml => {
                        Some((format!("xml:{}", attribute.name), attribute.value.clone()))
                    }
                    Space::Mime | Space::Other => None,
                })
                .collect(),
            text: field.text.clone(),
        };
        let elements = self.documents.entry(mime_type.to_owned()).or_default();
        if copied.name == "comment"
            && let Some(old) = elements
                .iter()
                .position(|old| old.name == "comment" && old.language() == copied.language())
        {
            elements.remove(old);
        }
        elements.push(copied);
    }

    /// The database's files.
    fn files(self) -> Result<BTreeMap<String, Vec<u8>>, Undefined> {
        let mut files = BTreeMap::new();
        let database = self.database.ordered();
        files.insert(
            CACHE.to_owned(),
            written(&database).map_err(|_| Undefined::Large)?,
        );
        for (mime_type, elements) in &self.documents {
            files.insert(document(mime_type), written_document(mime_type, elements));
        }
        files.insert(TREE_MAGIC.to_owned(), written_tree_magic(self.tree_magic));
        // Every type a line, in order: the list Qt's reader of the cache
        // takes the types from, as update-mime-database's cache names none.
        let types: String = database
            .types()
            .flat_map(|mime_type| [mime_type, "\n"])
            .collect();
        files.insert(TYPES.to_owned(), types.into_bytes());
        Ok(files)
    }
}

/// The `treemagic` file of `rules`, as update-mime-database writes it: its
/// header, then the rules by priority, highest first, then by media and
/// subtype, those of one type in the order read -- each its `[priority:type]`
/// line and a line for each match, its depth before its `>`.
fn written_tree_magic(mut rules: Vec<TreeMagic>) -> Vec<u8> {
    rules.sort_by(|one, other| {
        other.priority.cmp(&one.priority).then_with(|| {
            media_and_subtype(&one.mime_type).cmp(&media_and_subtype(&other.mime_type))
        })
    });
    let mut out = String::new();
    for rule in &rules {
        let _ = writeln!(out, "[{}:{}]", rule.priority, rule.mime_type);
        tree_lines(&mut out, &rule.matches, 0);
    }
    let mut file = TREE_MAGIC_HEADER.to_vec();
    file.extend_from_slice(out.as_bytes());
    file
}

/// `mime_type`'s media and subtype, which update-mime-database orders by,
/// the one after the other.
fn media_and_subtype(mime_type: &str) -> (&str, &str) {
    mime_type.split_once('/').unwrap_or((mime_type, ""))
}

/// The lines of `matches` and those below them, at `depth`.
fn tree_lines(out: &mut String, matches: &[TreeMatch], depth: usize) {
    for each in matches {
        if depth > 0 {
            let _ = write!(out, "{depth}");
        }
        let _ = write!(out, ">\"{}\"={}", each.path, each.kind);
        for (flag, word) in [
            (each.match_case, "match-case"),
            (each.executable, "executable"),
            (each.non_empty, "non-empty"),
        ] {
            if flag {
                let _ = write!(out, ",{word}");
            }
        }
        if let Some(mime_type) = &each.mime_type {
            let _ = write!(out, ",{mime_type}");
        }
        out.push('\n');
        tree_lines(out, &each.children, depth + 1);
    }
}

/// The matches of `parent`, a `treemagic` or a `treematch`.
fn tree_matches(parent: &Element<Space>) -> Result<Vec<TreeMatch>, Refused> {
    parent
        .children
        .iter()
        .map(|field| {
            if !field.is(Space::Mime, "treematch") {
                return Err((
                    field.at,
                    Flaw::Unexpected {
                        found: field.name.clone(),
                        wanted: "a treematch",
                    },
                ));
            }
            let held = |what: &'static str, value: &str| {
                if value.contains(['\n', '"']) {
                    Err((
                        field.at,
                        Flaw::Volume {
                            what,
                            value: value.to_owned(),
                        },
                    ))
                } else {
                    Ok(value.to_owned())
                }
            };
            let path = held("path", present(field, "path")?)?;
            let kind = match field.attribute("type") {
                None => "any",
                Some("file") => "file",
                Some("directory") => "directory",
                Some("link") => "link",
                Some(other) => {
                    return Err((
                        field.at,
                        Flaw::Volume {
                            what: "type",
                            value: other.to_owned(),
                        },
                    ));
                }
            };
            let set = |name: &str| field.attribute(name) == Some("true");
            let mime_type = match field.attribute("mimetype") {
                Some(mime_type) if mime_type.contains(['\n', ',']) => {
                    return Err((
                        field.at,
                        Flaw::Volume {
                            what: "mimetype",
                            value: mime_type.to_owned(),
                        },
                    ));
                }
                other => other.map(str::to_owned),
            };
            Ok(TreeMatch {
                path,
                kind,
                match_case: set("match-case"),
                executable: set("executable"),
                non_empty: set("non-empty"),
                mime_type,
                children: tree_matches(field)?,
            })
        })
        .collect()
}

/// The document of `mime_type`, holding `elements`.
fn written_document(mime_type: &str, elements: &[Copied]) -> Vec<u8> {
    let mut out = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<mime-type xmlns=\"{NAMESPACE}\" type=\"{}\">\n  \
         <!--Written by atomos from the packages' definitions. DO NOT EDIT!-->\n",
        atomos_xml::escaped(mime_type)
    );
    for element in elements {
        let _ = write!(out, "  <{}", element.name);
        for (name, value) in &element.attributes {
            let _ = write!(out, " {name}=\"{}\"", atomos_xml::escaped(value));
        }
        if element.text.is_empty() {
            out.push_str("/>\n");
        } else {
            let _ = writeln!(
                out,
                ">{}</{}>",
                atomos_xml::escaped(&element.text),
                element.name
            );
        }
    }
    out.push_str("</mime-type>\n");
    out.into_bytes()
}

/// The value of `field`'s attribute `name`, which it must have and not
/// empty.
fn required<'a>(field: &'a Element<Space>, name: &'static str) -> Result<&'a str, Refused> {
    field
        .attribute(name)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| missing(field, name))
}

/// The value of `field`'s attribute `name`, which it must have, empty or
/// not.
fn present<'a>(field: &'a Element<Space>, name: &'static str) -> Result<&'a str, Refused> {
    field.attribute(name).ok_or_else(|| missing(field, name))
}

/// `field` refused for lacking `name`.
fn missing(field: &Element<Space>, name: &'static str) -> Refused {
    (
        field.at,
        Flaw::Missing {
            element: field.name.clone(),
            attribute: name,
        },
    )
}

/// `field`'s weight or priority, `name`: a number from 0 to 100, 50 where
/// it gives none.
fn weighed(field: &Element<Space>, name: &'static str) -> Result<u8, Refused> {
    let Some(value) = field.attribute(name) else {
        return Ok(DEFAULT_WEIGHT);
    };
    value
        .parse::<u8>()
        .ok()
        .filter(|weight| *weight <= 100 && value.bytes().all(|byte| byte.is_ascii_digit()))
        .ok_or_else(|| {
            (
                field.at,
                Flaw::Weighed {
                    what: name,
                    value: value.to_owned(),
                },
            )
        })
}

/// The rule of magic of `mime_type` a `magic` element gives.
fn magic(mime_type: &str, field: &Element<Space>) -> Result<Magic, Refused> {
    let priority = u32::from(weighed(field, "priority")?);
    let matchlets = matchlets(field)?;
    if matchlets.is_empty() {
        return Err((field.at, Flaw::Incomplete));
    }
    Ok(Magic {
        priority,
        mime_type: mime_type.to_owned(),
        matchlets,
    })
}

/// The namespace and local name a `root-XML` element gives: not both
/// empty, and neither holding a space or a line feed.
fn root_element(field: &Element<Space>) -> Result<(String, String), Refused> {
    let namespace = present(field, "namespaceURI")?;
    let local = present(field, "localName")?;
    let spaced = |text: &str| text.contains([' ', '\n']);
    if (namespace.is_empty() && local.is_empty()) || spaced(namespace) || spaced(local) {
        return Err((
            field.at,
            Flaw::RootElement {
                namespace: namespace.to_owned(),
                local: local.to_owned(),
            },
        ));
    }
    Ok((namespace.to_owned(), local.to_owned()))
}

/// The matchlets of `parent`, a `magic` or a `match`.
fn matchlets(parent: &Element<Space>) -> Result<Vec<Matchlet>, Refused> {
    parent
        .children
        .iter()
        .map(|field| {
            if !field.is(Space::Mime, "match") {
                return Err((
                    field.at,
                    Flaw::Unexpected {
                        found: field.name.clone(),
                        wanted: "a match",
                    },
                ));
            }
            let (offset, range) = offsets(field)?;
            let kind = required(field, "type")?;
            let (width, big_endian, word_size) = match kind {
                "string" => (0, true, 1),
                "byte" => (1, true, 1),
                "big16" => (2, true, 1),
                "big32" => (4, true, 1),
                "little16" => (2, false, 1),
                "little32" => (4, false, 1),
                "host16" => (2, true, 2),
                "host32" => (4, true, 4),
                other => return Err((field.at, Flaw::Kind(other.to_owned()))),
            };
            let value = required(field, "value")?;
            let number = |what: &'static str, text: &str| {
                number(text, width, big_endian).ok_or_else(|| {
                    (
                        field.at,
                        Flaw::Number {
                            what,
                            value: text.to_owned(),
                        },
                    )
                })
            };
            let value = if width == 0 {
                unescaped(value)
            } else {
                number("value", value)?
            };
            let mask = match field.attribute("mask") {
                None => None,
                Some(mask) if width == 0 => Some(
                    string_mask(mask, value.len())
                        .ok_or_else(|| (field.at, Flaw::Mask(mask.to_owned())))?,
                ),
                Some(mask) => Some(number("mask", mask)?),
            };
            Ok(Matchlet {
                offset,
                range,
                word_size,
                value,
                mask,
                children: matchlets(field)?,
            })
        })
        .collect()
}

/// A match's offset and range: `<start>`, or `<start>:<end>` of a range
/// from the start to the end, both in it.
fn offsets(field: &Element<Space>) -> Result<(u32, u32), Refused> {
    let text = required(field, "offset")?;
    let refused = || (field.at, Flaw::Offset(text.to_owned()));
    let decimal = |text: &str| {
        text.bytes()
            .all(|byte| byte.is_ascii_digit())
            .then(|| text.parse::<u32>().ok())
            .flatten()
    };
    match text.split_once(':') {
        None => Ok((decimal(text).ok_or_else(refused)?, 1)),
        Some((start, end)) => {
            let (start, end) = (
                decimal(start).ok_or_else(refused)?,
                decimal(end).ok_or_else(refused)?,
            );
            let range = end
                .checked_sub(start)
                .and_then(|range| range.checked_add(1));
            Ok((start, range.ok_or_else(refused)?))
        }
    }
}

/// `text`, a number as strtoul(3) reads one of base 0 -- `0x` and
/// hexadecimal digits, `0` and octal ones, or decimal ones -- as `width`
/// bytes, big-endian where `big_endian`; none where it is no number or
/// does not fit.
fn number(text: &str, width: usize, big_endian: bool) -> Option<Vec<u8>> {
    let (digits, radix) =
        if let Some(hexadecimal) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
            (hexadecimal, 16)
        } else if text.len() > 1 && text.starts_with('0') {
            (&text[1..], 8)
        } else {
            (text, 10)
        };
    if digits.is_empty() || !digits.chars().all(|digit| digit.is_digit(radix)) {
        return None;
    }
    let value = u64::from_str_radix(digits, radix).ok()?;
    let bytes = value.to_be_bytes();
    let (high, low) = bytes.split_at(8 - width);
    if high.iter().any(|byte| *byte != 0) {
        return None;
    }
    let mut out = low.to_vec();
    if !big_endian {
        out.reverse();
    }
    Some(out)
}

/// A string match's mask, `0x` and up to two hexadecimal digits for each
/// byte of a value `length` bytes long, from its first byte: the bytes it
/// gives no digits for are nought.
fn string_mask(text: &str, length: usize) -> Option<Vec<u8>> {
    let digits = text.strip_prefix("0x")?;
    if digits.len() > length * 2 {
        return None;
    }
    let mut mask = vec![0; length];
    for (index, digit) in digits.chars().enumerate() {
        let nibble = u8::try_from(digit.to_digit(16)?).ok()?;
        mask[index / 2] |= if index % 2 == 0 { nibble << 4 } else { nibble };
    }
    Some(mask)
}

/// A string match's value, its escapes as update-mime-database reads them
/// (file(1)'s): `\n`, `\r`, `\b`, `\t`, `\f`, `\v`, up to three octal
/// digits, `\x` and up to two hexadecimal ones -- `x` itself where none
/// follows -- and any other character after a `\` as itself; a `\` that
/// ends the value, nothing.
fn unescaped(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while let Some(&byte) = bytes.get(index) {
        index += 1;
        if byte != b'\\' {
            out.push(byte);
            continue;
        }
        let Some(&escaped) = bytes.get(index) else {
            break;
        };
        index += 1;
        match escaped {
            b'n' => out.push(b'\n'),
            b'r' => out.push(b'\r'),
            b'b' => out.push(0x08),
            b't' => out.push(b'\t'),
            b'f' => out.push(0x0c),
            b'v' => out.push(0x0b),
            b'0'..=b'7' => {
                let mut value = u32::from(escaped - b'0');
                for _ in 0..2 {
                    match bytes.get(index) {
                        Some(digit @ b'0'..=b'7') => {
                            value = (value << 3) | u32::from(digit - b'0');
                            index += 1;
                        }
                        _ => break,
                    }
                }
                out.push(value.to_le_bytes()[0]);
            }
            b'x' => {
                let mut value: Option<u8> = None;
                for _ in 0..2 {
                    match bytes
                        .get(index)
                        .and_then(|digit| char::from(*digit).to_digit(16))
                    {
                        Some(digit) => {
                            value = Some((value.unwrap_or(0) << 4) | digit.to_le_bytes()[0]);
                            index += 1;
                        }
                        None => break,
                    }
                }
                out.push(value.unwrap_or(b'x'));
            }
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests;
