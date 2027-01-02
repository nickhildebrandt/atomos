// SPDX-License-Identifier: Apache-2.0

//! What a document permits to be changed: one table, [`permits`], asked
//! by every save of the writer before a byte is written
//! ([`crate::draft::Draft::prepare`], [`crate::clean::clean_copy`]) and
//! by a signature's validation for its verdict (decision 0254 sections 6
//! and 7).
//!
//! A certification signature's `DocMDP` level (ISO 32000-2 section
//! 12.8.2.2.1, Table 257) states which changes invalidate it: 1 none; 2
//! filling in forms, instantiating page templates and signing; 3 those
//! and annotations; absent, 2. A DSS or a document timestamp added in an
//! update is no change at any level. Where the catalogue's permissions
//! dictionary refers to the certification (Table 263) those changes are
//! prevented: that certification's level is the table's. A `DocMDP`
//! reference no permissions dictionary refers to is detected by a
//! signature's validation, not prevented; its signature is one more the
//! document is signed by. A signed approval signature's field lock (Table
//! 236, PDF 2.0) can set its own level, which only narrows the one in
//! force; and it locks form fields against a change of their value -- all
//! of them, those it names, or all but those it names -- as the
//! signature's `FieldMDP` transform does (section 12.8.2.4). The strictest
//! level of the certification and of every lock is the one in force.
//!
//! A change that writes the document whole -- a clean copy, a change of
//! its protection, which is written as a clean copy under a new key --
//! breaks every signature, and is refused for a signed document (decision
//! 0254 section 6); this table is the one place that rule is held.
//!
//! The table's inputs are read from the file by [`Restrictions::of`]; a
//! draft reads them from the file as it was opened and as it was last
//! saved, and holds the stricter of the two, so that nothing a session
//! changes in its overlay -- a `/Perms` it deletes -- lifts them. What
//! the reading cannot read as the standard writes it is read as the
//! strictest it could mean: a certification whose level is no level of
//! Table 257, or whose signature holds no `DocMDP` reference, as level 1; a
//! lock whose level is no level as level 1; a lock whose `/Action` is
//! missing or unknown, or that names its fields by no array, as a lock
//! of every field; a lock's field name that cannot be read as a lock of
//! every field where it includes names, and as no exception where it
//! excludes them.
//!
//! A field is named by its fully qualified name (section 12.7.4.2); a
//! lock that names a field holds the field and every field below it (a
//! name, a period and more). A signature in a new field changes the
//! value of no field a lock holds, and is asked of the level alone.
//!
//! An encrypted document's access permissions (section 7.6.1, Table 22)
//! bind whoever opened it with the user's password, or as a recipient of
//! a public-key handler; the owner's password lifts them all
//! ([`Access`]). Each kind asks the bits that bear on it: an annotation
//! or a stamp bit 6; a form field's value, or a signature in an existing
//! field, bit 9 or bit 6; a signature in a new field bits 6 and 4; a page
//! template, an arrangement bit 11 (assembly); metadata and validation
//! data bit 4; printing bit 3, and faithfully bit 12 beside it; copying
//! bit 5. A change of the protection is the owner's alone. The standard
//! handler's revision 2 knows bits 3 to 6 alone: there bit 6 fills forms
//! and bit 4 assembles, and printing is faithful. Extracting pages into
//! a new document, and a clean copy, write the content into a file
//! without the document's protection -- the writer writes no encryption
//! dictionary, and does not seal a copy again under the same `/P` --
//! so each takes the protection off, and is the owner's alone, as a
//! change of the protection is. Neither changes the source, so
//! extracting is asked of no signature's level. A recipient of a
//! public-key handler is never the owner (section 7.6.5 names none): a
//! document encrypted for recipients is never extracted from nor copied
//! clean, a departure on the safe side from a reader that lets a
//! recipient whose bits grant it.
//!
//! Every other change -- one no kind above names -- is [`Kind::Other`]:
//! no level permits it, and a user needs bit 4 (Table 22's "other than
//! those controlled by bits 6, 9, and 11"). A save asks it of each object
//! its update writes beyond what the kinds the object was written by
//! write ([`crate::draft`]).

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;

use atomos_cryptography::pdf::{Authority, Revision};
use atomos_pdf_syntax::cross_reference::CrossReference;
use atomos_pdf_syntax::document::Document;
use atomos_pdf_syntax::encryption::{Handler, Permissions};
use atomos_pdf_syntax::object::{
    Array, Dictionary, MaybeReference, Name, Number, Object, ObjectIdentifier, String,
};

/// A kind of change a save makes: the rows of the table.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// An annotation added, changed or removed (section 12.5), other than
    /// a stamp.
    Annotation,
    /// A stamp: the appearance of a visible signature, drawn or typed, an
    /// annotation of subtype `Stamp` that proves nothing by itself
    /// (decision 0254 section 7).
    Stamp,
    /// The value of the form field of this fully qualified name.
    FormValue(Arc<str>),
    /// A signature: in the empty signature field of this fully qualified
    /// name, or in a new one (none).
    Signature(Option<Arc<str>>),
    /// A page template instantiated (section 12.7.7).
    PageTemplate,
    /// Pages rotated, reordered, deleted or inserted, or the outline
    /// changed.
    Arrangement,
    /// The document's metadata: its information dictionary or its XMP.
    Metadata,
    /// The document's protection: a password or the access permissions
    /// set, changed or removed, written as a clean copy.
    Protection,
    /// The document written whole: "Save a clean copy".
    CleanCopy,
    /// Validation data: a DSS (section 12.8.4.3) or a document timestamp
    /// (section 12.8.5).
    Validation,
    /// The document printed: faithfully, to a form a faithful digital
    /// copy could be made of, or only in a low-level representation.
    /// It changes nothing; the viewer asks it (06-uipdfviewer).
    Print {
        /// Whether at the highest quality (Table 22's bit 12).
        faithful: bool,
    },
    /// Text and graphics copied out of the document. It changes nothing;
    /// the viewer asks it.
    Copy,
    /// Pages taken into a new document: extracted, or merged with others'.
    /// The source is not changed.
    Extraction,
    /// A change no kind above names: a page's content, resources or
    /// actions, the catalogue beyond what a kind names, an object written
    /// beyond what the kind it was written by writes.
    Other,
}

impl Kind {
    /// The field whose value the change sets, where it sets one.
    fn field(&self) -> Option<&str> {
        match self {
            Self::FormValue(field) | Self::Signature(Some(field)) => Some(field),
            _ => None,
        }
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Annotation => formatter.write_str("adding, changing or removing an annotation"),
            Self::Stamp => formatter.write_str("placing a stamp"),
            Self::FormValue(field) => {
                write!(
                    formatter,
                    "changing the value of the form field \"{field}\""
                )
            }
            Self::Signature(Some(field)) => write!(formatter, "signing in the field \"{field}\""),
            Self::Signature(None) => formatter.write_str("signing in a new field"),
            Self::PageTemplate => formatter.write_str("instantiating a page template"),
            Self::Arrangement => formatter.write_str("arranging the pages or the outline"),
            Self::Metadata => formatter.write_str("changing the document's metadata"),
            Self::Protection => formatter.write_str("changing the document's protection"),
            Self::CleanCopy => formatter.write_str("saving a clean copy"),
            Self::Validation => formatter.write_str("adding validation data"),
            Self::Print { faithful: true } => formatter.write_str("printing it faithfully"),
            Self::Print { faithful: false } => formatter.write_str("printing it"),
            Self::Copy => formatter.write_str("copying its text and graphics"),
            Self::Extraction => formatter.write_str("taking its pages into another document"),
            Self::Other => {
                formatter.write_str("changing it beyond what a named kind of change writes")
            }
        }
    }
}

/// A level of the changes a signature permits: a `DocMDP` transform's `/P`
/// (Table 257) or a field lock's (Table 236). The stricter orders first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    /// 1: no change.
    Nothing,
    /// 2: filling in forms, instantiating page templates and signing.
    Forms,
    /// 3: those, and annotations.
    Annotations,
}

impl Level {
    /// The level `/P`'s value `value` names; none for a value that names
    /// none.
    #[must_use]
    pub fn of(value: i64) -> Option<Self> {
        match value {
            1 => Some(Self::Nothing),
            2 => Some(Self::Forms),
            3 => Some(Self::Annotations),
            _ => None,
        }
    }

    /// Whether the level permits a change of `kind`.
    fn admits(self, kind: &Kind) -> bool {
        match kind {
            Kind::Validation | Kind::Print { .. } | Kind::Copy | Kind::Extraction => true,
            Kind::FormValue(_) | Kind::Signature(_) | Kind::PageTemplate => self >= Self::Forms,
            Kind::Annotation | Kind::Stamp => self == Self::Annotations,
            Kind::Arrangement
            | Kind::Metadata
            | Kind::Protection
            | Kind::CleanCopy
            | Kind::Other => false,
        }
    }
}

impl fmt::Display for Level {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Nothing => "no change",
            Self::Forms => "only filling in its form, instantiating page templates and signing",
            Self::Annotations => {
                "only filling in its form, instantiating page templates, signing and annotations"
            }
        })
    }
}

/// The form fields a lock holds.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Fields {
    /// Every field.
    All,
    /// The fields named, and those below them.
    Include(Vec<Arc<str>>),
    /// Every field but those named and those below them.
    Exclude(Vec<Arc<str>>),
}

impl Fields {
    /// Whether the lock holds the field named `field`: a field it names,
    /// one below it, and -- where it includes names -- one above a field
    /// it names, whose value a field below may inherit (section 12.7.4.1).
    #[must_use]
    pub fn holds(&self, field: &str) -> bool {
        let listed = |names: &[Arc<str>]| names.iter().any(|name| covers(name, field));
        match self {
            Self::All => true,
            Self::Include(names) => listed(names) || names.iter().any(|name| covers(field, name)),
            Self::Exclude(names) => !listed(names),
        }
    }
}

/// Whether the fully qualified name `name` is `field` or one of its
/// ancestors'.
fn covers(name: &str, field: &str) -> bool {
    field
        .strip_prefix(name)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
}

/// A signed signature's lock: the fields whose values it holds, and the
/// level it sets.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Lock {
    /// The fully qualified name of the signature field it is of.
    pub signature: Arc<str>,
    /// The fields it holds.
    pub fields: Fields,
    /// The level it sets, where it sets one.
    pub level: Option<Level>,
}

/// What an encrypted document grants whoever opened it: its security
/// handler, and the permissions it was opened with (Table 22).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Access {
    /// The handler, with the standard handler's revision.
    pub handler: Handler,
    /// Who the password showed the reader to be, and `/P`'s bits.
    pub permissions: Permissions,
}

impl Access {
    /// Whether the access permits a change of `kind`: everything to the
    /// owner; to a user, what the bits that bear on the kind grant.
    #[must_use]
    pub fn grants(&self, kind: &Kind) -> bool {
        if self.permissions.authority == Authority::Owner {
            return true;
        }
        let bit = |number| self.permissions.grants(number);
        // Revision 2 reads bits 3 to 6 alone: bit 6 fills forms, bit 4
        // assembles, and a print is faithful.
        let early = self.handler == Handler::Standard(Revision::R2);
        let fill = bit(6) || (!early && bit(9));
        let assemble = if early { bit(4) } else { bit(11) };
        match kind {
            Kind::Annotation | Kind::Stamp => bit(6),
            Kind::FormValue(_) | Kind::Signature(Some(_)) => fill,
            Kind::Signature(None) => bit(6) && bit(4),
            Kind::PageTemplate | Kind::Arrangement => assemble,
            Kind::Metadata | Kind::Validation | Kind::Other => bit(4),
            // Each writes the content without the protection.
            Kind::Protection | Kind::CleanCopy | Kind::Extraction => false,
            Kind::Print { faithful } => bit(3) && (!faithful || early || bit(12)),
            Kind::Copy => bit(5),
        }
    }

    /// The access of `self` and of `other` at once: a user where either
    /// is one, the bits both grant, `self`'s handler.
    #[must_use]
    fn joined(self, other: Self) -> Self {
        let authority = if self.permissions.authority == Authority::User
            || other.permissions.authority == Authority::User
        {
            Authority::User
        } else {
            Authority::Owner
        };
        Self {
            handler: self.handler,
            permissions: Permissions {
                authority,
                bits: self.permissions.bits & other.permissions.bits,
            },
        }
    }
}

/// How deep the form's tree of fields is read, as the page tree's walk
/// reads pages: a field below it is not read, and the document is held to
/// no change ([`Setter::Overdeep`]).
pub const DEEPEST_FIELD: usize = 64;

/// What a document's signatures restrict, and what its encryption
/// grants, as the table reads them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Restrictions {
    /// Whether the document is signed: a signature field holds a value,
    /// or the catalogue holds a permissions dictionary (section 12.8.4).
    pub signed: bool,
    /// The level of its certification, where it is certified.
    pub certification: Option<Level>,
    /// The locks of its signed signature fields.
    pub locks: Vec<Lock>,
    /// What its encryption grants whoever opened it; none for a plain
    /// document.
    pub access: Option<Access>,
    /// Whether its form was read only in part: it nests fields deeper
    /// than [`DEEPEST_FIELD`], holds more than [`MOST_FIELDS`] or names
    /// one by more than [`LONGEST_NAME`] bytes. What lies past is unread,
    /// so the document is read as signed and as permitting no change.
    pub overdeep: bool,
}

/// What set the level in force.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Setter {
    /// The document's form, read only in part -- nested too deep, too
    /// many fields or too long a name: a signature past may restrict
    /// anything.
    Overdeep,
    /// The document's certification.
    Certification,
    /// The lock of the signature in the field of this fully qualified
    /// name.
    Lock(Arc<str>),
}

impl fmt::Display for Setter {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Overdeep => write!(
                formatter,
                "the document's form, nested deeper than {DEEPEST_FIELD} levels, of more than {MOST_FIELDS} fields or naming one by more than {LONGEST_NAME} bytes,"
            ),
            Self::Certification => formatter.write_str("the document's certification"),
            Self::Lock(field) => write!(formatter, "the signature in the field \"{field}\""),
        }
    }
}

impl Restrictions {
    /// Whether any signature is in the document: a certification or a lock
    /// is a signature's.
    #[must_use]
    pub fn is_signed(&self) -> bool {
        self.signed || self.overdeep || self.certification.is_some() || !self.locks.is_empty()
    }

    /// The level in force -- the strictest of the certification's and
    /// every lock's, and no change where the form is read only in part --
    /// and what set it: the form read in part first, then the
    /// certification where a lock sets the same; none where nothing sets
    /// one.
    #[must_use]
    pub fn level(&self) -> Option<(Level, Setter)> {
        let overdeep = self.overdeep.then_some((Level::Nothing, Setter::Overdeep));
        let certification = self
            .certification
            .map(|level| (level, Setter::Certification));
        let locks = self
            .locks
            .iter()
            .filter_map(|lock| Some((lock.level?, Setter::Lock(Arc::clone(&lock.signature)))));
        overdeep
            .into_iter()
            .chain(certification)
            .chain(locks)
            .min_by_key(|(level, _)| *level)
    }

    /// The restrictions of `self` and of `other` at once: signed where
    /// either is, the stricter certification, the locks of both, and the
    /// access both grant.
    #[must_use]
    pub fn joined(mut self, other: Self) -> Self {
        self.signed |= other.signed;
        self.overdeep |= other.overdeep;
        self.certification = match (self.certification, other.certification) {
            (Some(one), Some(other)) => Some(one.min(other)),
            (one, other) => one.or(other),
        };
        self.access = match (self.access, other.access) {
            (Some(one), Some(other)) => Some(one.joined(other)),
            (one, other) => one.or(other),
        };
        for lock in other.locks {
            if !self.locks.contains(&lock) {
                self.locks.push(lock);
            }
        }
        self
    }

    /// The restrictions `document`'s file states: its catalogue's
    /// permissions dictionary, the signed signature fields of its
    /// interactive form -- read through each field's ancestors for what it
    /// inherits (`/FT`, `/V`; section 12.7.4.1), no deeper than
    /// [`DEEPEST_FIELD`], no more than [`MOST_FIELDS`] and no name longer
    /// than [`LONGEST_NAME`] bytes -- and what its encryption grants the
    /// one who opened it. A signature field is signed where it holds
    /// a `/V`, whatever the value is; its references are read where the
    /// value is a dictionary.
    #[must_use]
    pub fn of(document: &Document) -> Self {
        let cross_reference = document.cross_reference();
        let mut restrictions = Self {
            access: document.encryption().map(|(handler, permissions)| Access {
                handler,
                permissions,
            }),
            ..Self::default()
        };
        let catalogue = cross_reference
            .get::<Dictionary<'_>>(cross_reference.catalogue())
            .unwrap_or_default();
        if catalogue.contains_key(b"Perms") {
            restrictions.signed = true;
        }
        if let Some(permissions) = catalogue.get::<Dictionary<'_>>(b"Perms")
            && permissions.contains_key(b"DocMDP")
        {
            let level = permissions
                .get::<Dictionary<'_>>(b"DocMDP")
                .as_ref()
                .and_then(certified)
                .unwrap_or(Level::Nothing);
            restrictions.certification = Some(level);
        }
        let whole = walk_form(cross_reference, &catalogue, &mut |field| {
            if field.signature && field.valued {
                restrictions.signed = true;
                restrictions.read_signature(field.name, field.dictionary, field.value);
            }
        });
        restrictions.overdeep |= !whole;
        restrictions
    }

    /// What the signed signature field `field`, named `name`, restricts:
    /// its own lock, and the locks of its signature `value`'s `FieldMDP`
    /// references, where the value is a dictionary.
    fn read_signature(
        &mut self,
        name: &Arc<str>,
        field: &Dictionary<'_>,
        value: Option<&Dictionary<'_>>,
    ) {
        let signature = Arc::clone(name);
        if field.contains_key(b"Lock") {
            let lock = lock(Arc::clone(&signature), field.get::<Dictionary<'_>>(b"Lock"));
            self.add(lock);
        }
        for reference in value
            .and_then(|value| value.get::<Array<'_>>(b"Reference"))
            .iter()
            .flat_map(Array::filter_iter::<Dictionary<'_>>)
        {
            if reference
                .get::<Name<'_>>(b"TransformMethod")
                .is_some_and(|method| &*method == b"FieldMDP")
            {
                let parameters = reference.get::<Dictionary<'_>>(b"TransformParams");
                self.add(lock(Arc::clone(&signature), parameters));
            }
        }
    }

    /// `lock` among the locks, once.
    fn add(&mut self, lock: Lock) {
        if !self.locks.contains(&lock) {
            self.locks.push(lock);
        }
    }
}

/// How many fields of the form's tree are read, a field reached again
/// counted again: a form of more is read in part, and the document is
/// held to no change ([`Setter::Overdeep`]).
pub const MOST_FIELDS: usize = 65_536;

/// How long a field's fully qualified name is read, in bytes: a form
/// that names a field by a longer one is read in part, and the document
/// is held to no change ([`Setter::Overdeep`]).
pub const LONGEST_NAME: usize = 1024;

/// A field of the form's tree as [`walk_form`] reads it.
pub(crate) struct Field<'w, 'a> {
    /// Its object number, where it is an indirect object.
    pub(crate) number: Option<u32>,
    /// Its fully qualified name.
    pub(crate) name: &'w Arc<str>,
    /// Its dictionary.
    pub(crate) dictionary: &'w Dictionary<'a>,
    /// Whether it is a signature field, by its own `/FT` or the one it
    /// inherits.
    pub(crate) signature: bool,
    /// Whether it or a field above it holds a `/V`, of any type.
    pub(crate) valued: bool,
    /// The value it holds or inherits, where it is a dictionary.
    pub(crate) value: Option<&'w Dictionary<'a>>,
}

/// Each field of the interactive form of the document whose catalogue is
/// `catalogue`, handed to `visit`, read through its ancestors for what it
/// inherits (`/FT`, `/V`; section 12.7.4.1): a field none of its own
/// ancestors, no deeper than [`DEEPEST_FIELD`], named by no more than
/// [`LONGEST_NAME`] bytes, at most [`MOST_FIELDS`] of them. Whether the
/// whole form was read: false where a field lay past one of the bounds,
/// and it and what is below it were not read.
pub(crate) fn walk_form<'a>(
    cross_reference: &'a CrossReference,
    catalogue: &Dictionary<'a>,
    visit: &mut dyn FnMut(&Field<'_, 'a>),
) -> bool {
    let roots = catalogue
        .get::<Dictionary<'_>>(b"AcroForm")
        .and_then(|form| form.get::<Array<'_>>(b"Fields"));
    let mut seen = BTreeSet::new();
    let mut whole = true;
    let mut queued = 0_usize;
    let mut pending: Vec<Node<'a>> = Vec::new();
    for field in roots.iter().flat_map(Array::items) {
        if queued == MOST_FIELDS {
            whole = false;
            break;
        }
        queued += 1;
        pending.push(Node {
            field,
            parent: None,
            signature: false,
            valued: false,
            value: None,
            depth: 1,
            ancestors: None,
        });
    }
    while let Some(node) = pending.pop() {
        if node.depth > DEEPEST_FIELD {
            whole = false;
            continue;
        }
        let Some((identifier, field, first)) = node.field(cross_reference, &mut seen) else {
            continue;
        };
        let Some(name) = qualified(node.parent.as_ref(), &field) else {
            whole = false;
            continue;
        };
        let signature = field
            .get::<Name<'_>>(b"FT")
            .map_or(node.signature, |kind| &*kind == b"Sig");
        let valued = node.valued || field.contains_key(b"V");
        let value = if field.contains_key(b"V") {
            field.get::<Dictionary<'_>>(b"V").map(Arc::new)
        } else {
            node.value.clone()
        };
        visit(&Field {
            number: identifier.map(|identifier| identifier.number),
            name: &name,
            dictionary: &field,
            signature,
            valued,
            value: value.as_deref(),
        });
        // A field reached again with what it inherited before is read by
        // its name here, and what is below it was read already.
        let Some(kids) = field.get::<Array<'_>>(b"Kids").filter(|_| first) else {
            continue;
        };
        let ancestors = match identifier {
            Some(identifier) => Some(Arc::new(Ancestor {
                identifier,
                above: node.ancestors.clone(),
            })),
            None => node.ancestors.clone(),
        };
        for kid in kids.items() {
            if queued == MOST_FIELDS {
                whole = false;
                break;
            }
            queued += 1;
            pending.push(Node {
                field: kid,
                parent: Some(Arc::clone(&name)),
                signature,
                valued,
                value: value.clone(),
                depth: node.depth + 1,
                ancestors: ancestors.clone(),
            });
        }
    }
    whole
}

/// A field of the form's tree waiting to be read, with what it inherits.
struct Node<'a> {
    /// The field, or the reference to it.
    field: MaybeReference<'a>,
    /// Its parent's fully qualified name.
    parent: Option<Arc<str>>,
    /// Whether its parent is a signature field.
    signature: bool,
    /// Whether its parent holds a `/V`, of any type.
    valued: bool,
    /// Its parent's value, where it is a dictionary.
    value: Option<Arc<Dictionary<'a>>>,
    /// Its depth in the tree, the roots at 1.
    depth: usize,
    /// The indirect field nearest above it on its way from its root, each
    /// holding the one above: shared by every field below it.
    ancestors: Option<Arc<Ancestor>>,
}

/// An indirect field above a field of the form's tree.
struct Ancestor {
    /// The field.
    identifier: ObjectIdentifier,
    /// The indirect field above it, where there is one.
    above: Option<Arc<Ancestor>>,
}

impl Node<'_> {
    /// Whether `identifier` is one of the indirect fields above it.
    fn descends_from(&self, identifier: ObjectIdentifier) -> bool {
        let mut ancestor = self.ancestors.as_deref();
        while let Some(each) = ancestor {
            if each.identifier == identifier {
                return true;
            }
            ancestor = each.above.as_deref();
        }
        false
    }
}

impl<'a> Node<'a> {
    /// The field's identifier, where it is an indirect object, its
    /// dictionary, and whether it is reached first with what it inherits
    /// here; none where it is no dictionary or one of its own ancestors (a
    /// cycle of `/Kids`). A field another parent names is read by each
    /// name, and read through again where that parent is a signature
    /// field or holds a value the first did not: it is signed where either
    /// makes it so.
    fn field(
        &self,
        cross_reference: &'a CrossReference,
        seen: &mut BTreeSet<(ObjectIdentifier, bool, bool)>,
    ) -> Option<(Option<ObjectIdentifier>, Dictionary<'a>, bool)> {
        match &self.field {
            MaybeReference::Indirect(identifier) => {
                if self.descends_from(*identifier) {
                    return None;
                }
                let first = seen.insert((*identifier, self.signature, self.valued));
                cross_reference
                    .get::<Dictionary<'a>>(*identifier)
                    .map(|field| (Some(*identifier), field, first))
            }
            MaybeReference::Direct(Object::Dictionary(field)) => Some((None, field.clone(), true)),
            MaybeReference::Direct(_) => None,
        }
    }
}

/// The fully qualified name of `field` below a field named `parent`: the
/// parent's, a period, and its own partial name `/T`, where each is; none
/// where it would be longer than [`LONGEST_NAME`] bytes. A partial name
/// longer than that is not read.
fn qualified(parent: Option<&Arc<str>>, field: &Dictionary<'_>) -> Option<Arc<str>> {
    let partial = field.get::<String<'_>>(b"T");
    if partial
        .as_ref()
        .is_some_and(|partial| partial.as_bytes().len() > LONGEST_NAME)
    {
        return None;
    }
    let partial = partial.and_then(|partial| text(&partial));
    let name: Arc<str> = match (parent.filter(|parent| !parent.is_empty()), partial) {
        (Some(parent), Some(partial)) => Arc::from(format!("{parent}.{partial}")),
        (Some(parent), None) => Arc::clone(parent),
        (None, Some(partial)) => partial,
        (None, None) => Arc::from(""),
    };
    (name.len() <= LONGEST_NAME).then_some(name)
}

/// The text of the text string `string`; none where the document's
/// budget refuses it.
fn text(string: &String<'_>) -> Option<Arc<str>> {
    string.text().ok().map(|text| Arc::from(text.as_str()))
}

/// The level of the certification `signature`, a signature dictionary the
/// permissions dictionary refers to: its `DocMDP` reference's; none where
/// it holds no `DocMDP` reference.
fn certified(signature: &Dictionary<'_>) -> Option<Level> {
    signature
        .get::<Array<'_>>(b"Reference")?
        .filter_iter::<Dictionary<'_>>()
        .find(|reference| {
            reference
                .get::<Name<'_>>(b"TransformMethod")
                .is_some_and(|method| &*method == b"DocMDP")
        })
        .map(|reference| certification_level(&reference))
}

/// The level of the `DocMDP` signature reference `reference`: its transform
/// parameters' `/P`, 2 where it names none, 1 where it names no level.
fn certification_level(reference: &Dictionary<'_>) -> Level {
    let parameters = reference.get::<Dictionary<'_>>(b"TransformParams");
    match parameters
        .as_ref()
        .filter(|parameters| parameters.contains_key(b"P"))
    {
        None => Level::Forms,
        Some(parameters) => stated_level(parameters).unwrap_or(Level::Nothing),
    }
}

/// The level `/P` of `dictionary` names; none where it names none.
fn stated_level(dictionary: &Dictionary<'_>) -> Option<Level> {
    dictionary
        .get::<Number>(b"P")
        .filter(Number::is_integer)
        .and_then(|value| Level::of(value.as_i64()))
}

/// The lock of the signature in the field `signature` that `lock`, a field
/// lock dictionary (Table 236) or a `FieldMDP` transform's parameters
/// (Table 259), states; a lock of every field where it states none.
fn lock(signature: Arc<str>, lock: Option<Dictionary<'_>>) -> Lock {
    let Some(lock) = lock else {
        return Lock {
            signature,
            fields: Fields::All,
            level: None,
        };
    };
    let level = lock
        .contains_key(b"P")
        .then(|| stated_level(&lock).unwrap_or(Level::Nothing));
    let names = lock.get::<Array<'_>>(b"Fields").map(|names| {
        names
            .items()
            .map(|name| match name {
                MaybeReference::Direct(Object::String(name)) => text(&name),
                _ => None,
            })
            .collect::<Vec<_>>()
    });
    let action = lock.get::<Name<'_>>(b"Action");
    let fields = match (action.as_deref(), names) {
        (Some(b"Include"), Some(names)) => names
            .into_iter()
            .collect::<Option<Vec<_>>>()
            .map_or(Fields::All, Fields::Include),
        (Some(b"Exclude"), Some(names)) => Fields::Exclude(names.into_iter().flatten().collect()),
        _ => Fields::All,
    };
    Lock {
        signature,
        fields,
        level,
    }
}

/// Why the table refuses a change.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Forbidden {
    /// The level in force does not permit a change of the kind.
    #[error("{kind} is not permitted: {setter} permits {level}")]
    Level {
        /// The change.
        kind: Kind,
        /// The level in force.
        level: Level,
        /// What set it.
        setter: Setter,
    },
    /// A signature's lock holds the field the change sets.
    #[error("{kind} is not permitted: the signature in the field \"{signature}\" locks it")]
    Locked {
        /// The change.
        kind: Kind,
        /// The fully qualified name of the signature field whose lock
        /// holds it.
        signature: Arc<str>,
    },
    /// The document is signed, and the change writes it whole.
    #[error(
        "{kind} is not permitted: the document is signed, and it would be written whole, which breaks every signature"
    )]
    Signed {
        /// The change.
        kind: Kind,
    },
    /// The document is encrypted, and its owner does not grant the
    /// change to one who opened it without the owner's password.
    #[error(
        "{kind} is not permitted: the document's owner does not grant it to one who opened it without the owner's password"
    )]
    Access {
        /// The change.
        kind: Kind,
    },
}

/// Whether a document restricted by `restrictions` permits a change of
/// `kind`; refused with the reason where it does not.
///
/// # Errors
///
/// [`Forbidden::Signed`] for a change that writes a signed document
/// whole; [`Forbidden::Level`] for a change the level in force does not
/// permit; [`Forbidden::Locked`] for a change of a field's value a lock
/// holds; [`Forbidden::Access`] for a change an encrypted document's
/// access permissions do not grant.
pub fn permits(restrictions: &Restrictions, kind: &Kind) -> Result<(), Forbidden> {
    if matches!(kind, Kind::CleanCopy | Kind::Protection) && restrictions.is_signed() {
        return Err(Forbidden::Signed { kind: kind.clone() });
    }
    if let Some((level, setter)) = restrictions.level()
        && !level.admits(kind)
    {
        return Err(Forbidden::Level {
            kind: kind.clone(),
            level,
            setter,
        });
    }
    if let Some(field) = kind.field()
        && let Some(lock) = restrictions
            .locks
            .iter()
            .find(|lock| lock.fields.holds(field))
    {
        return Err(Forbidden::Locked {
            kind: kind.clone(),
            signature: Arc::clone(&lock.signature),
        });
    }
    if let Some(access) = &restrictions.access
        && !access.grants(kind)
    {
        return Err(Forbidden::Access { kind: kind.clone() });
    }
    Ok(())
}
