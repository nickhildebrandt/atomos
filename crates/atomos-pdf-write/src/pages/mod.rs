// SPDX-License-Identifier: Apache-2.0

//! Page operations (decision 0254 §6, D-20261223-0634): pages rotated,
//! reordered, deleted and inserted in a [`Draft`], which its save then
//! writes as an incremental update; pages extracted from one document, or
//! merged from several, into a new document written whole -- the sources
//! untouched. Links, bookmarks, forms and page labels are kept right
//! (REQ-PDF-236), and an operation that would break a signature says so
//! before anything is saved (REQ-PDF-237).
//!
//! The page tree (ISO 32000-2 section 7.7.3) is walked from the
//! catalogue's `/Pages` through the draft's own view of its objects, each
//! node once, at most 64 deep, as the reader walks it; a tree that nests
//! deeper is refused ([`Unperformed::Overdeep`]) rather than written
//! without the pages the walk cannot reach. A page that moves --
//! reordered, kept by a deletion, inserted, extracted, merged -- takes what
//! it inherited (`/Resources`, `/MediaBox`, `/CropBox`, `/Rotate`,
//! section 7.7.3.4) as its own first, an empty `/Resources` where it
//! inherited none. Reorder, delete and insert write the tree flat: one
//! `/Pages` node holding every page, `/Count` right; a flat tree is right
//! for any order, every `/Parent` is the one node, and a balanced tree
//! would buy a reader nothing it does not index itself.
//!
//! A new document is proven before it is handed out: read afresh, and the
//! objects the writer builds or links anew -- the catalogue with its
//! labels and form, the page tree and its pages, the outline -- judged by
//! the model as new ([`crate::model`]); the sources' other objects, copied
//! as they are, are carried unjudged, as a save carries what it does not
//! write.
//!
//! An operation on a draft is a change of one kind -- rotate, reorder,
//! delete and insert arrange the pages ([`Kind::Arrangement`]), the
//! document information is metadata ([`Kind::Metadata`]) -- and is
//! refused, the draft as it was, where the document does not permit it
//! ([`Unperformed::Forbidden`]): a certified document permits neither at
//! any level (ISO 32000-2 Table 257). Extracting and merging write a new
//! document and change no source: no signature's level refuses them, but
//! an encrypted source gives its pages -- extracted, merged or inserted
//! into a draft, written without its protection -- only to the one who
//! opened it with the owner's password ([`Kind::Extraction`]).
//!
//! What an operation says beside its result ([`Loses`]) is what the user
//! is told before the save: every operation on a signed document, or one
//! taking pages from a signed source, says [`Loses::Signatures`] -- a
//! changed page, page tree or catalogue is a change a signature's
//! validation reports, and a copy cannot carry a signature; one taking
//! pages from a tagged source into a new document or a draft says
//! [`Loses::Structure`] -- tagged-PDF merging is a later item.
//!
//! Links and bookmarks: a destination (`/Dest`, or a `/GoTo` action's
//! `/D`; explicit, or named through the catalogue's `/Names /Dests` tree
//! or the PDF 1.1 `/Dests` dictionary) to a page that stays leads to it
//! still; one to a page that is gone is removed. In a draft, a bookmark
//! that loses its destination stays, without one: the outline is the
//! author's, it may head bookmarks that still lead somewhere, and keeping
//! it touches no other item. A new document takes only the bookmarks that
//! lead into it (or head one that does, or lead to no page at all), each
//! source's under one bookmark of its own in a merge.
//!
//! Forms: a page's widgets carry their fields; a field none of whose
//! widgets stays leaves `/Fields`; a copied root field whose name another
//! source's root field has is renamed with `_2`, `_3`, ..., so that the
//! two stay two fields; `/DR` is merged, the first source's resource kept
//! where two give one name, and `/NeedAppearances` is set where any
//! source sets it. A copied root field of variable text (a text or a
//! choice field) without its own `/DA` takes its source form's as its own,
//! since the joined form's may be another's. A signed signature field is
//! copied without its value.
//!
//! Page labels (section 12.4.2): where a document, or a source, labels
//! its pages, every page keeps its label -- a page of a source without
//! labels its page number -- and `/PageLabels` is written as one flat
//! `/Nums` array, a range for each run of labels that continue each other.
//! A document whose sources label no page gets no labels.
//!
//! A deletion removes the page's content from the saved file: the page,
//! and every object it alone reached -- its content streams, its
//! annotations, resources no other page uses -- are deleted from the
//! draft. What reorder, delete and insert leave unreached (the old tree's
//! nodes, an old labels tree) is found by two reachability walks from the
//! trailer's `/Root` and `/Info`, before and after the operation, each
//! object read once a walk: deleted is what was reached before and is not
//! after. A deletion also removes every reference to a deleted page, or
//! to an annotation or field that went with it, from the live objects --
//! a structure element's `/Pg`, `/OpenAction`, an action's `/Next` that
//! goes to it, an array's item taken out rather than made null -- which
//! costs two more walks; and it unlinks the article beads on deleted
//! pages from their thread's ring (section 12.4.3), a thread left without
//! one taken out of `/Threads`. The structure tree keeps its elements,
//! which lose their deleted page; what an element's `/K` holds of a
//! deleted page or an annotation that went -- an object reference
//! (`/OBJR`), a marked-content reference (`/MCR`), a marked-content
//! identifier on the element's own page -- is taken out of it whole, as
//! each requires what it refers to (section 14.7.5). The save says that
//! earlier revisions still hold what was deleted
//! ([`crate::draft::Notice::EarlierRevisionsKeep`]).
//!
//! What is not carried into a new document or a draft: the structure
//! tree (`/StructTreeRoot`, a page's `/StructParents`), article threads (a
//! page's `/B`), named destinations as names (a copied link's is made
//! explicit) and the catalogue's other entries. A page's or an
//! annotation's additional actions (`/AA`) are copied as they are: a
//! go-to among them to a page not copied leads nowhere. Thumbnails
//! (`/Thumb`) go with their page and are not redrawn by a rotation.
//!
//! The document information ([`set_information`]) is written as the
//! `/Info` dictionary alone; keeping it in step with the XMP metadata
//! belongs to the metadata block.

mod destinations;
mod form;
mod labels;
mod outline;
mod take;
mod threads;
mod tree;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use atomos_pdf_syntax::Bytes;
use atomos_pdf_syntax::document::{Document, Version};

use crate::clean::{Uncopied, Whole, prove_new};
use crate::draft::{Draft, Edit};
use crate::object::{Dictionary, Indirect, Name, Object, Reference, read_indirect};
use crate::overlay::{Exhausted, Numbers};
use crate::permissions::{Forbidden, Kind, Restrictions};
use crate::reopen::Reopen;
use crate::whole::whole;
use destinations::{Cut, Named};
use labels::Label;
use take::{Wanted, take};
use tree::{Leaf, arrange, walk};

/// The objects of a document as an operation reads them.
type Fetch<'a> = dyn Fn(Reference) -> Option<Arc<Indirect>> + 'a;

/// A page tree as [`tree_of`] reads it: its nodes, and its pages with
/// what each inherits.
pub(crate) type Walked = (Vec<Reference>, Vec<(Reference, Arc<Dictionary>)>);

/// The page tree of the catalogue `catalogue` as `fetch` reads it: its
/// nodes, the root among them, and its pages, each with the inheritable
/// attributes it takes from the nodes above it; none where it cannot be
/// walked.
pub(crate) fn tree_of(fetch: &Fetch<'_>, catalogue: Reference) -> Option<Walked> {
    let tree = walk(fetch, catalogue).ok()?;
    let mut nodes = tree.nodes;
    nodes.push(tree.root);
    Some((
        nodes,
        tree.pages
            .into_iter()
            .map(|leaf| (leaf.reference, leaf.inherited))
            .collect(),
    ))
}

/// A document pages are taken from.
#[derive(Debug, Clone, Copy)]
pub enum Source<'a> {
    /// A document being edited, as it is now.
    Draft(&'a Draft),
    /// A document as it was read.
    Document(&'a Document),
}

impl<'a> From<&'a Draft> for Source<'a> {
    fn from(draft: &'a Draft) -> Self {
        Self::Draft(draft)
    }
}

impl<'a> From<&'a Document> for Source<'a> {
    fn from(document: &'a Document) -> Self {
        Self::Document(document)
    }
}

impl Source<'_> {
    /// Object `reference` as the source holds it; none where it has none.
    #[must_use]
    pub fn object(&self, reference: Reference) -> Option<Arc<Indirect>> {
        match self {
            Self::Draft(draft) => draft.object(reference),
            Self::Document(document) => read_indirect(document.cross_reference(), reference)
                .ok()
                .map(Arc::new),
        }
    }

    /// The catalogue.
    #[must_use]
    pub fn catalogue(&self) -> Reference {
        match self {
            Self::Draft(draft) => draft.catalogue(),
            Self::Document(document) => reference(document.cross_reference().catalogue()),
        }
    }

    /// The document information, where the trailer names it.
    #[must_use]
    pub fn information(&self) -> Option<Reference> {
        match self {
            Self::Draft(draft) => draft.information(),
            Self::Document(document) => document
                .cross_reference()
                .trailer()
                .and_then(|trailer| trailer.reference(b"Info"))
                .map(reference),
        }
    }

    /// What the source's file restricts: a draft's, as it holds them.
    fn restrictions(&self) -> Restrictions {
        match self {
            Self::Draft(draft) => draft.restrictions().clone(),
            Self::Document(document) => Restrictions::of(document),
        }
    }

    /// The version of PDF the source is.
    fn version(&self) -> Version {
        match self {
            Self::Draft(draft) => draft.original().version(),
            Self::Document(document) => document.version(),
        }
    }
}

/// The writer's reference of a reader's identifier.
fn reference(identifier: atomos_pdf_syntax::object::ObjectIdentifier) -> Reference {
    Reference {
        number: identifier.number,
        generation: u16::try_from(identifier.generation).unwrap_or(0),
    }
}

/// What an operation costs that the user is told before the save.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Loses {
    /// A signature: the document is signed, and the operation changes
    /// what the signature covers, or copies a signed field, which a copy
    /// carries without its value.
    Signatures,
    /// The structure tree of a tagged source, which is not copied.
    Structure,
}

/// A part of a merged document: pages of one source, in their order.
#[derive(Debug, Clone)]
pub struct Part<'a> {
    /// The document the pages are taken from.
    pub source: Source<'a>,
    /// The pages, by their index from 0, in the order they are taken.
    pub pages: Vec<usize>,
    /// The title of the bookmark the part's own bookmarks go under: the
    /// source's title, or its file's name.
    pub title: &'a str,
}

/// A new document made of pages, and what making it cost.
#[derive(Debug)]
pub struct Made {
    /// The document, written whole and proven by a fresh read.
    pub whole: Whole,
    /// What it cost.
    pub loses: Vec<Loses>,
}

/// Why a page operation was not performed; the draft is as it was.
#[derive(Debug, thiserror::Error)]
pub enum Unperformed {
    /// The catalogue names no page tree whose root is a `/Pages` node.
    #[error("the document has no page tree")]
    NoPageTree,
    /// No page has this index, from 0.
    #[error("the document has no page at index {0}")]
    NoPage(usize),
    /// A page is named twice.
    #[error("the page at index {0} is named twice")]
    Repeated(usize),
    /// An order names fewer or more pages than the document has.
    #[error("the order does not name every page of the document once")]
    Unpermuted,
    /// The result would have no page.
    #[error("the result would have no page")]
    Pageless,
    /// The document does not permit the operation's kind of change.
    #[error(transparent)]
    Forbidden(#[from] Forbidden),
    /// The page tree nests deeper than the walk reads, 64 levels; its
    /// deepest pages would be lost.
    #[error("the page tree nests deeper than 64 levels")]
    Overdeep,
    /// No number is left for an object.
    #[error(transparent)]
    Exhausted(#[from] Exhausted),
    /// The new document could not be written or proven.
    #[error(transparent)]
    Unproven(#[from] Uncopied),
}

/// The pages `pages` (indexes from 0) turned by `quarter_turns` quarter
/// turns clockwise (a negative number counter-clockwise): each page's
/// `/Rotate`, its own or the one it inherits, written as its own.
///
/// # Errors
///
/// [`Unperformed`] as named.
pub fn rotate(
    draft: &mut Draft,
    pages: &[usize],
    quarter_turns: i64,
) -> Result<Vec<Loses>, Unperformed> {
    let mut edit = draft.edit(Kind::Arrangement)?;
    let fetch = |reference| edit.object(reference);
    let tree = walk(&fetch, edit.catalogue())?;
    tree.check(pages)?;
    let loses = losses(edit.restrictions());
    let turn = quarter_turns.rem_euclid(4) * 90;
    let turned: Vec<(Reference, Dictionary)> = pages
        .iter()
        .filter_map(|index| tree.pages.get(*index))
        .filter_map(|leaf| {
            let page = dictionary(&fetch, leaf.reference)?;
            let now = page
                .get(b"Rotate")
                .or_else(|| leaf.inherited.get(b"Rotate"))
                .and_then(|value| resolve(&fetch, value))
                .and_then(|value| value.as_integer())
                .map_or(0, |degrees| degrees.rem_euclid(360));
            let now = if now % 90 == 0 { now } else { 0 };
            Some((leaf.reference, page.with("Rotate", (now + turn) % 360)))
        })
        .collect();
    for (reference, page) in turned {
        rewrite(&mut edit, reference, page);
    }
    Ok(loses)
}

/// The pages put in `order`: the page at `order[i]` (an index from 0)
/// becomes page `i`, each page keeping its label.
///
/// # Errors
///
/// [`Unperformed`] as named.
pub fn reorder(draft: &mut Draft, order: &[usize]) -> Result<Vec<Loses>, Unperformed> {
    let draft = &mut draft.edit(Kind::Arrangement)?;
    let survey = Survey::of(draft)?;
    if order.len() != survey.tree.pages.len() {
        return Err(Unperformed::Unpermuted);
    }
    survey.tree.check(order)?;
    let sequence: Vec<Leaf> = order
        .iter()
        .filter_map(|index| survey.tree.pages.get(*index).cloned())
        .collect();
    arrange(draft, &survey.tree, &sequence);
    if let Some(labels) = &survey.labels {
        set_labels(
            draft,
            &order
                .iter()
                .filter_map(|index| labels.get(*index).cloned())
                .collect::<Vec<_>>(),
        );
    }
    free(draft, &survey.before);
    Ok(survey.loses)
}

/// The pages `pages` (indexes from 0) deleted, and with them everything
/// only they reached; every destination to one of them removed, every
/// field that kept no widget taken out of the form, and every other page
/// keeping its label.
///
/// # Errors
///
/// [`Unperformed`] as named; [`Unperformed::Pageless`] where every page
/// would go.
pub fn delete(draft: &mut Draft, pages: &[usize]) -> Result<Vec<Loses>, Unperformed> {
    let draft = &mut draft.edit(Kind::Arrangement)?;
    let survey = Survey::of(draft)?;
    survey.tree.check(pages)?;
    let gone: BTreeSet<Reference> = pages
        .iter()
        .filter_map(|index| survey.tree.pages.get(*index))
        .map(|leaf| leaf.reference)
        .collect();
    let remaining: Vec<(usize, &Leaf)> = survey
        .tree
        .pages
        .iter()
        .enumerate()
        .filter(|(_, leaf)| !gone.contains(&leaf.reference))
        .collect();
    if remaining.is_empty() {
        return Err(Unperformed::Pageless);
    }
    let catalogue = draft.catalogue();
    let (named, fields, mut cut) = {
        let fetch = |reference| draft.object(reference);
        let kept: BTreeSet<Reference> = remaining
            .iter()
            .flat_map(|(_, leaf)| annotations(&fetch, leaf.reference))
            .collect();
        let lost: BTreeSet<Reference> = gone
            .iter()
            .flat_map(|page| annotations(&fetch, *page))
            .filter(|annotation| !kept.contains(annotation))
            .collect();
        let fields = form::prune(
            &fetch,
            catalogue,
            &|reference, _| lost.contains(&reference),
            &kept,
        );
        let mut cut = gone.clone();
        cut.extend(lost);
        (Named::read(&fetch, catalogue), fields, cut)
    };
    let sequence: Vec<Leaf> = remaining.iter().map(|(_, leaf)| (*leaf).clone()).collect();
    arrange(draft, &survey.tree, &sequence);
    if let Some(labels) = &survey.labels {
        let kept: Vec<Label> = remaining
            .iter()
            .filter_map(|(index, _)| labels.get(*index).cloned())
            .collect();
        set_labels(draft, &kept);
    }
    if let Some(fields) = fields {
        form::write_pruned(draft, catalogue, &fields);
        cut.extend(fields.removed);
    }
    destinations::prune_named(draft, catalogue, &named, &gone);
    cut.extend(threads::prune(draft, catalogue, &gone));
    for page in &gone {
        draft.delete(*page);
    }
    scrub(draft, &named, &gone, cut);
    free(draft, &survey.before);
    Ok(survey.loses)
}

/// The pages `pages` (indexes from 0) of `from` copied into the draft
/// before its page at index `at` (at its end where `at` is its page
/// count), with what they reach: their annotations and fields, links
/// among them kept, links to pages not copied removed, each page keeping
/// its label. The source's outline is not inserted: it is a document's,
/// and [`merge`] takes it.
///
/// # Errors
///
/// [`Unperformed`] as named.
pub fn insert(
    draft: &mut Draft,
    at: usize,
    from: Source<'_>,
    pages: &[usize],
) -> Result<Vec<Loses>, Unperformed> {
    let draft = &mut draft.edit(Kind::Arrangement)?;
    let survey = Survey::of(draft)?;
    if at > survey.tree.pages.len() {
        return Err(Unperformed::NoPage(at));
    }
    let catalogue = draft.catalogue();
    let (form_now, mut joined) = {
        let fetch = |reference| draft.object(reference);
        let form_now = entry(&fetch, catalogue, b"AcroForm");
        let joined = form_now
            .as_ref()
            .map_or_else(form::Joined::default, |(_, form)| form::Joined {
                names: form::root_names(&fetch, form),
                form: form::entries(&fetch, form),
            });
        (form_now, joined)
    };
    let mut allocate = || draft.reserve();
    let taken = take(
        from,
        pages,
        &mut allocate,
        survey.tree.root,
        Wanted::default(),
        &mut joined,
    )?;
    for (reference, object) in taken.objects {
        draft.write(reference, object);
    }
    let inserted = taken.pages.iter().map(|reference| Leaf {
        reference: *reference,
        inherited: Arc::new(Dictionary::new()),
    });
    let mut sequence: Vec<Leaf> = survey.tree.pages.get(..at).unwrap_or_default().to_vec();
    sequence.extend(inserted);
    sequence.extend(
        survey
            .tree
            .pages
            .get(at..)
            .unwrap_or_default()
            .iter()
            .cloned(),
    );
    arrange(draft, &survey.tree, &sequence);
    if survey.labels.is_some() || taken.labels.is_some() {
        let own = survey
            .labels
            .unwrap_or_else(|| (0..survey.tree.pages.len()).map(Label::number).collect());
        let mut labels: Vec<Label> = own.get(..at).unwrap_or_default().to_vec();
        labels.extend(
            taken
                .labels
                .unwrap_or_else(|| pages.iter().map(|index| Label::number(*index)).collect()),
        );
        labels.extend(own.get(at..).unwrap_or_default().iter().cloned());
        set_labels(draft, &labels);
    }
    if !taken.fields.is_empty() {
        form::join(draft, catalogue, form_now, &taken.fields, &joined.form);
    }
    free(draft, &survey.before);
    let mut loses = survey.loses;
    for lose in taken.loses {
        say(&mut loses, lose);
    }
    Ok(loses)
}

/// The document information (`/Info`, section 14.3.3) from now on: the
/// draft's own dictionary rewritten where it has one, else a new one the
/// trailer names. The XMP metadata is not changed with it.
///
/// # Errors
///
/// [`Unperformed::Exhausted`] where no number is left for a new one.
pub fn set_information(
    draft: &mut Draft,
    information: Dictionary,
) -> Result<Vec<Loses>, Unperformed> {
    let draft = &mut draft.edit(Kind::Metadata)?;
    let loses = losses(draft.restrictions());
    if let Some(reference) = draft
        .information()
        .filter(|reference| draft.object(*reference).is_some())
    {
        rewrite(draft, reference, information);
    } else {
        let reference = draft.create(information)?;
        draft.set_information(reference);
    }
    Ok(loses)
}

/// A new document of the pages `pages` (indexes from 0, in the order
/// given) of `source`, with the bookmarks that lead into it, its links,
/// fields and labels, and the source's document information.
///
/// # Errors
///
/// [`Unperformed`] as named.
pub fn extract(
    source: Source<'_>,
    pages: &[usize],
    reopen: &dyn Reopen,
) -> Result<Made, Unperformed> {
    let part = Part {
        source,
        pages: pages.to_vec(),
        title: "",
    };
    compose(std::slice::from_ref(&part), false, reopen)
}

/// A new document of the parts in their order: each part's pages, with
/// its links, fields and labels, and its bookmarks under one of its own,
/// titled by the part's title, leading to its first page.
///
/// # Errors
///
/// [`Unperformed`] as named; [`Unperformed::Pageless`] where no part has
/// a page.
pub fn merge(parts: &[Part<'_>], reopen: &dyn Reopen) -> Result<Made, Unperformed> {
    compose(parts, true, reopen)
}

/// What a draft operation reads before it changes anything.
struct Survey {
    /// The page tree.
    tree: tree::Tree,
    /// Every object reached from the trailer.
    before: BTreeSet<Reference>,
    /// The labels of the pages, where the document has any.
    labels: Option<Vec<Label>>,
    /// What changing the draft costs.
    loses: Vec<Loses>,
}

impl Survey {
    /// The survey of `draft` as it is.
    fn of(draft: &Draft) -> Result<Self, Unperformed> {
        let fetch = |reference| draft.object(reference);
        let catalogue = draft.catalogue();
        let tree = walk(&fetch, catalogue)?;
        let labels = labels::read(&fetch, catalogue, tree.pages.len());
        Ok(Self {
            before: reach(&fetch, &roots(draft), &BTreeSet::new()),
            labels,
            loses: losses(draft.restrictions()),
            tree,
        })
    }
}

/// The new document of `parts`: a merge's, each part's bookmarks under
/// one of its own where `merging`, else an extraction's, the bookmarks
/// under the outline's root, with the source's document information.
fn compose(parts: &[Part<'_>], merging: bool, reopen: &dyn Reopen) -> Result<Made, Unperformed> {
    let parts: Vec<&Part<'_>> = parts.iter().filter(|part| !part.pages.is_empty()).collect();
    if parts.is_empty() {
        return Err(Unperformed::Pageless);
    }
    let mut numbers = Numbers::from(1);
    let catalogue = numbers.take()?;
    let root = numbers.take()?;
    let mut composed = Composed::default();
    for part in &parts {
        let wanted = Wanted {
            outline: true,
            information: !merging,
        };
        let mut allocate = || numbers.take();
        let taken = take(
            part.source,
            &part.pages,
            &mut allocate,
            root,
            wanted,
            &mut composed.joined,
        )?;
        let first = taken.pages.first().copied();
        let branch = composed.add(taken);
        if merging {
            let wrapper = numbers.take()?;
            composed.wrap(wrapper, part.title, first, branch);
        } else if let Some(branch) = branch {
            composed.tops.extend(branch.tops);
            composed.visible += branch.visible;
        }
    }
    composed.finish(catalogue, root, &mut numbers)?;
    let version = parts
        .iter()
        .map(|part| part.source.version())
        .max()
        .unwrap_or(Version::Pdf17);
    let mut trailer = Dictionary::new().with("Root", catalogue);
    if let Some(information) = composed.information {
        trailer.set("Info", information);
    }
    // The file numbers the objects from 1 in this order.
    let made: BTreeSet<u32> = composed
        .objects
        .keys()
        .zip(1..)
        .filter(|(reference, _)| composed.made.contains(reference))
        .map(|(_, number)| number)
        .collect();
    let objects: Vec<Indirect> = composed.objects.into_values().collect();
    let bytes =
        whole(crate::clean::header(version), &objects, trailer).map_err(Uncopied::Compressed)?;
    let whole = prove_new(Bytes::from(bytes), &objects, reopen, Some(&made))?;
    Ok(Made {
        whole,
        loses: composed.loses,
    })
}

/// A new document as its parts are added.
#[derive(Debug, Default)]
struct Composed {
    /// The objects, by reference.
    objects: BTreeMap<Reference, Indirect>,
    /// The pages, in order.
    pages: Vec<Reference>,
    /// The objects the writer builds or links anew, judged by the model
    /// as new: the catalogue, the page tree, the outline; the rest are
    /// the sources' objects, copied as they are.
    made: BTreeSet<Reference>,
    /// The labels of each part's pages, where its source has any.
    labels: Vec<(Option<Vec<Label>>, usize)>,
    /// The root fields.
    fields: Vec<Reference>,
    /// The form the parts' forms are joined into.
    joined: form::Joined,
    /// The bookmarks at the top of the outline.
    tops: Vec<Reference>,
    /// How many bookmarks the open outline shows.
    visible: i64,
    /// The document information.
    information: Option<Reference>,
    /// What it costs.
    loses: Vec<Loses>,
}

impl Composed {
    /// `taken` added; its bookmarks' branch returned.
    fn add(&mut self, taken: take::Taken) -> Option<outline::Branch> {
        self.objects.extend(taken.objects);
        self.made.extend(taken.pages.iter().chain(&taken.bookmarks));
        self.labels.push((taken.labels, taken.pages.len()));
        self.pages.extend(taken.pages);
        self.fields.extend(taken.fields);
        self.information = self.information.or(taken.information);
        for lose in taken.loses {
            say(&mut self.loses, lose);
        }
        taken.outline
    }

    /// The bookmark `wrapper` of a part, titled `title`, leading to its
    /// first page and heading its bookmarks.
    fn wrap(
        &mut self,
        wrapper: Reference,
        title: &str,
        first: Option<Reference>,
        branch: Option<outline::Branch>,
    ) {
        let destination = first.map(|first| vec![Object::Reference(first), Object::from("Fit")]);
        let mut item = Dictionary::new()
            .with("Title", crate::object::String::text(title))
            .with("Dest", destination.map_or(Object::Null, Object::Array));
        self.visible += 1;
        if let Some(branch) = branch {
            outline::link(&mut self.objects, wrapper, &branch.tops);
            item.set(
                "First",
                branch
                    .tops
                    .first()
                    .copied()
                    .map_or(Object::Null, Object::Reference),
            );
            item.set(
                "Last",
                branch
                    .tops
                    .last()
                    .copied()
                    .map_or(Object::Null, Object::Reference),
            );
            item.set("Count", branch.visible);
            self.visible += branch.visible;
        }
        self.objects.insert(wrapper, Indirect::from(item));
        self.made.insert(wrapper);
        self.tops.push(wrapper);
    }

    /// The outline's root, the page tree's root and the catalogue added.
    fn finish(
        &mut self,
        catalogue: Reference,
        root: Reference,
        numbers: &mut Numbers,
    ) -> Result<(), Exhausted> {
        let mut entries = Dictionary::new()
            .with("Type", "Catalog")
            .with("Pages", root);
        if let (Some(first), Some(last)) = (self.tops.first().copied(), self.tops.last().copied()) {
            let outlines = numbers.take()?;
            outline::link(&mut self.objects, outlines, &self.tops);
            self.objects.insert(
                outlines,
                Indirect::from(
                    Dictionary::new()
                        .with("Type", "Outlines")
                        .with("First", first)
                        .with("Last", last)
                        .with("Count", self.visible),
                ),
            );
            entries.set("Outlines", outlines);
            self.made.insert(outlines);
        }
        if self.labels.iter().any(|(labels, _)| labels.is_some()) {
            let labels: Vec<Label> = self
                .labels
                .iter()
                .flat_map(|(labels, count)| {
                    labels
                        .clone()
                        .unwrap_or_else(|| (0..*count).map(Label::number).collect())
                })
                .collect();
            entries.set("PageLabels", labels::tree(&labels));
        }
        if !self.fields.is_empty() {
            let fields: Vec<Object> = self.fields.iter().copied().map(Object::Reference).collect();
            entries.set("AcroForm", self.joined.form.clone().with("Fields", fields));
        }
        let kids: Vec<Object> = self.pages.iter().copied().map(Object::Reference).collect();
        let count = i64::try_from(kids.len()).unwrap_or(i64::MAX);
        self.objects.insert(
            root,
            Indirect::from(
                Dictionary::new()
                    .with("Type", "Pages")
                    .with("Kids", kids)
                    .with("Count", count),
            ),
        );
        self.objects.insert(catalogue, Indirect::from(entries));
        self.made.extend([root, catalogue]);
        Ok(())
    }
}

/// `lose` among `loses`, once.
fn say(loses: &mut Vec<Loses>, lose: Loses) {
    if !loses.contains(&lose) {
        loses.push(lose);
    }
}

/// What changing a document `restrictions` restrict costs.
fn losses(restrictions: &Restrictions) -> Vec<Loses> {
    if restrictions.is_signed() {
        vec![Loses::Signatures]
    } else {
        Vec::new()
    }
}

/// The catalogue's `/PageLabels` from now on: `labels`, one for each page.
fn set_labels(draft: &mut Edit<'_>, labels: &[Label]) {
    let catalogue = draft.catalogue();
    let entries = dictionary(&|reference| draft.object(reference), catalogue).unwrap_or_default();
    rewrite(
        draft,
        catalogue,
        entries.with("PageLabels", labels::tree(labels)),
    );
}

/// The trailer's objects: the catalogue, and the document information.
fn roots(draft: &Draft) -> Vec<Reference> {
    std::iter::once(draft.catalogue())
        .chain(draft.information())
        .collect()
}

/// Every object `roots` reach, each read once, none of `stop` entered.
fn reach(
    fetch: &Fetch<'_>,
    roots: &[Reference],
    stop: &BTreeSet<Reference>,
) -> BTreeSet<Reference> {
    let mut reached = BTreeSet::new();
    let mut pending: VecDeque<Reference> = roots.iter().copied().collect();
    while let Some(reference) = pending.pop_front() {
        if stop.contains(&reference) || reached.contains(&reference) {
            continue;
        }
        let Some(object) = fetch(reference) else {
            continue;
        };
        reached.insert(reference);
        pending.extend(object.references());
    }
    reached
}

/// Every object reached before that the draft no longer reaches deleted.
fn free(draft: &mut Edit<'_>, before: &BTreeSet<Reference>) {
    let after = reach(
        &|reference| draft.object(reference),
        &roots(draft),
        &BTreeSet::new(),
    );
    for reference in before.difference(&after) {
        draft.delete(*reference);
    }
}

/// Every reference to what is `cut` (deleted pages, their annotations,
/// fields gone with them) removed from the live objects, and every
/// destination and go-to action that leads to a page of `gone`; an
/// object that is such a destination or action as a whole cut with them.
fn scrub(
    draft: &mut Edit<'_>,
    named: &Named,
    gone: &BTreeSet<Reference>,
    mut cut: BTreeSet<Reference>,
) {
    let changed = {
        let fetch = |reference| draft.object(reference);
        let live = reach(&fetch, &roots(draft), &cut);
        let voided: Vec<Reference> = {
            let cutter = Cut::new(&fetch, named, gone, &cut);
            live.iter()
                .copied()
                .filter(|reference| {
                    matches!(fetch(*reference).as_deref(), Some(Indirect::Object(object)) if cutter.void(object))
                })
                .collect()
        };
        cut.extend(voided);
        let cutter = Cut::new(&fetch, named, gone, &cut);
        live.iter()
            .filter(|reference| !cut.contains(reference))
            .filter_map(|reference| {
                Some((*reference, cutter.scrubbed(fetch(*reference)?.as_ref())?))
            })
            .collect::<Vec<_>>()
    };
    for (reference, object) in changed {
        draft.write(reference, object);
    }
}

/// Object `reference` is `object` from now on, where it is not already.
fn rewrite(draft: &mut Edit<'_>, reference: Reference, object: impl Into<Indirect>) {
    let object = object.into();
    if draft.object(reference).as_deref() != Some(&object) {
        draft.write(reference, object);
    }
}

/// `object`, through one reference where it is one; a stream is none.
fn resolve(fetch: &Fetch<'_>, object: &Object) -> Option<Object> {
    match object {
        Object::Reference(reference) => match fetch(*reference)?.as_ref() {
            Indirect::Object(object) => Some(object.clone()),
            Indirect::Stream(_) => None,
        },
        other => Some(other.clone()),
    }
}

/// The dictionary object `reference` is, where it is one.
fn dictionary(fetch: &Fetch<'_>, reference: Reference) -> Option<Dictionary> {
    match fetch(reference)?.as_ref() {
        Indirect::Object(Object::Dictionary(dictionary)) => Some(dictionary.clone()),
        _ => None,
    }
}

/// The dictionary `object` is, through one reference.
fn value_dictionary(fetch: &Fetch<'_>, object: &Object) -> Option<Dictionary> {
    match resolve(fetch, object)? {
        Object::Dictionary(dictionary) => Some(dictionary),
        _ => None,
    }
}

/// The references of the array `object` is, through one reference.
fn references(fetch: &Fetch<'_>, object: Option<&Object>) -> Vec<Reference> {
    match object.and_then(|object| resolve(fetch, object)) {
        Some(Object::Array(items)) => items
            .into_iter()
            .filter_map(|item| match item {
                Object::Reference(reference) => Some(reference),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// The annotations of page `page`.
fn annotations(fetch: &Fetch<'_>, page: Reference) -> Vec<Reference> {
    dictionary(fetch, page).map_or_else(Vec::new, |page| references(fetch, page.get(b"Annots")))
}

/// Whether the dictionary's `key` is the name `value`.
fn named_as(dictionary: &Dictionary, key: &[u8], value: &[u8]) -> bool {
    dictionary.name(key).map(Name::as_bytes) == Some(value)
}

/// The dictionary `holder`'s `key` holds, and its own object where it is
/// one (none where the holder holds it inline).
fn entry(
    fetch: &Fetch<'_>,
    holder: Reference,
    key: &[u8],
) -> Option<(Option<Reference>, Dictionary)> {
    let value = dictionary(fetch, holder)?.get(key)?.clone();
    let at = match value {
        Object::Reference(reference) => Some(reference),
        _ => None,
    };
    Some((at, value_dictionary(fetch, &value)?))
}

/// The dictionary `value` put where `holder`'s `key` held one: in its own
/// object `at`, or inline in the holder.
fn put_entry(
    draft: &mut Edit<'_>,
    holder: Reference,
    key: &str,
    at: Option<Reference>,
    value: Dictionary,
) {
    if let Some(reference) = at {
        rewrite(draft, reference, value);
    } else {
        let entries = dictionary(&|reference| draft.object(reference), holder).unwrap_or_default();
        rewrite(draft, holder, entries.with(key, value));
    }
}

/// `indirect`, a dictionary the writer made, with `key` set to `value`.
fn with_entry(indirect: &mut Indirect, key: &str, value: impl Into<Object>) {
    *indirect = Indirect::from(
        indirect
            .dictionary()
            .cloned()
            .unwrap_or_default()
            .with(key, value),
    );
}

#[cfg(test)]
mod tests;
