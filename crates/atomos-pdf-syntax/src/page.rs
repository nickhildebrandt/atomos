// SPDX-License-Identifier: Apache-2.0
//
// From hayro-syntax's `page` at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// the page index in place of its self-referential cache and the content
// streams read as listed are atomos's own.

//! The page tree (ISO 32000-2 section 7.7.3).
//!
//! The tree is walked once, iteratively, when a document is opened, into a
//! page index: for each page, the path of `/Kids` indices from the root
//! to it, which borrows nothing. A [`Page`] is resolved from its path per
//! call, collecting the attributes it inherits on the way (section 7.7.3.4). So
//! the document needs no cache that borrows from itself -- the upstream
//! code's one `unsafe`.
//!
//! The walk visits each node once ([`Code::PageTreeCycle`]), goes no
//! deeper than [`Limits::nesting`](crate::context::Limits::nesting)
//! ([`Code::NestingTooDeep`]), and spends a work unit per node. A tree
//! that yields no page is replaced by the objects that are pages, in
//! object order ([`Code::PageTreeRebuilt`]). A node with a missing or
//! unknown `/Type` but no `/Kids` is read as a page, as other readers do.

use std::collections::HashSet;

use atomos_budget::Stop;

use crate::diagnostic::{Code, Diagnostic};
use crate::held::{HeldVec, Tally};
use crate::object::array::ArrayIter;
use crate::object::keys::{
    CONTENTS, CROP_BOX, KIDS, MEDIA_BOX, PAGE, PAGES, RESOURCES, ROTATE, TYPE,
};
use crate::object::{Array, Dict, MaybeRef, Name, ObjectIdentifier, Rect, Stream};
use crate::xref::{Entry, XRef};

/// How a page is reached.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Locator {
    /// As an object, under a node whose inheritance it takes.
    Kid { under: Under, id: ObjectIdentifier },
    /// By the indices into each node's `/Kids`, from the root: a page or
    /// an ancestor written inline, which only its place names.
    Path(Vec<u32>),
    /// Directly, as an object the rebuilt tree found.
    Object(ObjectIdentifier),
}

/// Where a dictionary starts: `at` bytes into the body of object
/// `holder`.
#[derive(Debug, Clone, Copy)]
struct Place {
    holder: ObjectIdentifier,
    at: usize,
}

/// Where the `/Resources` a node passes on are found again.
#[derive(Debug, Clone, Copy)]
enum ResourcesAt {
    /// The object a reference names.
    Object(ObjectIdentifier),
    /// Written inline, at a place in an object.
    Inline(Place),
}

/// What a node passes on to the pages under it (section 7.7.3.4), its own
/// over its ancestors', held without borrowing: the boxes and the
/// rotation as values, the resources by where they are found again. So a
/// page is resolved by reading the page and at most its resources, never
/// an ancestor, whatever its size.
#[derive(Debug, Clone, Copy, Default)]
struct Inheritance {
    media_box: Option<Rect>,
    crop_box: Option<Rect>,
    rotate: Option<i32>,
    resources: Option<ResourcesAt>,
}

impl Inheritance {
    /// `node`'s own attributes over these; `node` starts at `place`. A
    /// `/Resources` that is no dictionary -- null, another object, a
    /// reference to nothing -- counts as absent (section 7.3.9).
    fn from(self, node: &Dict<'_>, place: Place) -> Self {
        let own = node.get::<Dict<'_>>(RESOURCES).is_some();
        let resources = match (own, node.get_ref(RESOURCES), node.offset(RESOURCES)) {
            (true, Some(reference), _) => Some(ResourcesAt::Object(reference.into())),
            (true, None, Some(offset)) => Some(ResourcesAt::Inline(Place {
                holder: place.holder,
                at: place.at.saturating_add(offset),
            })),
            _ => self.resources,
        };
        Self {
            media_box: node.get::<Rect>(MEDIA_BOX).or(self.media_box),
            crop_box: node.get::<Rect>(CROP_BOX).or(self.crop_box),
            rotate: node.get::<i32>(ROTATE).or(self.rotate),
            resources,
        }
    }

    /// These attributes for `page`, read now: the resources only where the
    /// page has none of its own.
    fn read<'a>(self, xref: &'a XRef, page: &Dict<'a>) -> Inherited<'a> {
        let resources = match self.resources {
            _ if page.get::<Dict<'a>>(RESOURCES).is_some() => None,
            Some(ResourcesAt::Object(id)) => xref.get::<Dict<'a>>(id),
            Some(ResourcesAt::Inline(place)) => xref.get_within::<Dict<'a>>(place.holder, place.at),
            None => None,
        };
        Inherited {
            media_box: self.media_box,
            crop_box: self.crop_box,
            rotate: self.rotate,
            resources,
        }
    }
}

/// The node a page or a node hangs from, where the index holds what it
/// passes on: the root, or the index's intermediate node of that number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Under {
    Root,
    Node(u32),
}

/// What `under` passes on: `root`'s, or that of one of `nodes`.
fn passed_on(nodes: &[Inheritance], root: Inheritance, under: Under) -> Inheritance {
    match under {
        Under::Root => root,
        Under::Node(index) => usize::try_from(index)
            .ok()
            .and_then(|index| nodes.get(index))
            .copied()
            .unwrap_or(root),
    }
}

/// Where the catalogue whose page tree is rebuilt starts in the file, if
/// it is an object of the file's own bytes rather than of an object stream.
fn catalogue_at(xref: &XRef) -> Option<u64> {
    match xref.entry(xref.root_id())? {
        Entry::Uncompressed(offset) => u64::try_from(offset).ok(),
        Entry::Compressed { .. } => None,
    }
}

/// Where the tree's root starts: as an object of its own, or written
/// inline in the catalogue.
fn root_place(xref: &XRef, catalogue: &Dict<'_>) -> Option<Place> {
    Some(match catalogue.get_ref(PAGES) {
        Some(reference) => Place {
            holder: reference.into(),
            at: 0,
        },
        None => Place {
            holder: xref.root_id(),
            at: catalogue.offset(PAGES)?,
        },
    })
}

/// Every page of a document, as locators that borrow nothing, and what
/// the intermediate nodes they hang from pass on, their bytes held: a page
/// reached as an object is resolved by its identifier and its parent's
/// inheritance, never by walking a `/Kids` array or reading an ancestor,
/// so that going through the pages is linear.
///
/// The places it holds are those of the table it was walked in: once a
/// repair replaces the table, an object may be another occurrence, and the
/// index is walked again.
#[derive(Debug)]
pub(crate) struct PageIndex {
    pages: HeldVec<Locator>,
    nodes: HeldVec<Inheritance>,
    root: Inheritance,
    repaired: bool,
}

/// The attributes a page inherits from its ancestors (section 7.7.3.4).
#[derive(Debug, Clone, Default)]
struct Inherited<'a> {
    media_box: Option<Rect>,
    crop_box: Option<Rect>,
    rotate: Option<i32>,
    resources: Option<Dict<'a>>,
}

impl<'a> Inherited<'a> {
    fn from(&self, node: &Dict<'a>) -> Self {
        Self {
            media_box: node.get::<Rect>(MEDIA_BOX).or(self.media_box),
            crop_box: node.get::<Rect>(CROP_BOX).or(self.crop_box),
            rotate: node.get::<i32>(ROTATE).or(self.rotate),
            resources: node
                .get::<Dict<'a>>(RESOURCES)
                .or_else(|| self.resources.clone()),
        }
    }
}

/// A node of the tree a `/Kids` entry names, resolved.
fn kid<'a>(xref: &'a XRef, item: MaybeRef<'a>) -> Option<(Option<ObjectIdentifier>, Dict<'a>)> {
    match item {
        MaybeRef::Ref(reference) => {
            let id = ObjectIdentifier::from(reference);
            Some((Some(id), xref.get::<Dict<'a>>(id)?))
        }
        MaybeRef::NotRef(object) => Some((None, object.cast::<Dict<'a>>()?)),
    }
}

/// Whether a node is an intermediate node: `/Type /Pages`, or no type and
/// `/Kids`.
fn is_node(dict: &Dict<'_>) -> bool {
    match dict.get::<Name<'_>>(TYPE).as_deref() {
        Some(PAGES) => true,
        Some(PAGE) => false,
        _ => dict.contains_key(KIDS),
    }
}

/// A node the walk is in: its `/Kids` left, the index of the next, and
/// the node it is in the index (none: one reached through a node written
/// inline, whose pages only their place names).
struct Frame<'a> {
    kids: Kids<'a>,
    next: u32,
    under: Option<Under>,
}

/// A node's `/Kids`: an array, or -- as damaged files have it -- a
/// reference to a single node or page where the array's brackets were
/// lost.
enum Kids<'a> {
    Array(ArrayIter<'a>),
    One(Option<MaybeRef<'a>>),
}

impl<'a> Kids<'a> {
    /// The identifier of the array `node`'s `/Kids` refers to, where they
    /// are an array of its own: a single kid's is the kid's.
    fn array_id(&self, node: &Dict<'_>) -> Option<ObjectIdentifier> {
        match self {
            Self::Array(_) => node.get_ref(KIDS).map(ObjectIdentifier::from),
            Self::One(_) => None,
        }
    }

    fn of(node: &Dict<'a>) -> Option<Self> {
        if let Some(array) = node.get::<Array<'a>>(KIDS) {
            return Some(Self::Array(array.raw_iter()));
        }
        let item = node.get_raw(KIDS)?;
        matches!(item, MaybeRef::Ref(_)).then_some(Self::One(Some(item)))
    }
}

impl<'a> Iterator for Kids<'a> {
    type Item = MaybeRef<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Array(items) => items.next(),
            Self::One(item) => item.take(),
        }
    }
}

impl PageIndex {
    /// Walks the tree of `xref`'s catalogue; again where a repair began
    /// while it walked, in the repaired table, which stays.
    pub(crate) fn new(xref: &XRef) -> Self {
        let index = Self::of_table(xref);
        if index.is_current(xref) {
            return index;
        }
        Self::of_table(xref)
    }

    /// Whether the index was walked in the table in force.
    pub(crate) fn is_current(&self, xref: &XRef) -> bool {
        self.repaired == xref.is_repaired()
    }

    fn of_table(xref: &XRef) -> Self {
        let repaired = xref.is_repaired();
        let walked = Self::walk(xref).filter(|index| !index.pages.is_empty());
        let index = walked.unwrap_or_else(|| {
            xref.context().record(Diagnostic {
                code: Code::PageTreeRebuilt,
                offset: catalogue_at(xref),
                object: Some(xref.root_id()),
                glyph: None,
                glyphs: None,
                cause: None,
            });
            Self::scan(xref)
        });
        Self { repaired, ..index }
    }

    fn walk(xref: &XRef) -> Option<Self> {
        let catalogue = xref.root_dict()?;
        let root = catalogue.get::<Dict<'_>>(PAGES)?;
        let context = xref.context();
        // The nodes visited, and the arrays of `/Kids` (inline nodes have
        // no identifier: a cycle through them shows only in the arrays
        // they share). An object is either, never both, so one set holds
        // them, its room held a step ahead: at most two are added a step.
        let mut visited: HashSet<ObjectIdentifier> = HashSet::new();
        let mut visited_room = Tally::new(context.budget(), size_of::<ObjectIdentifier>());
        let mut pages = HeldVec::new(context.budget());
        let mut nodes: HeldVec<Inheritance> = HeldVec::new(context.budget());
        // The root's two, a fixed small amount, before the first step
        // reserves the room.
        let kids = Kids::of(&root)?;
        visited.extend(root.obj_id());
        visited.extend(kids.array_id(&root));
        let root_inheritance = Inheritance::default().from(&root, root_place(xref, &catalogue)?);
        let mut stack = vec![Frame {
            kids,
            next: 0,
            under: Some(Under::Root),
        }];
        // What the walk found is held as it is found; a refusal ends the
        // walk, and the pages it found stand.
        let mut held = Ok(());
        while held.is_ok()
            && let Some(frame) = stack.last_mut()
        {
            let index = frame.next;
            let under = frame.under;
            let Some(item) = frame.kids.next() else {
                stack.pop();
                continue;
            };
            frame.next = frame.next.saturating_add(1);
            let step = context.budget().spend(1).and_then(|()| {
                visited_room
                    .admit(visited.len().saturating_add(1))
                    .map_err(Stop::Exhausted)
            });
            if let Err(stop) = step {
                context.stopped(stop, None);
                break;
            }
            let Some((id, dict)) = kid(xref, item) else {
                continue;
            };
            if let Some(id) = id
                && !visited.insert(id)
            {
                context.record(Diagnostic::new(Code::PageTreeCycle).of(id));
                continue;
            }
            if is_node(&dict) {
                let Some(kids) = Kids::of(&dict) else {
                    continue;
                };
                if let Some(kids_id) = kids.array_id(&dict)
                    && !visited.insert(kids_id)
                {
                    context.record(Diagnostic::new(Code::PageTreeCycle).of(kids_id));
                    continue;
                }
                if stack.len() >= context.limits().nesting {
                    context.record(Diagnostic {
                        code: Code::NestingTooDeep,
                        offset: None,
                        object: id,
                        glyph: None,
                        glyphs: None,
                        cause: None,
                    });
                    continue;
                }
                let under = match (under, id) {
                    (Some(under), Some(id)) => {
                        let index = u32::try_from(nodes.len()).unwrap_or(u32::MAX);
                        let above = passed_on(&nodes, root_inheritance, under);
                        held = nodes.push(above.from(&dict, Place { holder: id, at: 0 }));
                        Some(Under::Node(index))
                    }
                    _ => None,
                };
                stack.push(Frame {
                    kids,
                    next: 0,
                    under,
                });
            } else if let (Some(under), Some(id)) = (under, id) {
                held = pages.push(Locator::Kid { under, id });
            } else {
                let mut path: Vec<u32> = stack_path(&stack);
                path.push(index);
                let owned = u64::try_from(size_of_val(path.as_slice())).unwrap_or(u64::MAX);
                held = pages
                    .hold(owned)
                    .and_then(|()| pages.push(Locator::Path(path)));
            }
        }
        if let Err(exhausted) = held {
            context.refused(exhausted);
        }
        Some(Self {
            pages,
            nodes,
            root: root_inheritance,
            repaired: false,
        })
    }

    /// The objects that are pages, in object order: the tree's
    /// replacement when it yields none. The objects are looked at in that
    /// order too, so that where the budget ends the scan, the pages found
    /// are the same on every reading, never an order of the table's hash.
    fn scan(xref: &XRef) -> Self {
        let context = xref.context();
        let mut pages = HeldVec::new(context.budget());
        let mut identifiers = HeldVec::new(context.budget());
        let held = identifiers.extend(xref.each_identifier()).and_then(|()| {
            identifiers.sort_and_dedup();
            let found = identifiers.iter().copied().filter(|id| {
                xref.get::<Dict<'_>>(*id).is_some_and(|dict| {
                    dict.get::<Name<'_>>(TYPE).as_deref() == Some(PAGE)
                        || (dict.contains_key(CONTENTS) && !dict.contains_key(KIDS))
                })
            });
            pages.extend(found.map(Locator::Object))
        });
        // A list of objects the budget cut would be cut in the table's
        // hash order: then no object is looked at.
        if let Err(exhausted) = held {
            context.refused(exhausted);
        }
        Self {
            pages,
            nodes: HeldVec::new(context.budget()),
            root: Inheritance::default(),
            repaired: false,
        }
    }

    /// How many pages.
    pub(crate) fn len(&self) -> usize {
        self.pages.len()
    }

    /// The page at `number` (from 0), resolved now.
    pub(crate) fn page<'a>(&self, xref: &'a XRef, number: usize) -> Option<Page<'a>> {
        match self.pages.get(number)? {
            Locator::Kid { under, id } => {
                let inheritance = passed_on(&self.nodes, self.root, *under);
                let dict = xref.get::<Dict<'a>>(*id)?;
                let inherited = inheritance.read(xref, &dict);
                Some(Page::new(dict, &inherited))
            }
            Locator::Object(id) => {
                let dict = xref.get::<Dict<'a>>(*id)?;
                Some(Page::new(dict, &Inherited::default()))
            }
            Locator::Path(path) => {
                let root = xref.root_dict()?.get::<Dict<'a>>(PAGES)?;
                let mut inherited = Inherited::default().from(&root);
                let mut node = root;
                let (last, ancestors) = path.split_last()?;
                for index in ancestors {
                    node = kid_at(xref, &node, *index)?;
                    inherited = inherited.from(&node);
                }
                Some(Page::new(kid_at(xref, &node, *last)?, &inherited))
            }
        }
    }
}

/// The `index`th kid of `node`, resolved; a work unit spent for each kid
/// stepped over.
fn kid_at<'a>(xref: &'a XRef, node: &Dict<'a>, index: u32) -> Option<Dict<'a>> {
    if let Err(stop) = xref.context().budget().spend(u64::from(index)) {
        xref.context().stopped(stop, None);
        return None;
    }
    let item = Kids::of(node)?.nth(usize::try_from(index).ok()?)?;
    Some(kid(xref, item)?.1)
}

fn stack_path(stack: &[Frame<'_>]) -> Vec<u32> {
    // Each frame below the top was entered at the index before its next.
    let below = stack.len().saturating_sub(1);
    stack
        .iter()
        .take(below)
        .map(|frame| frame.next.saturating_sub(1))
        .collect()
}

/// A page's rotation (`/Rotate`, section 7.7.3.3), in quarter turns clockwise.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rotation {
    /// None.
    None,
    /// 90 degrees.
    Quarter,
    /// 180 degrees.
    Half,
    /// 270 degrees.
    ThreeQuarters,
}

/// A page: its dictionary and what it inherits.
#[derive(Debug, Clone)]
pub struct Page<'a> {
    dict: Dict<'a>,
    media_box: Option<Rect>,
    crop_box: Option<Rect>,
    rotation: Rotation,
    resources: Dict<'a>,
}

impl<'a> Page<'a> {
    fn new(dict: Dict<'a>, inherited: &Inherited<'a>) -> Self {
        let own = inherited.from(&dict);
        // section 7.7.3.3: a multiple of 90; another value is read as none.
        let rotation = match own.rotate.unwrap_or(0).rem_euclid(360) {
            90 => Rotation::Quarter,
            180 => Rotation::Half,
            270 => Rotation::ThreeQuarters,
            _ => Rotation::None,
        };
        Self {
            media_box: own.media_box,
            crop_box: own.crop_box,
            rotation,
            resources: own.resources.unwrap_or_default(),
            dict,
        }
    }

    /// The page's own dictionary.
    #[must_use]
    pub fn dict(&self) -> &Dict<'a> {
        &self.dict
    }

    /// The media box, its own or inherited; `None` where the file has
    /// none, which the specification requires.
    #[must_use]
    pub fn media_box(&self) -> Option<Rect> {
        self.media_box
    }

    /// The crop box, its own or inherited; `None` where the file has none
    /// (the media box is then the crop box, section 7.7.3.3).
    #[must_use]
    pub fn crop_box(&self) -> Option<Rect> {
        self.crop_box
    }

    /// The rotation, its own or inherited.
    #[must_use]
    pub fn rotation(&self) -> Rotation {
        self.rotation
    }

    /// The resource dictionary, its own or inherited; empty where there is
    /// none.
    #[must_use]
    pub fn resources(&self) -> &Dict<'a> {
        &self.resources
    }

    /// The content streams, in their order (section 7.8.2), undecoded: a page's
    /// content is the concatenation of their decoded data. They are read as
    /// they are listed, so that listing them allocates nothing (REQ-PDF-5).
    pub fn contents(&self) -> impl Iterator<Item = Stream<'a>> + use<'a> {
        let single = self.dict.get::<Stream<'a>>(CONTENTS);
        let listed = if single.is_none() {
            self.dict.get::<Array<'a>>(CONTENTS)
        } else {
            None
        };
        single.into_iter().chain(
            listed
                .into_iter()
                .flat_map(|array| array.filter_iter::<Stream<'a>>()),
        )
    }
}
