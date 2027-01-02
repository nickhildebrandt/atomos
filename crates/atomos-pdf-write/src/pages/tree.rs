// SPDX-License-Identifier: Apache-2.0

//! The page tree (ISO 32000-2 section 7.7.3): walked from the catalogue's
//! `/Pages`, each node once, at most [`DEPTH`] deep (a deeper node
//! refused), its pages in the
//! order the reader reads them, each with what it inherits; and written
//! flat, every page its own attributes' holder.

use std::collections::BTreeSet;
use std::sync::Arc;

use super::{Fetch, Unperformed, dictionary, named_as, references, rewrite};
use crate::draft::Edit;
use crate::object::{Dictionary, Object, Reference};

/// How deep a tree is walked: the reader's nesting limit.
pub(super) const DEPTH: usize = 64;

/// The attributes a page inherits from the nodes above it (section
/// 7.7.3.4).
const INHERITABLE: [&str; 4] = ["Resources", "MediaBox", "CropBox", "Rotate"];

/// A page and what it inherits.
#[derive(Debug, Clone)]
pub(super) struct Leaf {
    /// The page.
    pub(super) reference: Reference,
    /// The inheritable attributes of the nodes above it, the nearest's
    /// where two give one.
    pub(super) inherited: Arc<Dictionary>,
}

/// A page tree as it was walked.
#[derive(Debug)]
pub(super) struct Tree {
    /// The root node.
    pub(super) root: Reference,
    /// The root node's dictionary.
    pub(super) node: Dictionary,
    /// The nodes below the root.
    pub(super) nodes: Vec<Reference>,
    /// The pages, in order.
    pub(super) pages: Vec<Leaf>,
}

impl Tree {
    /// That `indexes` name pages of the tree, each once.
    pub(super) fn check(&self, indexes: &[usize]) -> Result<(), Unperformed> {
        let mut named = BTreeSet::new();
        for index in indexes {
            if *index >= self.pages.len() {
                return Err(Unperformed::NoPage(*index));
            }
            if !named.insert(*index) {
                return Err(Unperformed::Repeated(*index));
            }
        }
        Ok(())
    }
}

/// The page tree of the catalogue `catalogue`; refused where a node lies
/// [`DEPTH`] levels below the root or deeper.
pub(super) fn walk(fetch: &Fetch<'_>, catalogue: Reference) -> Result<Tree, Unperformed> {
    let root = dictionary(fetch, catalogue)
        .and_then(|catalogue| catalogue.reference(b"Pages"))
        .ok_or(Unperformed::NoPageTree)?;
    let node = dictionary(fetch, root)
        .filter(is_node)
        .ok_or(Unperformed::NoPageTree)?;
    let inherited = Arc::new(passed_on(&Dictionary::new(), &node));
    let mut visited = BTreeSet::from([root]);
    let mut pending: Vec<(Reference, Arc<Dictionary>, usize)> =
        references(fetch, node.get(b"Kids"))
            .into_iter()
            .rev()
            .map(|kid| (kid, Arc::clone(&inherited), 1))
            .collect();
    let mut tree = Tree {
        root,
        node,
        nodes: Vec::new(),
        pages: Vec::new(),
    };
    while let Some((reference, inherited, depth)) = pending.pop() {
        if !visited.insert(reference) {
            continue;
        }
        let Some(node) = dictionary(fetch, reference) else {
            continue;
        };
        if !is_node(&node) {
            tree.pages.push(Leaf {
                reference,
                inherited,
            });
            continue;
        }
        if depth >= DEPTH {
            return Err(Unperformed::Overdeep);
        }
        tree.nodes.push(reference);
        let passed = Arc::new(passed_on(&inherited, &node));
        pending.extend(
            references(fetch, node.get(b"Kids"))
                .into_iter()
                .rev()
                .map(|kid| (kid, Arc::clone(&passed), depth + 1)),
        );
    }
    Ok(tree)
}

/// Whether a dictionary of the tree is a node, as the reader judges it:
/// by its `/Type`, else by its having `/Kids`.
fn is_node(dictionary: &Dictionary) -> bool {
    if named_as(dictionary, b"Type", b"Pages") {
        return true;
    }
    !named_as(dictionary, b"Type", b"Page") && dictionary.get(b"Kids").is_some()
}

/// What the kids of `node` inherit, `inherited` inheriting into it.
fn passed_on(inherited: &Dictionary, node: &Dictionary) -> Dictionary {
    let mut passed = inherited.clone();
    for key in INHERITABLE {
        if let Some(value) = node.get(key.as_bytes()) {
            passed.set(key, value.clone());
        }
    }
    passed
}

/// `page` holding as its own what it inherits: an empty `/Resources`
/// where it inherited none.
pub(super) fn explicit(page: &Dictionary, inherited: &Dictionary) -> Dictionary {
    let mut page = page.clone();
    for key in INHERITABLE {
        if page.get(key.as_bytes()).is_none()
            && let Some(value) = inherited.get(key.as_bytes())
        {
            page.set(key, value.clone());
        }
    }
    if page.get(b"Resources").is_none() {
        page.set("Resources", Dictionary::new());
    }
    page
}

/// `tree` written flat: its root holding `sequence`, in order, each page
/// holding what it inherited as its own, its `/Parent` the root. The
/// nodes that were below the root are left unreached.
pub(super) fn arrange(draft: &mut Edit<'_>, tree: &Tree, sequence: &[Leaf]) {
    let fetch = |reference| draft.object(reference);
    let root = tree.root;
    let mut node = tree.node.clone();
    for key in INHERITABLE {
        node.remove(key.as_bytes());
    }
    node.remove(b"Parent");
    let kids: Vec<Object> = sequence
        .iter()
        .map(|leaf| Object::Reference(leaf.reference))
        .collect();
    node.set("Count", i64::try_from(kids.len()).unwrap_or(i64::MAX));
    node.set("Kids", kids);
    let pages: Vec<(Reference, Dictionary)> = sequence
        .iter()
        .filter_map(|leaf| {
            let page = dictionary(&fetch, leaf.reference)?;
            Some((
                leaf.reference,
                explicit(&page, &leaf.inherited).with("Parent", root),
            ))
        })
        .collect();
    rewrite(draft, root, node);
    for (reference, page) in pages {
        rewrite(draft, reference, page);
    }
}
