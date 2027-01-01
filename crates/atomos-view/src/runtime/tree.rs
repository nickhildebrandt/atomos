// SPDX-License-Identifier: Apache-2.0

//! The keyed difference (frameworks §7 rules 7 and 9): a new output compared
//! with the shown one, written as changes of the retained tree.
//!
//! A child is the same child as before by its key, or, without a key, by
//! its place among its siblings without one; it keeps its node where its
//! kind -- or its scope's view function -- is the same, and only its changed
//! properties are set; one whose kind changed is made new in its place. Of
//! the children that keep their nodes, the longest run already in order
//! stays where it is and every other one moves, so a permutation of `n`
//! children moves `n` less the longest increasing run of them: the fewest
//! moves of one child at a time there are.

use std::any::TypeId;
use std::collections::{BTreeMap, BTreeSet};

use super::nodes::Bound;
use super::{Checking, Instance, Mounted, MountedBody, MountedNode, Runtime};
use crate::change::{Change, NodeId};
use crate::element::{Body, Element, Held, Key, NodeBody};
use crate::error::Error;
use crate::record::{Cause, Flushed, Rerun};
use crate::scope::{Run, Scope};
use crate::state::Tracked;
use crate::view::Pass;

/// Where an element is shown.
#[derive(Debug, Clone)]
pub(super) struct Place {
    /// The node it is a child of; none at the root.
    parent: Option<NodeId>,
    /// How many scopes are around it.
    depth: usize,
    /// The view function whose output it is in, as an error names it.
    view: &'static str,
    /// The scope whose output's root it is, if it is one's.
    above: Option<usize>,
}

impl Place {
    /// The window's root.
    pub(super) fn root() -> Self {
        Self {
            parent: None,
            depth: 0,
            view: "the root",
            above: None,
        }
    }

    /// A child of `parent`, in the same scope.
    fn child(&self, parent: &NodeId) -> Self {
        Self {
            parent: Some(parent.clone()),
            above: None,
            ..*self
        }
    }
}

/// A shown element and the new one in its place, where the one can show
/// the other: the same key, and the same kind of node or the same view
/// function.
enum Pair {
    /// Two nodes of one kind.
    Nodes {
        key: Option<Key>,
        shown: MountedNode,
        body: NodeBody,
    },
    /// Two scopes of one view function.
    Scopes {
        key: Option<Key>,
        instance: usize,
        view_type: TypeId,
        view: Scope,
    },
}

/// A shown element and a new one: paired, or each on its own.
enum Paired {
    /// The one can show the other.
    Both(Pair),
    /// The one cannot show the other, or there is no shown one.
    Apart(Option<Mounted>, Element),
}

/// Pairs `mounted` with `element` where the one can show the other, and
/// gives both back where it cannot.
fn pair(mounted: Option<Mounted>, element: Element) -> Paired {
    let Some(mounted) = mounted else {
        return Paired::Apart(None, element);
    };
    let (key, body) = element.into_parts();
    let same_key = mounted.key == key;
    match (mounted.body, body) {
        (MountedBody::Node(shown), Body::Node(body)) if same_key && shown.kind == body.kind => {
            Paired::Both(Pair::Nodes { key, shown, body })
        }
        (
            MountedBody::Scope {
                instance,
                view_type,
            },
            Body::Scope(view),
        ) if same_key && view_type == view.view_type() => Paired::Both(Pair::Scopes {
            key,
            instance,
            view_type,
            view,
        }),
        (shown, body) => Paired::Apart(
            Some(Mounted {
                key: mounted.key,
                body: shown,
            }),
            Element::from_parts(key, body),
        ),
    }
}

/// Refuses children of which two share a key.
fn distinct(children: &[Element], view: &'static str) -> Result<(), Error> {
    let mut keys = BTreeSet::new();
    for key in children.iter().filter_map(Element::key_of) {
        if !keys.insert(key) {
            return Err(Error::Duplicated {
                view,
                key: key.clone(),
            });
        }
    }
    Ok(())
}

/// Which places of `sequence` belong to one of its longest strictly
/// increasing runs.
pub(super) fn increasing(sequence: &[usize]) -> Vec<bool> {
    // ends[k]: the place in `sequence` of the smallest last value of a
    // run of length k + 1; before[p]: the place before p in its run.
    let mut ends: Vec<usize> = Vec::new();
    let mut before: Vec<Option<usize>> = vec![None; sequence.len()];
    for (place, value) in sequence.iter().enumerate() {
        let length = ends.partition_point(|end| sequence[*end] < *value);
        before[place] = length.checked_sub(1).map(|shorter| ends[shorter]);
        if length == ends.len() {
            ends.push(place);
        } else {
            ends[length] = place;
        }
    }
    let mut kept = vec![false; sequence.len()];
    let mut place = ends.last().copied();
    while let Some(at) = place {
        kept[at] = true;
        place = before[at];
    }
    kept
}

impl<S: 'static> Runtime<S> {
    /// The handlers `held` of a node shown in the output of `view`, as
    /// handlers of this runtime's state: refused where another runtime
    /// made one.
    fn bind(&self, held: Vec<Held>, view: &'static str) -> Result<Vec<Bound<S>>, Error> {
        let brand = self.models.identity();
        held.into_iter()
            .map(|Held { event, handler }| {
                handler
                    .bind(brand)
                    .map(|slot| (event, slot))
                    .ok_or(Error::ForeignHandler {
                        view,
                        event: event.word(),
                    })
            })
            .collect()
    }

    /// The scope `scope` shown in the output of `view`, as this runtime
    /// runs it: refused where it is a view of another state.
    fn run_as(scope: Scope, view: &'static str) -> Result<Box<dyn Run<S>>, Error> {
        match scope {
            Scope::Component(component) => Ok(Box::new(component)),
            Scope::State(stated) => {
                let (scope, state) = (stated.view(), stated.state());
                stated
                    .into_any()
                    .downcast::<Box<dyn Run<S>>>()
                    .map(|run| *run)
                    .map_err(|_| Error::ForeignState { view, scope, state })
            }
        }
    }

    /// The root node of what `mounted` shows.
    fn root_node(&self, mounted: &Mounted) -> NodeId {
        match &mounted.body {
            MountedBody::Node(node) => node.node.clone(),
            MountedBody::Scope { instance, .. } => self.scopes[*instance].node.clone(),
        }
    }

    /// Shows `element` new at `place`: its nodes made, its scopes run.
    fn mount_element(
        &mut self,
        element: Element,
        place: &Place,
        flushed: &mut Flushed,
    ) -> Result<Mounted, Error> {
        let (key, body) = element.into_parts();
        let body = match body {
            Body::Node(body) => {
                distinct(&body.children, place.view)?;
                let handlers = self.bind(body.handlers, place.view)?;
                let node = self.nodes.make(handlers);
                flushed.change(Change::Create {
                    node: node.clone(),
                    kind: body.kind,
                });
                for (property, value) in &body.properties {
                    flushed.change(Change::Set {
                        node: node.clone(),
                        property: *property,
                        value: value.clone(),
                    });
                }
                let mut children = Vec::with_capacity(body.children.len());
                let inner = place.child(&node);
                for child in body.children {
                    let mounted = self.mount_element(child, &inner, flushed)?;
                    flushed.change(Change::Insert {
                        parent: node.clone(),
                        node: self.root_node(&mounted),
                        before: None,
                    });
                    children.push(mounted);
                }
                MountedBody::Node(MountedNode {
                    node,
                    kind: body.kind,
                    properties: body.properties,
                    children,
                })
            }
            Body::Scope(scope) => {
                let view = Self::run_as(scope, place.view)?;
                let view_type = view.view_type();
                let instance = self.allocate(view, place);
                let element = self.run(instance, Cause::Mounted, flushed)?;
                let inner = Place {
                    parent: place.parent.clone(),
                    depth: place.depth + 1,
                    view: self.scopes[instance].view.view(),
                    above: Some(instance),
                };
                let output = self.mount_element(element, &inner, flushed)?;
                self.scopes[instance].node = self.root_node(&output);
                self.scopes[instance].output = Some(output);
                MountedBody::Scope {
                    instance,
                    view_type,
                }
            }
        };
        Ok(Mounted { key, body })
    }

    /// Shows `element` in place of `old`, the one child at `place`, or as
    /// the first where there is none: kept where it is compatible, made new
    /// before it and the old removed where it is not.
    pub(super) fn replace(
        &mut self,
        old: Option<Mounted>,
        element: Element,
        place: &Place,
        flushed: &mut Flushed,
    ) -> Result<Mounted, Error> {
        let before = old.as_ref().map(|old| self.root_node(old));
        match pair(old, element) {
            Paired::Both(pair) => self.update(pair, place, flushed),
            Paired::Apart(old, element) => self.renew(old, element, place, before, flushed),
        }
    }

    /// Shows `element` made new at `place`, before the child `before`, or
    /// as the root where `place` has no parent, and removes `old`.
    fn renew(
        &mut self,
        old: Option<Mounted>,
        element: Element,
        place: &Place,
        before: Option<NodeId>,
        flushed: &mut Flushed,
    ) -> Result<Mounted, Error> {
        let mounted = self.mount_element(element, place, flushed)?;
        let node = self.root_node(&mounted);
        flushed.change(match &place.parent {
            Some(parent) => Change::Insert {
                parent: parent.clone(),
                node,
                before,
            },
            None => Change::Root { node },
        });
        if let Some(old) = old {
            let node = self.root_node(&old);
            self.dispose(old);
            flushed.change(Change::Remove { node });
        }
        Ok(mounted)
    }

    /// Shows `element` where the compatible `old` is: a node's changed
    /// properties set and its children compared; a scope run again where
    /// its props changed, and where they did not, judged, and run or
    /// skipped whole.
    fn update(
        &mut self,
        pair: Pair,
        place: &Place,
        flushed: &mut Flushed,
    ) -> Result<Mounted, Error> {
        match pair {
            Pair::Nodes {
                key,
                mut shown,
                body,
            } => {
                let node = shown.node.clone();
                for (property, value) in &body.properties {
                    let before = shown
                        .properties
                        .iter()
                        .find(|(set, _)| set == property)
                        .map(|(_, value)| value);
                    if before != Some(value) {
                        flushed.change(Change::Set {
                            node: node.clone(),
                            property: *property,
                            value: value.clone(),
                        });
                    }
                }
                for (property, _) in &shown.properties {
                    if !body.properties.iter().any(|(set, _)| set == property) {
                        flushed.change(Change::Unset {
                            node: node.clone(),
                            property: *property,
                        });
                    }
                }
                let handlers = self.bind(body.handlers, place.view)?;
                shown.properties = body.properties;
                self.nodes.hold(&node, handlers);
                let old_children = std::mem::take(&mut shown.children);
                shown.children = self.children(
                    &node,
                    old_children,
                    body.children,
                    &place.child(&node),
                    flushed,
                )?;
                Ok(Mounted {
                    key,
                    body: MountedBody::Node(shown),
                })
            }
            Pair::Scopes {
                key,
                instance,
                view_type,
                view,
            } => {
                if self.scopes[instance].view.props_equal(view.as_any()) {
                    if let Some(cause) = self.judge(instance, flushed) {
                        self.rerun(instance, cause, flushed)?;
                    } else {
                        flushed.counts.skipped += 1;
                    }
                } else {
                    self.scopes[instance].view = Self::run_as(view, place.view)?;
                    self.rerun(instance, Cause::Props, flushed)?;
                }
                Ok(Mounted {
                    key,
                    body: MountedBody::Scope {
                        instance,
                        view_type,
                    },
                })
            }
        }
    }

    /// Compares the children of `parent` (frameworks §7 rule 7): by key or
    /// by place among the unkeyed, kept, made, removed and moved.
    fn children(
        &mut self,
        parent: &NodeId,
        old: Vec<Mounted>,
        new: Vec<Element>,
        place: &Place,
        flushed: &mut Flushed,
    ) -> Result<Vec<Mounted>, Error> {
        distinct(&new, place.view)?;
        let mut keyed = BTreeMap::new();
        let mut unkeyed = Vec::new();
        for (index, mounted) in old.iter().enumerate() {
            match &mounted.key {
                Some(key) => {
                    keyed.insert(key.clone(), index);
                }
                None => unkeyed.push(index),
            }
        }
        // Each new child paired with the old one it is, by key or by
        // ordinal, and that old one's place where the two are compatible.
        let mut slots: Vec<Option<Mounted>> = old.into_iter().map(Some).collect();
        let mut ordinal = 0;
        let paired: Vec<(Option<usize>, Paired)> = new
            .into_iter()
            .map(|element| {
                let matched = if let Some(key) = element.key_of() {
                    keyed.get(key).copied()
                } else {
                    ordinal += 1;
                    unkeyed.get(ordinal - 1).copied()
                };
                let paired = pair(matched.and_then(|old| slots[old].take()), element);
                let kept = matched.filter(|_| matches!(paired, Paired::Both(_)));
                (kept, paired)
            })
            .collect();
        for mounted in slots.into_iter().flatten() {
            let node = self.root_node(&mounted);
            self.dispose(mounted);
            flushed.change(Change::Remove { node });
        }
        let sequence: Vec<usize> = paired.iter().filter_map(|(kept, _)| *kept).collect();
        let mut stays = increasing(&sequence).into_iter();
        let staying: Vec<bool> = paired
            .iter()
            .map(|(kept, _)| kept.is_some() && stays.next() == Some(true))
            .collect();
        let mut shown = Vec::with_capacity(paired.len());
        let mut before = None;
        for ((_, paired), staying) in paired.into_iter().zip(staying).rev() {
            let mounted = match paired {
                Paired::Both(pair) => {
                    let mounted = self.update(pair, place, flushed)?;
                    if !staying {
                        let node = self.root_node(&mounted);
                        flushed.change(Change::Move {
                            parent: parent.clone(),
                            node,
                            before: before.take(),
                        });
                    }
                    mounted
                }
                Paired::Apart(old, element) => {
                    self.renew(old, element, place, before.take(), flushed)?
                }
            };
            before = Some(self.root_node(&mounted));
            shown.push(mounted);
        }
        shown.reverse();
        Ok(shown)
    }

    /// Removes what `mounted` shows: its nodes' names freed, its scopes
    /// ended and their subscriptions dropped.
    fn dispose(&mut self, mounted: Mounted) {
        let mut going = vec![mounted];
        while let Some(mounted) = going.pop() {
            match mounted.body {
                MountedBody::Node(node) => {
                    self.nodes.free(&node.node);
                    going.extend(node.children);
                }
                MountedBody::Scope { instance, .. } => {
                    self.unsubscribe(instance);
                    let scope = &mut self.scopes[instance];
                    scope.live = false;
                    scope.tracked = Tracked::new();
                    going.extend(scope.output.take());
                    self.vacant.push(instance);
                }
            }
        }
    }

    /// A place among the scopes for `view` at `place`.
    fn allocate(&mut self, view: Box<dyn Run<S>>, place: &Place) -> usize {
        let instance = Instance {
            view,
            live: true,
            output: None,
            node: NodeId::new(self.models.identity().clone(), 0, 0),
            parent: place.parent.clone(),
            above: place.above,
            depth: place.depth + 1,
            tracked: Tracked::new(),
            ran: 0,
            judged: 0,
        };
        if let Some(index) = self.vacant.pop() {
            self.scopes[index] = instance;
            index
        } else {
            self.scopes.push(instance);
            self.scopes.len() - 1
        }
    }

    /// Runs the scope `index` again and shows its new output in place of
    /// its old.
    pub(super) fn rerun(
        &mut self,
        index: usize,
        cause: Cause,
        flushed: &mut Flushed,
    ) -> Result<(), Error> {
        let element = self.run(index, cause, flushed)?;
        let scope = &mut self.scopes[index];
        let place = Place {
            parent: scope.parent.clone(),
            depth: scope.depth,
            view: scope.view.view(),
            above: Some(index),
        };
        let old = scope.output.take();
        let output = self.replace(old, element, &place, flushed)?;
        let node = self.root_node(&output);
        self.scopes[index].output = Some(output);
        let mut above = Some(index);
        while let Some(scope) = above {
            self.scopes[scope].node = node.clone();
            above = self.scopes[scope].above;
        }
        Ok(())
    }

    /// Runs the view function of the scope `index`, recording what it
    /// reads, and under [`Checking::Twice`] a second time to compare.
    fn run(&mut self, index: usize, cause: Cause, flushed: &mut Flushed) -> Result<Element, Error> {
        self.unsubscribe(index);
        let Self {
            state,
            models,
            scopes,
            checking,
            turn,
            ..
        } = self;
        let Instance {
            view,
            tracked,
            ran,
            judged,
            ..
        } = &mut scopes[index];
        let (element, _) = view.run(state, models, Pass::Tracking(tracked));
        if *checking == Checking::Twice {
            let (again, finding) = view.run(state, models, Pass::Checking(tracked));
            if let Some(finding) = finding {
                return Err(finding.refusal(view.view()));
            }
            if again != element {
                return Err(Error::Unequal { view: view.view() });
            }
        }
        *ran = *turn;
        *judged = *turn;
        flushed.reruns.push(Rerun {
            view: view.view(),
            cause,
        });
        flushed.counts.ran += 1;
        self.subscribe(index);
        Ok(element)
    }

    /// Whether `mounted` shows what `element` is.
    pub(super) fn shows(&self, mounted: &Mounted, element: &Element) -> bool {
        mounted.key.as_ref() == element.key_of()
            && match (&mounted.body, element.body()) {
                (MountedBody::Node(shown), Body::Node(body)) => {
                    shown.kind == body.kind
                        && shown.properties == body.properties
                        && self
                            .nodes
                            .events(&shown.node)
                            .eq(body.handlers.iter().map(|held| held.event))
                        && shown.children.len() == body.children.len()
                        && shown
                            .children
                            .iter()
                            .zip(&body.children)
                            .all(|(shown, child)| self.shows(shown, child))
                }
                (MountedBody::Scope { instance, .. }, Body::Scope(view)) => {
                    let scope = &self.scopes[*instance];
                    scope.view.view_type() == view.view_type()
                        && scope.view.props_equal(view.as_any())
                }
                _ => false,
            }
    }

    /// Records the scope `index` among the subscribers of what it read.
    fn subscribe(&mut self, index: usize) {
        for source in self.scopes[index].tracked.sources() {
            self.subscribers.of(source).insert(index);
        }
    }

    /// Takes the scope `index` off the subscribers of what it read.
    fn unsubscribe(&mut self, index: usize) {
        for source in self.scopes[index].tracked.sources() {
            self.subscribers.of(source).remove(&index);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::increasing;

    /// Verifies: R4.3. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn the_longest_increasing_run_is_kept_and_nothing_else() {
        assert_eq!(increasing(&[]), Vec::<bool>::new());
        assert_eq!(increasing(&[4]), [true]);
        assert_eq!(increasing(&[0, 1, 2]), [true, true, true]);
        assert_eq!(
            increasing(&[2, 1, 0]).iter().filter(|kept| **kept).count(),
            1
        );
        assert_eq!(
            increasing(&[3, 0, 1, 4, 2]),
            [false, true, true, false, true]
        );
    }
}
