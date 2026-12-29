// SPDX-License-Identifier: Apache-2.0

//! The names of the retained nodes and the handlers each holds: a table
//! whose places are given again, in a new generation, once their nodes are
//! removed.

use crate::change::NodeId;
use crate::element::{EventId, Handler, Handling};
use crate::model::Identity;

/// A place of the table.
struct Slot<S: 'static> {
    generation: u32,
    live: bool,
    handlers: Vec<Handler<S>>,
}

/// The nodes the runtime has named, with their handlers.
pub(crate) struct Nodes<S: 'static> {
    store: Identity,
    slots: Vec<Slot<S>>,
    vacant: Vec<usize>,
}

impl<S: 'static> Nodes<S> {
    /// No nodes, of the runtime whose identity is `store`.
    pub(crate) fn new(store: Identity) -> Self {
        Self {
            store,
            slots: Vec::new(),
            vacant: Vec::new(),
        }
    }

    /// Names a new node, holding `handlers`.
    pub(crate) fn make(&mut self, handlers: Vec<Handler<S>>) -> NodeId {
        if let Some(index) = self.vacant.pop() {
            let slot = &mut self.slots[index];
            slot.generation = slot.generation.wrapping_add(1);
            slot.live = true;
            slot.handlers = handlers;
            NodeId::new(self.store.clone(), index, slot.generation)
        } else {
            self.slots.push(Slot {
                generation: 0,
                live: true,
                handlers,
            });
            NodeId::new(self.store.clone(), self.slots.len() - 1, 0)
        }
    }

    /// The place of `node`, while it is the node there: a node of this
    /// runtime, not yet removed.
    fn slot(&self, node: &NodeId) -> Option<&Slot<S>> {
        self.slots
            .get(node.index())
            .filter(|_| *node.store() == self.store)
            .filter(|slot| slot.live && slot.generation == node.generation())
    }

    /// Gives `node` the handlers its element holds now, the newest
    /// closures in place of the ones before.
    pub(crate) fn hold(&mut self, node: &NodeId, handlers: Vec<Handler<S>>) {
        self.slots[node.index()].handlers = handlers;
    }

    /// The events `node`'s handlers answer, in order.
    pub(crate) fn events(&self, node: &NodeId) -> impl Iterator<Item = EventId> + '_ {
        self.slot(node)
            .into_iter()
            .flat_map(|slot| slot.handlers.iter().map(|held| held.event))
    }

    /// The handler of `event` `node` holds, while `node` is the node there.
    pub(crate) fn handler(&self, node: &NodeId, event: EventId) -> Option<&dyn Handling<S>> {
        let slot = self.slot(node)?;
        slot.handlers
            .iter()
            .find(|held| held.event == event)
            .map(|held| held.handling.as_ref())
    }

    /// Frees `node`'s place, dropping its handlers.
    pub(crate) fn free(&mut self, node: &NodeId) {
        let slot = &mut self.slots[node.index()];
        slot.live = false;
        slot.handlers = Vec::new();
        self.vacant.push(node.index());
    }

    /// How many nodes are named now.
    pub(crate) fn live(&self) -> usize {
        self.slots.len() - self.vacant.len()
    }
}

#[cfg(test)]
mod tests {
    use super::Nodes;
    use crate::change::NodeId;
    use crate::element::{Body, Element, Event, EventId, Handler, Kind, Node};
    use crate::model::Identity;

    struct Swatch;
    impl Kind for Swatch {
        const WORD: &'static str = "swatch";
    }

    struct Activate;
    impl Event for Activate {
        type Payload = ();
        const WORD: &'static str = "activate";
    }

    /// A handler of [`Activate`] that does nothing, as a node holds it.
    fn activate() -> Vec<Handler<()>> {
        let element = Element::from(Node::new(Swatch).on(Activate, |_, ()| ()));
        let (_, Body::Node(body)) = element.into_parts() else {
            panic!("a node's element is a node");
        };
        body.handlers
    }

    /// Verifies: R4.3. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_freed_place_is_named_again_in_a_new_generation_and_the_old_name_names_nothing() {
        let identity = Identity::new();
        let mut nodes: Nodes<()> = Nodes::new(identity.clone());
        let first = nodes.make(activate());
        let second = nodes.make(Vec::new());
        assert_eq!(
            (&first, &second),
            (
                &NodeId::new(identity.clone(), 0, 0),
                &NodeId::new(identity.clone(), 1, 0)
            )
        );
        assert!(nodes.handler(&first, EventId::of::<Activate>()).is_some());
        nodes.free(&first);
        assert_eq!(nodes.live(), 1);
        let again = nodes.make(activate());
        assert_eq!(again, NodeId::new(identity.clone(), 0, 1));
        assert!(nodes.handler(&first, EventId::of::<Activate>()).is_none());
        assert_eq!(nodes.events(&first).count(), 0);
        assert_eq!(nodes.events(&again).count(), 1);
        assert!(
            nodes
                .handler(&NodeId::new(identity, 9, 0), EventId::of::<Activate>())
                .is_none()
        );
    }

    /// Verifies: R4.3. Technique: partition. Oracle: specification.
    #[test]
    fn another_runtime_s_name_names_none_of_this_runtime_s_nodes() {
        let mut nodes: Nodes<()> = Nodes::new(Identity::new());
        let node = nodes.make(activate());
        let foreign = NodeId::new(Identity::new(), node.index(), node.generation());
        assert!(nodes.handler(&node, EventId::of::<Activate>()).is_some());
        assert!(nodes.handler(&foreign, EventId::of::<Activate>()).is_none());
        assert_eq!(nodes.events(&foreign).count(), 0);
    }
}
