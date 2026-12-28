// SPDX-License-Identifier: Apache-2.0

//! The Aho-Corasick automaton of a literal set over its literals' bytes
//! with ASCII's case folded, laid out as a double array: each state is one
//! slot, and the child of a state on a byte is the slot at its `base`
//! exclusive-or the byte, which is the child where that slot's `check`
//! holds the byte. Every state's base is unique, so a slot whose check
//! holds the byte belongs to that state and no other. The design is the
//! `daachorse` crate's (Kanda, Akabe and Oda, "Engineering faster double-array
//! Aho-Corasick automata", Software: Practice and Experience, 2023), written
//! anew in safe Rust: the arrays are sized so that every base exclusive-or
//! every byte lies inside them.

use std::collections::VecDeque;

/// A slot that holds no state: its check matches no byte.
pub(crate) const EMPTY: u16 = u16::MAX;

/// No output: the end of an output chain.
pub(crate) const NONE: u32 = u32::MAX;

/// The root's slot.
pub(crate) const ROOT: u32 = 0;

/// One slot of the double array.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Slot {
    /// The slot of a child on byte `c` is `base ^ c`.
    pub(crate) base: u32,
    /// The byte this slot's state is reached by, or [`EMPTY`].
    pub(crate) check: u16,
    /// The slot of the state's failure: the longest proper suffix of its
    /// bytes that is a state too.
    pub(crate) fail: u32,
    /// The first output of the state, or [`NONE`]: every literal that ends
    /// with its bytes, chained.
    pub(crate) output: u32,
}

/// One output of a state: a literal that ends there, and the next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Output {
    /// The literal's place in the set.
    pub(crate) literal: u32,
    /// The next output of the chain, or [`NONE`].
    pub(crate) next: u32,
}

/// The automaton: its slots, its outputs and the root's transitions.
#[derive(Debug, Clone)]
pub(crate) struct Automaton {
    /// The double array.
    pub(crate) slots: Vec<Slot>,
    /// The outputs, chained from the slots.
    pub(crate) outputs: Vec<Output>,
    /// The root's transition on every byte: its child, or the root.
    pub(crate) root: [u32; 256],
}

/// A state of the trie the automaton is built from.
#[derive(Debug, Clone, Default)]
struct TrieNode {
    /// Its children, by byte, in the order of their bytes.
    children: Vec<(u8, u32)>,
    /// The literals that end at it.
    literals: Vec<u32>,
}

impl Automaton {
    /// The automaton of `keys`, each a literal's bytes folded; `None` where
    /// the states are more than a slot's number holds.
    pub(crate) fn new(keys: &[Vec<u8>]) -> Option<Self> {
        let trie = trie(keys)?;
        let order = breadth_first(&trie);
        let (slots_of, mut slots) = placed(&trie, &order)?;
        let failures = failures(&trie, &order);
        let mut outputs = Vec::new();
        let mut heads = vec![NONE; trie.len()];
        for &node in &order {
            let fail_head = failures
                .get(node as usize)
                .and_then(|&fail| heads.get(fail as usize).copied())
                .filter(|_| node != 0)
                .unwrap_or(NONE);
            let mut head = fail_head;
            for &literal in trie
                .get(node as usize)
                .map_or(&[][..], |n| &n.literals)
                .iter()
                .rev()
            {
                let index = u32::try_from(outputs.len()).ok()?;
                outputs.push(Output {
                    literal,
                    next: head,
                });
                head = index;
            }
            // Every node of the order is one of the trie's, and `heads`,
            // `failures` and `slots_of` have one place for each.
            heads[node as usize] = head;
        }
        for (node, &slot) in slots_of.iter().enumerate() {
            let target = &mut slots[slot as usize];
            target.fail = slots_of[failures[node] as usize];
            target.output = heads[node];
        }
        let mut root = [ROOT; 256];
        // The trie has its root whatever the keys (`trie`).
        for &(byte, child) in &trie[0].children {
            root[usize::from(byte)] = slots_of[child as usize];
        }
        Some(Self {
            slots,
            outputs,
            root,
        })
    }

    /// The state the automaton goes to from `state` on `byte`, folded.
    #[inline]
    pub(crate) fn next(&self, mut state: u32, byte: u8) -> u32 {
        loop {
            if state == ROOT {
                return self.root[usize::from(byte)];
            }
            // A state is a slot the automaton placed.
            let slot = &self.slots[state as usize];
            let child = slot.base ^ u32::from(byte);
            if self
                .slots
                .get(child as usize)
                .is_some_and(|target| target.check == u16::from(byte))
            {
                return child;
            }
            state = slot.fail;
        }
    }

    /// The first output of `state`, or [`NONE`].
    #[inline]
    pub(crate) fn output(&self, state: u32) -> u32 {
        self.slots
            .get(state as usize)
            .map_or(NONE, |slot| slot.output)
    }

    /// The bytes the automaton's arrays take.
    pub(crate) fn memory(&self) -> usize {
        self.slots.len() * size_of::<Slot>()
            + self.outputs.len() * size_of::<Output>()
            + size_of::<[u32; 256]>()
    }
}

/// The trie of `keys`, its root at 0; `None` where its states are more
/// than a slot's number holds.
fn trie(keys: &[Vec<u8>]) -> Option<Vec<TrieNode>> {
    let mut nodes = vec![TrieNode::default()];
    for (literal, key) in keys.iter().enumerate() {
        let literal = u32::try_from(literal).ok()?;
        let mut node = 0_usize;
        for &byte in key {
            let children = &nodes.get(node)?.children;
            node = match children.binary_search_by_key(&byte, |&(label, _)| label) {
                Ok(found) => children.get(found)?.1 as usize,
                Err(place) => {
                    let child = u32::try_from(nodes.len()).ok()?;
                    nodes.get_mut(node)?.children.insert(place, (byte, child));
                    nodes.push(TrieNode::default());
                    child as usize
                }
            };
        }
        nodes.get_mut(node)?.literals.push(literal);
    }
    (nodes.len() < (u32::MAX / 2) as usize).then_some(nodes)
}

/// The trie's states in breadth-first order, the root first.
fn breadth_first(trie: &[TrieNode]) -> Vec<u32> {
    let mut order = Vec::with_capacity(trie.len());
    let mut queue = VecDeque::from([0_u32]);
    while let Some(node) = queue.pop_front() {
        order.push(node);
        queue.extend(trie[node as usize].children.iter().map(|&(_, child)| child));
    }
    order
}

/// Each trie state's failure, a trie state too.
fn failures(trie: &[TrieNode], order: &[u32]) -> Vec<u32> {
    let mut failures = vec![0_u32; trie.len()];
    for &node in order {
        let parent = &trie[node as usize];
        for &(byte, child) in &parent.children {
            let fail = if node == 0 {
                0
            } else {
                let mut state = failures.get(node as usize).copied().unwrap_or(0);
                loop {
                    let found = trie.get(state as usize).and_then(|candidate| {
                        candidate
                            .children
                            .binary_search_by_key(&byte, |&(label, _)| label)
                            .ok()
                            .and_then(|at| candidate.children.get(at))
                            .map(|&(_, target)| target)
                    });
                    if let Some(target) = found {
                        break target;
                    }
                    if state == 0 {
                        break 0;
                    }
                    state = failures.get(state as usize).copied().unwrap_or(0);
                }
            };
            failures[child as usize] = fail;
        }
    }
    failures
}

/// How often a free slot may be tried as a base's first child and fail
/// before it is no longer tried: the search for a base stays short, and a
/// slot passed over stays empty.
const TRIES: u8 = 16;

/// The empty slots of the double array, in a list that a slot leaves in
/// constant time.
#[derive(Debug)]
struct Free {
    /// The next free slot of each free slot, or [`NONE`].
    next: Vec<u32>,
    /// The free slot before each free slot, or [`NONE`].
    previous: Vec<u32>,
    /// The first free slot, or [`NONE`].
    head: u32,
    /// The last free slot, or [`NONE`].
    tail: u32,
    /// How often each slot was tried and failed.
    tried: Vec<u8>,
}

impl Free {
    /// An empty list.
    fn new() -> Self {
        Self {
            next: Vec::new(),
            previous: Vec::new(),
            head: NONE,
            tail: NONE,
            tried: Vec::new(),
        }
    }

    /// Adds the slots from the list's length up to `length`, in order.
    fn grow(&mut self, length: usize) -> Option<()> {
        while self.next.len() < length {
            let slot = u32::try_from(self.next.len()).ok()?;
            self.next.push(NONE);
            self.previous.push(self.tail);
            self.tried.push(0);
            if self.tail == NONE {
                self.head = slot;
            } else {
                *self.next.get_mut(self.tail as usize)? = slot;
            }
            self.tail = slot;
        }
        Some(())
    }

    /// Takes `slot` out of the list.
    fn remove(&mut self, slot: u32) -> Option<()> {
        let next = *self.next.get(slot as usize)?;
        let previous = *self.previous.get(slot as usize)?;
        if previous == NONE {
            self.head = next;
        } else {
            *self.next.get_mut(previous as usize)? = next;
        }
        if next == NONE {
            self.tail = previous;
        } else {
            *self.previous.get_mut(next as usize)? = previous;
        }
        Some(())
    }
}

/// Places every trie state in a slot: each state's children at its base
/// exclusive-or their bytes, the bases unique. The slot of each trie state
/// and the slots are returned; `None` where they are more than a slot's
/// number holds. A base is sought from the first free slot on, a free slot
/// tried [`TRIES`] times in vain passed over from then on, as `daachorse`
/// closes its full blocks. A state without children takes the base of the
/// block past every other, whose slots stay empty.
fn placed(trie: &[TrieNode], order: &[u32]) -> Option<(Vec<u32>, Vec<Slot>)> {
    let empty = Slot {
        base: 0,
        check: EMPTY,
        fail: ROOT,
        output: NONE,
    };
    let mut slots_of = vec![0_u32; trie.len()];
    let mut slots = vec![empty; 256];
    let mut free = Free::new();
    free.grow(256)?;
    free.remove(ROOT)?;
    let mut bases_used: Vec<bool> = vec![false; 256];
    let mut leaves = Vec::new();
    for &node in order {
        let parent = trie.get(node as usize)?;
        let Some(&(first_label, _)) = parent.children.first() else {
            leaves.push(*slots_of.get(node as usize)?);
            continue;
        };
        let mut cursor = free.head;
        let base = loop {
            if cursor == NONE {
                let grown = slots.len() + 256;
                slots.resize(grown, empty);
                bases_used.resize(grown, false);
                let from = u32::try_from(free.next.len()).ok()?;
                free.grow(grown)?;
                cursor = from;
            }
            let base = (cursor ^ u32::from(first_label)) as usize;
            let fits = base != 0
                && !bases_used.get(base).copied().unwrap_or(false)
                && parent.children.iter().all(|&(label, _)| {
                    let at = base ^ usize::from(label);
                    at != 0 && slots.get(at).is_none_or(|slot| slot.check == EMPTY)
                });
            if fits {
                break base;
            }
            let next = *free.next.get(cursor as usize)?;
            let tried = free.tried.get_mut(cursor as usize)?;
            *tried += 1;
            if *tried >= TRIES {
                free.remove(cursor)?;
            }
            cursor = next;
        };
        // The slots grow by whole blocks of 256 and the base is in the
        // first child's block, so every child's slot is within them.
        *bases_used.get_mut(base)? = true;
        let parent_slot = *slots_of.get(node as usize)?;
        slots.get_mut(parent_slot as usize)?.base = u32::try_from(base).ok()?;
        for &(label, child) in &parent.children {
            let at = base ^ usize::from(label);
            slots.get_mut(at)?.check = u16::from(label);
            let at = u32::try_from(at).ok()?;
            if *free.tried.get(at as usize)? < TRIES {
                free.remove(at)?;
            }
            *slots_of.get_mut(child as usize)? = at;
        }
    }
    let nowhere = slots.len().next_multiple_of(256);
    slots.resize(nowhere + 256, empty);
    let nowhere = u32::try_from(nowhere).ok()?;
    for leaf in leaves {
        slots.get_mut(leaf as usize)?.base = nowhere;
    }
    Some((slots_of, slots))
}

#[cfg(test)]
mod tests {
    use super::{Automaton, NONE, ROOT};

    /// The automaton of `keys`.
    fn automaton(keys: &[&[u8]]) -> Automaton {
        let keys: Vec<Vec<u8>> = keys.iter().map(|key| key.to_vec()).collect();
        Automaton::new(&keys).expect("an automaton of a few keys")
    }

    /// The literals of every output of `state`.
    fn outputs(automaton: &Automaton, state: u32) -> Vec<u32> {
        let mut literals = Vec::new();
        let mut at = automaton.output(state);
        while at != NONE {
            let output = automaton.outputs[at as usize];
            literals.push(output.literal);
            at = output.next;
        }
        literals
    }

    /// Verifies: REQ-PATTERN-1. Technique: boundary. Oracle: specification.
    #[test]
    fn thousands_of_keys_are_placed_each_reached_by_its_own_walk() {
        let mut seed = 0x2545_F491_4F6C_DD1D_u64;
        let keys: Vec<Vec<u8>> = (0..6_000)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                let length = 1 + (seed % 12) as usize;
                (0..length)
                    .map(|place| {
                        b"abcdefghijklmnopqrstuvwxyz0123456789/._-"
                            [((seed >> (place * 5)) % 40) as usize]
                    })
                    .collect()
            })
            .collect();
        let automaton = Automaton::new(&keys).expect("an automaton of the keys");
        for (index, key) in keys.iter().enumerate() {
            let mut state = ROOT;
            for &byte in key {
                state = automaton.next(state, byte);
            }
            let found = outputs(&automaton, state);
            assert!(
                found.contains(&u32::try_from(index).expect("an index")),
                "{key:?}"
            );
        }
        assert!(automaton.memory() > 0);
    }

    /// Verifies: REQ-PATTERN-1. Technique: partition. Oracle: specification.
    #[test]
    fn a_walk_reaches_each_key_and_its_suffixes_outputs() {
        let automaton = automaton(&[b"he", b"she", b"his", b"hers"]);
        let mut state = ROOT;
        for &byte in b"she" {
            state = automaton.next(state, byte);
        }
        assert_eq!(outputs(&automaton, state), [1, 0]);
        let mut state = ROOT;
        for &byte in b"ahishers" {
            state = automaton.next(state, byte);
        }
        assert_eq!(outputs(&automaton, state), [3]);
    }

    /// Verifies: REQ-PATTERN-1. Technique: partition. Oracle: specification.
    #[test]
    fn a_byte_no_key_begins_with_leaves_the_root_where_it_is() {
        let automaton = automaton(&[b"abc"]);
        assert_eq!(automaton.next(ROOT, b'x'), ROOT);
        let a = automaton.next(ROOT, b'a');
        assert_ne!(a, ROOT);
        assert_eq!(automaton.next(a, b'x'), ROOT);
        assert_eq!(automaton.next(a, b'a'), a);
    }

    /// Verifies: REQ-PATTERN-1. Technique: boundary. Oracle: invariant.
    #[test]
    fn every_child_lies_inside_the_arrays() {
        let keys: Vec<Vec<u8>> = (0..=255_u8)
            .map(|byte| vec![byte, byte.wrapping_add(1)])
            .collect();
        let automaton = Automaton::new(&keys).expect("an automaton");
        for slot in &automaton.slots {
            assert!(((slot.base | 0xFF) as usize) < automaton.slots.len());
        }
        assert!(automaton.memory() > 0);
    }
}
