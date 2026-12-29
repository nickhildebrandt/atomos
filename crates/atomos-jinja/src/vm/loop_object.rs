// SPDX-License-Identifier: Apache-2.0
//
// From MiniJinja 2.24.0's `vm::loop_object` by Armin Ronacher, under the Apache
// License 2.0 (ATTRIBUTION.md); changed for atomos: its length always known,
// and the items beside the current one kept only when asked for.

//! A `{% for %}` loop as it runs: the iterator the machine takes items from,
//! and the `loop` object the body sees -- its index, its length, the items
//! around the one it is at, and `loop.cycle` and `loop.changed`.

use std::fmt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use crate::error::{Error, ErrorKind};
use crate::macros::some;
use crate::value::lock;
use crate::value::{Object, ObjectRepr, Value, ValueIter};
use crate::vm::state::State;

/// A loop as the machine runs it: the iterator, whether its body names
/// `loop`, where a recursive call returns to, and the `loop` object.
pub(crate) struct LoopState {
    pub(crate) with_loop_var: bool,

    // if we're popping the frame, do we want to jump somewhere?  The
    // first item is the target jump instruction, the second argument
    // tells us if we need to end capturing.
    pub(crate) current_recursion_jump: Option<(u32, bool)>,
    pub(crate) object: Arc<Loop>,
    // On the state rather than the loop object, which `loop` hands out: the
    // state is the render's alone, so the iterator needs no lock.
    iter: ValueIter,
    /// Whether an item was taken: until then the body has not run, and
    /// `loop` -- at its first item's index already -- is nowhere to be seen.
    started: bool,
}

impl LoopState {
    /// A loop over `iter`, which holds `len` items.
    pub(crate) fn new(
        iter: ValueIter,
        len: usize,
        depth: usize,
        with_loop_var: bool,
        adjacent: bool,
        recurse_jump_target: Option<u32>,
        current_recursion_jump: Option<(u32, bool)>,
    ) -> LoopState {
        LoopState {
            with_loop_var,
            current_recursion_jump,
            object: Arc::new(Loop {
                index: AtomicUsize::new(0),
                len,
                depth,
                recurse_jump_target,
                last_changed_value: Mutex::default(),
                adjacent: adjacent.then(Box::default),
            }),
            iter,
            started: false,
        }
    }

    /// Whether the loop has had no item: where `{% else %}` is rendered.
    pub(crate) fn did_not_iterate(&self) -> bool {
        !self.started
    }

    /// The next item, and the items around it kept where the body asks for
    /// `loop.previtem` or `loop.nextitem`. Past the last item the loop stays
    /// at it, as Jinja2's does: `loop` kept after the loop says so.
    pub(crate) fn next(&mut self) -> Option<Value> {
        // The items around this one, for `loop.previtem` and `loop.nextitem`
        // -- kept only where the body may ask for them, which most loops do
        // not: a look ahead, two copies and a lock each turn otherwise.
        let item = match self.object.adjacent {
            None => self.iter.next(),
            Some(ref adjacent) => {
                let mut adjacent = lock(adjacent);
                // What the last turn looked ahead for is this turn's item.
                let item = if adjacent.looked_ahead {
                    adjacent.next.take()
                } else {
                    self.iter.next()
                };
                if item.is_some() {
                    adjacent.next = self.iter.next();
                    adjacent.looked_ahead = true;
                    adjacent.previous = adjacent.current.take();
                    adjacent.current.clone_from(&item);
                }
                item
            }
        };
        // The first item is at the index the loop starts at.
        if item.is_some() {
            if self.started {
                // Ordering: Relaxed -- the index is a counter whose own value is all that is read;
                // the adjacent items are published by their mutex, not by the index.
                self.object.index.fetch_add(1, Ordering::Relaxed);
            } else {
                self.started = true;
            }
        }
        item
    }
}

/// What `loop` is inside a loop's body: its index, its length, its depth,
/// what `loop.changed` saw last, and the items around the one it is at.
pub(crate) struct Loop {
    pub(crate) len: usize,
    /// The index, from nought, of the item the loop is at: of its first
    /// before it takes one, which the body never sees.
    pub(crate) index: AtomicUsize,
    pub(crate) depth: usize,
    pub(crate) last_changed_value: Mutex<Option<Vec<Value>>>,
    pub(crate) recurse_jump_target: Option<u32>,
    /// Kept only where the body may ask for them: boxed, so that every
    /// other loop is that much smaller to make.
    adjacent: Option<Box<Mutex<Adjacent>>>,
}

/// The items around the one a loop is at: what `loop.previtem` and
/// `loop.nextitem` are.
#[derive(Default)]
struct Adjacent {
    previous: Option<Value>,
    current: Option<Value>,
    /// The item after the current one, none at the end: the iterator's look
    /// ahead, here rather than on the loop's state so that a loop that does
    /// not look ahead is smaller to make.
    next: Option<Value>,
    /// Whether `next` was looked ahead for, which before the first turn it
    /// was not.
    looked_ahead: bool,
}

impl fmt::Debug for Loop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Loop")
            .field("len", &self.len)
            .field("index", &self.index)
            .field("depth", &self.depth)
            .finish_non_exhaustive()
    }
}

/// `loop`: what a loop is at, by name. Like Jinja2's, it is not a list,
/// and its length is the loop's.
impl Object for Loop {
    fn repr(self: &Arc<Self>) -> ObjectRepr {
        ObjectRepr::Plain
    }

    fn enumerator_len(self: &Arc<Self>) -> Option<usize> {
        Some(self.len)
    }

    // Jinja2's loop is called to recurse, so Python calls it callable.
    fn is_callable(self: &Arc<Self>) -> bool {
        true
    }

    fn call(self: &Arc<Self>, _state: &State, _args: &[Value]) -> Result<Value, Error> {
        // this could happen if a filter or some other code where to get hold
        // on the loop and try to call it.  The template execution itself will
        // not end up here as the CallFunction opcode has a special code path
        // for loop recursion.
        Err(Error::new(
            ErrorKind::InvalidOperation,
            "loop recursion cannot be called this way",
        ))
    }

    fn call_method(
        self: &Arc<Self>,
        _state: &State,
        name: &str,
        args: &[Value],
    ) -> Result<Value, Error> {
        if args.last().is_some_and(Value::is_kwargs) {
            return Err(Error::new(
                ErrorKind::TooManyArguments,
                format!("loop.{name}() takes no keyword arguments"),
            ));
        }
        if name == "changed" {
            let mut last_changed_value = lock(&self.last_changed_value);
            let value = args.to_owned();
            let changed = last_changed_value.as_ref() != Some(&value);
            if changed {
                *last_changed_value = Some(value);
                Ok(Value::from(true))
            } else {
                Ok(Value::from(false))
            }
        } else if name == "cycle" {
            // Nothing to cycle through is refused, as Jinja2 refuses it --
            // and a division by nought it is not.
            let Some(count) = std::num::NonZeroUsize::new(args.len()) else {
                return Err(Error::new(
                    ErrorKind::InvalidOperation,
                    "no items for cycling given",
                ));
            };
            // Ordering: Relaxed -- only the index's own value is read; no other data is
            // published through it.
            let index = self.index.load(Ordering::Relaxed);
            Ok(args.get(index % count).cloned().unwrap_or(Value::UNDEFINED))
        } else {
            Err(Error::from(ErrorKind::UnknownMethod))
        }
    }

    fn get_value(self: &Arc<Self>, key: &Value) -> Option<Value> {
        self.get_value_by_str(some!(key.as_str()))
    }

    fn get_value_by_str(self: &Arc<Self>, key: &str) -> Option<Value> {
        // Ordering: Relaxed -- only the index's own value is read; the adjacent items read below
        // are behind their own mutex, not published through the index.
        let index = self.index.load(Ordering::Relaxed) as u64;
        if key == "index" {
            return Some(Value::from(index + 1));
        }

        let len = self.len as u64;
        match key {
            "index0" => Some(Value::from(index)),
            "length" => Some(Value::from(len)),
            "revindex" => Some(Value::from(len.saturating_sub(index))),
            "revindex0" => Some(Value::from(len.saturating_sub(index).saturating_sub(1))),
            "first" => Some(Value::from(index == 0)),
            "last" => Some(Value::from(index + 1 == len)),
            // A loop that keeps no items around is one whose body cannot
            // ask for them.
            "previtem" => Some(self.adjacent.as_ref().map_or(Value::UNDEFINED, |adjacent| {
                lock(adjacent).previous.clone().unwrap_or(Value::UNDEFINED)
            })),
            "nextitem" => Some(self.adjacent.as_ref().map_or(Value::UNDEFINED, |adjacent| {
                lock(adjacent).next.clone().unwrap_or(Value::UNDEFINED)
            })),
            "depth" => Some(Value::from(self.depth + 1)),
            "depth0" => Some(Value::from(self.depth)),
            _ => None,
        }
    }

    fn render(self: &Arc<Self>, f: &mut fmt::Formatter<'_>) -> Result<(), fmt::Error> {
        // As Jinja2 shows its loop: the index from one, and the length.
        // Ordering: Relaxed -- only the index's own value is shown; nothing is published through
        // it.
        let index = self.index.load(Ordering::Relaxed) + 1;
        write!(f, "<LoopContext {index}/{}>", self.len)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::LoopState;
    use crate::value::{Object, Value};

    /// A loop's state says where it is in its debug form, and stays at its
    /// last item once the items run out: what `loop` says kept past the
    /// loop, as Jinja2's does -- not a turn further than the items went.
    ///
    /// Technique: state-transition (not started, at each item, past the
    /// last). Oracle: specification.
    #[test]
    fn a_loop_stays_at_its_last_item_once_its_items_run_out() {
        let items = Value::from(vec![Value::from("a"), Value::from("b")])
            .try_iter()
            .expect("a list goes through its items");
        let mut state = LoopState::new(items, 2, 0, true, true, None, None);
        let object = Arc::clone(&state.object);
        let attribute = |name: &str| object.get_value_by_str(name).map(|value| value.to_string());
        assert!(state.did_not_iterate());
        assert_eq!(
            format!("{object:?}"),
            "Loop { len: 2, index: 0, depth: 0, .. }"
        );
        assert_eq!(state.next(), Some(Value::from("a")));
        assert!(!state.did_not_iterate());
        assert_eq!(attribute("index").as_deref(), Some("1"));
        assert_eq!(state.next(), Some(Value::from("b")));
        assert_eq!(state.next(), None);
        assert_eq!(state.next(), None);
        assert_eq!(
            format!("{object:?}"),
            "Loop { len: 2, index: 1, depth: 0, .. }"
        );
        assert_eq!(attribute("index").as_deref(), Some("2"));
        assert_eq!(attribute("last").as_deref(), Some("True"));
        assert_eq!(attribute("previtem").as_deref(), Some("a"));
        assert!(
            object
                .get_value_by_str("nextitem")
                .is_some_and(|next| next.is_undefined())
        );
        assert!(!state.did_not_iterate());
    }

    /// A loop over nothing takes no item: its `else` is rendered.
    ///
    /// Technique: boundary (no item). Oracle: specification.
    #[test]
    fn a_loop_over_nothing_did_not_iterate() {
        let items = Value::from(Vec::<Value>::new())
            .try_iter()
            .expect("a list goes through its items");
        let mut state = LoopState::new(items, 0, 0, false, false, None, None);
        assert_eq!(state.next(), None);
        assert!(state.did_not_iterate());
    }
}
