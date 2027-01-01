// SPDX-License-Identifier: Apache-2.0

//! Signals (frameworks §3 B, §7 rule 1): plain Rust values the runtime owns,
//! each reached by a `Copy` handle, whose reads the runtime records and
//! whose writes wake exactly the computations that read them.
//!
//! A signal is owned by the runtime -- the app's own, made with the window's
//! state or by a handler, living as long as the window -- or by the scope
//! that kept it ([`crate::ViewContext::keep`]), living exactly as long as
//! that scope's place in the tree and freed with it. A handle carries its
//! runtime's stamp and its place's generation, so a read or a write of a
//! freed signal, or of another runtime's, is a refusal with a stated error
//! ([`crate::Error::Freed`], [`crate::Error::ForeignSignal`]), never a panic
//! and never another signal's value.
//!
//! The values lie in places that never move once made: chunks of places,
//! each twice the size of the one before, appended as they fill. So a view,
//! which reads through a shared reference, can keep a new value while it
//! runs and read it at once, as it reads every other, with no `unsafe`.

use std::any::{Any, type_name};
use std::cell::{Cell, OnceCell, RefCell};
use std::collections::BTreeMap;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::marker::PhantomData;
use std::rc::Rc;

use crate::error::Error;
use crate::scope::ScopePath;

/// A runtime's identity, by which its handles of nodes and of handlers are
/// known as its own: an allocation of its own, held by the runtime and by
/// each handle and compared by its address. No two live runtimes share it,
/// and no later runtime takes it over while a handle holds it, since the
/// address stays taken as long as one does.
#[derive(Clone)]
pub(crate) struct Identity(Rc<()>);

impl Identity {
    /// An identity no other holds.
    pub(crate) fn new() -> Self {
        Self(Rc::new(()))
    }
}

impl PartialEq for Identity {
    fn eq(&self, other: &Self) -> bool {
        Rc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for Identity {}

impl Hash for Identity {
    fn hash<H: Hasher>(&self, state: &mut H) {
        Rc::as_ptr(&self.0).hash(state);
    }
}

impl fmt::Debug for Identity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "Identity({:p})", Rc::as_ptr(&self.0))
    }
}

/// The stamp a runtime puts on its signals' handles, which are `Copy` and
/// so hold no allocation: the address of one byte the runtime reserves for
/// the rest of the process, never freed, so that no other runtime of the
/// process -- living, or made after this one was dropped -- has it. A kept
/// handle of a dropped runtime so names none of a later runtime's signals.
/// The byte is the price of a window's runtime, paid once per window.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Stamp(usize);

impl Stamp {
    /// A stamp no other runtime of the process has, living or gone.
    fn reserved() -> Self {
        let byte: &'static u8 = Box::leak(Box::new(0));
        Self(std::ptr::from_ref(byte).addr())
    }
}

/// A handle to a signal holding a `T`, valid with the runtime that made it
/// while the signal lives.
///
/// It is `Copy`: it holds its runtime's stamp, its place and the place's
/// generation, and no allocation. It is not [`Send`]: no worker can hold it
/// (frameworks §7 rule 4). Two handles are equal when they name the same
/// signal.
///
/// ```
/// use atomos_view::{Runtime, Signal};
///
/// struct Files {
///     listing: Signal<Vec<String>>,
/// }
///
/// let mut runtime = Runtime::new(|signals| Files { listing: signals.add(Vec::new()) });
/// runtime.handle(|files| -> Result<(), atomos_view::Error> {
///     let listing = files.listing;
///     files.write(listing)?.push(String::from("notes.txt"));
///     Ok(())
/// })??;
/// assert_eq!(runtime.read(runtime.state().listing)?.len(), 1);
/// # Ok::<(), atomos_view::Error>(())
/// ```
pub struct Signal<T> {
    stamp: Stamp,
    index: u32,
    generation: u32,
    value: PhantomData<*const T>,
}

impl<T> Signal<T> {
    /// What the runtime records a read or a write of the signal as.
    pub(crate) fn source(self) -> Source {
        Source::Signal {
            index: self.index,
            generation: self.generation,
        }
    }

    /// The signal's place among its runtime's signals.
    pub(crate) fn index(self) -> u32 {
        self.index
    }

    /// What the runtime records a read or a write of the item of `number`
    /// in the collection this signal holds as.
    pub(crate) fn item_source(self, number: u64) -> Source {
        Source::Item {
            index: self.index,
            generation: self.generation,
            item: number,
        }
    }
}

impl<T> Clone for Signal<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for Signal<T> {}

impl<T> PartialEq for Signal<T> {
    fn eq(&self, other: &Self) -> bool {
        self.stamp == other.stamp
            && self.index == other.index
            && self.generation == other.generation
    }
}

impl<T> Eq for Signal<T> {}

impl<T> Hash for Signal<T> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        (self.stamp, self.index, self.generation).hash(state);
    }
}

impl<T> fmt::Debug for Signal<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "Signal<{}>({}.{})",
            type_name::<T>(),
            self.index,
            self.generation
        )
    }
}

/// What a read value comes from, as the runtime records a read and marks a
/// write: the window's state, a signal, or one item of a collection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Source {
    /// The window's state.
    State,
    /// The signal of this place and generation; a collection's order.
    Signal { index: u32, generation: u32 },
    /// The item of this number in the collection of this place and
    /// generation.
    Item {
        index: u32,
        generation: u32,
        item: u64,
    },
}

/// Where a value a computation read comes from: the window's state, a signal
/// beside it, or one item of a collection.
///
/// ```
/// use atomos_view::{Cause, Kind, NodeElement, Origin, Runtime, Signal, StateContext};
///
/// struct Label;
/// impl Kind for Label {
///     const WORD: &'static str = "label";
/// }
///
/// fn count(view: &mut StateContext<'_, Signal<u64>>) -> Result<NodeElement, atomos_view::Error> {
///     let signal = *view.state();
///     let count = view.select_from(signal, |count: &u64| *count)?;
///     Ok(NodeElement::new(Label).key(count))
/// }
///
/// let mut runtime = Runtime::new(|signals| signals.add(0_u64));
/// runtime.mount((), count)?;
/// runtime.handle(|count| -> Result<(), atomos_view::Error> {
///     let signal = **count;
///     *count.write(signal)? += 1;
///     Ok(())
/// })??;
/// let Cause::Selected { origin, .. } = runtime.flush()?.reruns[0].cause else {
///     panic!("the view ran for the value it selected");
/// };
/// assert_eq!(origin, Origin::Signal { index: 0, type_path: "u64" });
/// assert_eq!(origin.to_string(), "signal 0 (u64)");
/// # Ok::<(), atomos_view::Error>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Origin {
    /// The window's state, which the runtime was made with.
    State,
    /// A signal, by its place among the runtime's signals and the path of
    /// its type.
    Signal {
        /// Its place.
        index: usize,
        /// The path of its type.
        type_path: &'static str,
    },
    /// An item of a collection, by the collection's place, the item's
    /// number in it, and the path of the collection's type.
    Item {
        /// The collection's place.
        index: usize,
        /// The item's number, given once in its collection.
        item: u64,
        /// The path of the collection's type.
        type_path: &'static str,
    },
}

impl fmt::Display for Origin {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::State => formatter.write_str("the state"),
            Self::Signal { index, type_path } => write!(formatter, "signal {index} ({type_path})"),
            Self::Item {
                index,
                item,
                type_path,
            } => write!(formatter, "item {item} of signal {index} ({type_path})"),
        }
    }
}

/// Who owns a signal, and so when it is freed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Owner {
    /// The runtime: the app's signal, living as long as the window.
    Runtime,
    /// The scope of this place among the runtime's scopes, which kept it:
    /// freed with the scope.
    Scope(usize),
}

/// A signal's value as its place holds it.
struct Held {
    value: Box<dyn Any>,
    type_path: &'static str,
    owner: Owner,
}

/// One place of the arena.
struct Place {
    generation: Cell<u32>,
    held: OnceCell<Held>,
}

impl Place {
    /// An empty place, in its first generation.
    fn new() -> Self {
        Self {
            generation: Cell::new(0),
            held: OnceCell::new(),
        }
    }
}

/// How many places the first chunk holds; each next one holds twice the
/// places of the one before.
const FIRST: usize = 64;

/// A chunk of places, and the chunk after it once one is needed.
struct Chunk {
    places: Box<[Place]>,
    next: OnceCell<Box<Chunk>>,
}

impl Chunk {
    /// A chunk of `size` empty places.
    fn new(size: usize) -> Self {
        Self {
            places: (0..size).map(|_| Place::new()).collect(),
            next: OnceCell::new(),
        }
    }
}

/// The signals of one runtime: the app's own, which live as long as the
/// runtime, and those its scopes keep, freed with them.
///
/// ```
/// use atomos_view::{Runtime, Signal};
///
/// struct Window {
///     listing: Signal<Vec<String>>,
///     selected: Signal<Option<usize>>,
/// }
///
/// let runtime = Runtime::new(|signals| Window {
///     listing: signals.add(Vec::new()),
///     selected: signals.add(None),
/// });
/// assert_eq!(*runtime.read(runtime.state().selected)?, None);
/// # Ok::<(), atomos_view::Error>(())
/// ```
pub struct Signals {
    identity: Identity,
    stamp: Stamp,
    first: Chunk,
    /// How many places were ever made a signal's.
    made: Cell<u32>,
    /// The places freed, to be given again in a new generation.
    vacant: RefCell<Vec<u32>>,
    /// How many signals live.
    live: Cell<usize>,
    /// The restorable values of removed scopes, by the scope's path and
    /// the word each was declared under, until a scope shown at that path
    /// keeps it again.
    restorable: RefCell<Restorable>,
    /// How many restorable values were ever saved.
    saved: u64,
}

/// The restorable values of removed scopes, by the scope's path and the
/// word each was declared under, each with the count of values saved
/// before it.
type Restorable = BTreeMap<(ScopePath, &'static str), (u64, Box<dyn Any>)>;

/// How many restorable values of removed scopes a runtime keeps at most.
pub(crate) const RESTORABLE: usize = 1024;

impl Signals {
    /// No signals, with an identity of their own.
    pub(crate) fn new() -> Self {
        let identity = Identity::new();
        let stamp = Stamp::reserved();
        Self {
            identity,
            stamp,
            first: Chunk::new(FIRST),
            made: Cell::new(0),
            vacant: RefCell::new(Vec::new()),
            live: Cell::new(0),
            restorable: RefCell::new(BTreeMap::new()),
            saved: 0,
        }
    }

    /// The runtime's identity, which its handles of nodes and handlers
    /// hold.
    pub(crate) fn identity(&self) -> &Identity {
        &self.identity
    }

    /// The place of `index`, where one was made.
    fn place(&self, index: u32) -> Option<&Place> {
        let mut chunk = &self.first;
        let mut offset = usize::try_from(index).ok()?;
        while offset >= chunk.places.len() {
            offset -= chunk.places.len();
            chunk = chunk.next.get()?;
        }
        chunk.places.get(offset)
    }

    /// The place of `index`, to be changed, where one was made.
    fn place_mut(&mut self, index: u32) -> Option<&mut Place> {
        let mut chunk = &mut self.first;
        let mut offset = usize::try_from(index).ok()?;
        while offset >= chunk.places.len() {
            offset -= chunk.places.len();
            chunk = chunk.next.get_mut()?;
        }
        chunk.places.get_mut(offset)
    }

    /// The place of `index`, made with every chunk up to it where it was
    /// not yet made.
    fn reach(&self, index: u32) -> &Place {
        let mut chunk = &self.first;
        let mut offset = index as usize;
        while offset >= chunk.places.len() {
            offset -= chunk.places.len();
            let size = chunk.places.len() * 2;
            chunk = chunk.next.get_or_init(|| Box::new(Chunk::new(size)));
        }
        &chunk.places[offset]
    }

    /// A signal holding `value`, owned by `owner`, at a vacant place or a
    /// new one: made through a shared reference, so that a view keeps one
    /// while it reads the others.
    pub(crate) fn make<T: 'static>(&self, value: T, owner: Owner) -> Signal<T> {
        let index = self.vacant.borrow_mut().pop().unwrap_or_else(|| {
            let index = self.made.get();
            self.made.set(index + 1);
            index
        });
        let place = self.reach(index);
        // A vacant place is empty: its value was taken when it was freed.
        let _ = place.held.set(Held {
            value: Box::new(value),
            type_path: type_name::<T>(),
            owner,
        });
        self.live.set(self.live.get() + 1);
        Signal {
            stamp: self.stamp,
            index,
            generation: place.generation.get(),
            value: PhantomData,
        }
    }

    /// Adds a signal holding `value`, owned by the runtime: it lives as long
    /// as the window.
    ///
    /// ```
    /// use atomos_view::Runtime;
    ///
    /// let runtime = Runtime::new(|signals| [signals.add(1_u8), signals.add(2_u8)]);
    /// let [first, second] = *runtime.state();
    /// assert_ne!(first, second);
    /// assert_eq!((*runtime.read(first)?, *runtime.read(second)?), (1, 2));
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    pub fn add<T: 'static>(&mut self, value: T) -> Signal<T> {
        self.make(value, Owner::Runtime)
    }

    /// The held value of `signal`, while it lives.
    fn held<T>(&self, signal: Signal<T>) -> Result<&Held, Error> {
        self.refuse_foreign(signal)?;
        self.place(signal.index)
            .filter(|place| place.generation.get() == signal.generation)
            .and_then(|place| place.held.get())
            .ok_or_else(|| Self::freed(signal))
    }

    /// The value `signal` holds.
    pub(crate) fn get<T: 'static>(&self, signal: Signal<T>) -> Result<&T, Error> {
        self.held(signal)?
            .value
            .downcast_ref::<T>()
            .ok_or_else(|| Self::freed(signal))
    }

    /// The value `signal` holds, to be changed.
    pub(crate) fn get_mut<T: 'static>(&mut self, signal: Signal<T>) -> Result<&mut T, Error> {
        self.refuse_foreign(signal)?;
        self.place_mut(signal.index)
            .filter(|place| place.generation.get() == signal.generation)
            .and_then(|place| place.held.get_mut())
            .and_then(|held| held.value.downcast_mut::<T>())
            .ok_or_else(|| Self::freed(signal))
    }

    /// Refuses `signal` where another runtime made it.
    fn refuse_foreign<T>(&self, signal: Signal<T>) -> Result<(), Error> {
        if signal.stamp == self.stamp {
            Ok(())
        } else {
            Err(Error::ForeignSignal {
                value: type_name::<T>(),
            })
        }
    }

    /// The refusal of `signal`, freed.
    fn freed<T>(signal: Signal<T>) -> Error {
        Error::Freed {
            index: signal.index,
            generation: signal.generation,
            value: type_name::<T>(),
        }
    }

    /// Frees the signal at `index`, which its owner `owner` kept, and gives
    /// its value and the generation it had; nothing where it is no longer
    /// that owner's.
    pub(crate) fn free(&mut self, index: u32, owner: Owner) -> Option<(Box<dyn Any>, u32)> {
        let place = self.place_mut(index)?;
        if place.held.get().map(|held| held.owner) != Some(owner) {
            return None;
        }
        let held = place.held.take()?;
        let generation = place.generation.get();
        // A place whose generations are spent is given no more, so that no
        // handle of an earlier generation names a later signal.
        if let Some(next) = generation.checked_add(1) {
            place.generation.set(next);
            self.vacant.get_mut().push(index);
        }
        self.live.set(self.live.get() - 1);
        Some((held.value, generation))
    }

    /// Keeps `value`, a restorable value of the scope at `path`, under
    /// `word`, until a scope shown there keeps it again.
    ///
    /// At most [`RESTORABLE`] are kept: past it, the one kept longest is
    /// dropped, so that rows removed for good and never shown again hold
    /// no memory past the bound.
    pub(crate) fn save(&mut self, path: ScopePath, word: &'static str, value: Box<dyn Any>) {
        let saved = self.saved;
        self.saved += 1;
        let restorable = self.restorable.get_mut();
        restorable.insert((path, word), (saved, value));
        if restorable.len() > RESTORABLE
            && let Some(oldest) = restorable
                .iter()
                .min_by_key(|(_, (saved, _))| *saved)
                .map(|(place, _)| place.clone())
        {
            restorable.remove(&oldest);
        }
    }

    /// The restorable value kept under `word` for the scope at `path`,
    /// taken out, where there is one of `T`.
    pub(crate) fn restore<T: 'static>(&self, path: &ScopePath, word: &'static str) -> Option<T> {
        let (_, value) = self.restorable.borrow_mut().remove(&(path.clone(), word))?;
        value.downcast::<T>().ok().map(|value| *value)
    }

    /// How many signals live.
    pub(crate) fn live(&self) -> usize {
        self.live.get()
    }

    /// Where a value read from `source` comes from, as a record says it.
    pub(crate) fn origin(&self, source: Source) -> Origin {
        let type_path = |index: u32| {
            self.place(index)
                .and_then(|place| place.held.get())
                .map_or("a freed signal's", |held| held.type_path)
        };
        match source {
            Source::State => Origin::State,
            Source::Signal { index, .. } => Origin::Signal {
                index: index as usize,
                type_path: type_path(index),
            },
            Source::Item { index, item, .. } => Origin::Item {
                index: index as usize,
                item,
                type_path: type_path(index),
            },
        }
    }
}

impl fmt::Debug for Signals {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut list = formatter.debug_list();
        for index in 0..self.made.get() {
            if let Some(held) = self.place(index).and_then(|place| place.held.get()) {
                list.entry(&held.type_path);
            }
        }
        list.finish()
    }
}

#[cfg(test)]
mod tests {
    use std::marker::PhantomData;

    use super::{FIRST, Identity, Origin, Owner, RESTORABLE, Signal, Signals, Source};
    use crate::element::Key;
    use crate::error::Error;
    use crate::scope::{ScopePath, Step};

    /// Verifies: R4.3. Technique: partition. Oracle: specification.
    #[test]
    fn a_signal_is_read_and_changed_through_the_handle_its_runtime_gave() {
        let mut signals = Signals::new();
        let count = signals.add(7_u32);
        let name = signals.add(String::from("seven"));
        *signals.get_mut(count).unwrap_or(&mut 0) += 1;
        assert_eq!(
            (
                signals.get(count).ok(),
                signals.get(name).map(String::as_str)
            ),
            (Some(&8), Ok("seven"))
        );
        assert_eq!(
            signals.origin(name.source()),
            Origin::Signal {
                index: 1,
                type_path: "alloc::string::String"
            }
        );
        assert_eq!(
            signals.origin(name.source()).to_string(),
            "signal 1 (alloc::string::String)"
        );
        assert_eq!(signals.origin(Source::State).to_string(), "the state");
        let item = Source::Item {
            index: 0,
            generation: 0,
            item: 3,
        };
        assert_eq!(signals.origin(item).to_string(), "item 3 of signal 0 (u32)");
        assert_eq!(
            format!("{signals:?}"),
            r#"["u32", "alloc::string::String"]"#
        );
        assert_eq!(format!("{count:?}"), "Signal<u32>(0.0)");
        assert_eq!(count, count.clone());
        assert_ne!(count.source(), name.source());
        assert_eq!(signals.live(), 2);
    }

    /// Verifies: R4.3. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_freed_signal_is_refused_and_its_place_given_again_in_a_new_generation() {
        let mut signals = Signals::new();
        let kept = signals.make(1_u8, Owner::Scope(4));
        // Its owner alone frees it.
        assert!(signals.free(0, Owner::Runtime).is_none());
        assert!(signals.free(0, Owner::Scope(5)).is_none());
        let value = signals.free(0, Owner::Scope(4));
        assert_eq!(
            value.and_then(|(value, generation)| value
                .downcast::<u8>()
                .ok()
                .map(|value| (*value, generation))),
            Some((1, 0))
        );
        assert_eq!(
            (kept.source(), kept.item_source(3)),
            (
                Source::Signal {
                    index: 0,
                    generation: 0
                },
                Source::Item {
                    index: 0,
                    generation: 0,
                    item: 3
                }
            )
        );
        assert!(signals.free(0, Owner::Scope(4)).is_none());
        let freed = Error::Freed {
            index: 0,
            generation: 0,
            value: "u8",
        };
        assert_eq!(signals.get(kept), Err(freed.clone()));
        assert_eq!(signals.get_mut(kept).map(|value| *value), Err(freed));
        // A freed place is left out of the list of what the signals hold.
        assert_eq!(format!("{signals:?}"), "[]");
        assert_eq!(
            signals.origin(kept.source()).to_string(),
            "signal 0 (a freed signal's)"
        );
        // The same place, of the same type, is another signal.
        let again = signals.make(2_u8, Owner::Runtime);
        assert_ne!(again, kept);
        assert_eq!(format!("{again:?}"), "Signal<u8>(0.1)");
        assert!(signals.get(kept).is_err());
        assert_eq!(signals.get(again), Ok(&2));
        assert_eq!(signals.live(), 1);
        assert!(signals.free(99, Owner::Runtime).is_none());
        // A place in its last generation is given no more once freed.
        let last = signals.make(3_u8, Owner::Runtime);
        signals
            .place_mut(last.index)
            .expect("the place is made")
            .generation
            .set(u32::MAX);
        assert!(signals.free(last.index, Owner::Runtime).is_some());
        assert_ne!(signals.make(4_u8, Owner::Runtime).index, last.index);
        // A handle of another type at a live place and generation -- none
        // the runtime gives -- reads nothing.
        let forged: Signal<u16> = Signal {
            stamp: again.stamp,
            index: again.index,
            generation: again.generation,
            value: PhantomData,
        };
        assert!(matches!(
            signals.get(forged),
            Err(Error::Freed { value: "u16", .. })
        ));
        assert!(matches!(signals.get_mut(forged), Err(Error::Freed { .. })));
        // Handles hash as they compare.
        let handles: atomos_lookup::Members<Signal<u8>> =
            [kept, again, again].into_iter().collect();
        assert_eq!(handles.len(), 2);
    }

    /// Verifies: R4.3. Technique: partition. Oracle: specification.
    #[test]
    fn another_runtime_s_signal_is_refused_even_at_the_same_place_and_of_the_same_type() {
        let mut first = Signals::new();
        let mut second = Signals::new();
        let count = first.add(7_u32);
        second.add(8_u32);
        let foreign = Error::ForeignSignal { value: "u32" };
        assert_eq!(second.get(count), Err(foreign.clone()));
        assert_eq!(second.get_mut(count).map(|value| *value), Err(foreign));
        // A handle of a dropped runtime, with a runtime made after it.
        let dropped = Signals::new().add(7_u32);
        let mut later = Signals::new();
        later.add(8_u32);
        assert!(matches!(
            later.get(dropped),
            Err(Error::ForeignSignal { .. })
        ));
    }

    /// Verifies: R4.3. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_restorable_value_is_given_back_once_to_its_path_and_word_and_of_its_type() {
        let mut signals = Signals::new();
        let path = ScopePath::root();
        signals.save(path.clone(), "depth", Box::new(3_u64));
        signals.save(path.clone(), "open", Box::new(true));
        assert_eq!(signals.restore::<u64>(&path, "other"), None);
        assert_eq!(signals.restore::<u64>(&path, "depth"), Some(3));
        assert_eq!(signals.restore::<u64>(&path, "depth"), None);
        // Of another type: taken out, and not given.
        assert_eq!(signals.restore::<u64>(&path, "open"), None);
        assert_eq!(signals.restore::<bool>(&path, "open"), None);
        // Past the bound, the one kept longest goes.
        let row = |key: usize| path.child(Step::Key(Key::from(format!("{key}"))));
        for key in 0..=RESTORABLE {
            signals.save(row(key), "open", Box::new(key));
        }
        assert_eq!(signals.restore::<usize>(&row(0), "open"), None);
        assert_eq!(signals.restore::<usize>(&row(1), "open"), Some(1));
        assert_eq!(
            signals.restore::<usize>(&row(RESTORABLE), "open"),
            Some(RESTORABLE)
        );
    }

    /// Verifies: R4.3. Technique: boundary. Oracle: specification.
    #[test]
    fn places_past_the_first_chunk_are_made_in_chunks_that_never_move_what_they_hold() {
        let signals = Signals::new();
        let first = signals.make(0_usize, Owner::Runtime);
        // A reference taken before the chunks grow stays the value's.
        let held: &usize = signals.get(first).unwrap_or(&usize::MAX);
        let made: Vec<_> = (1..FIRST * 4)
            .map(|value| signals.make(value, Owner::Runtime))
            .collect();
        assert_eq!(*held, 0);
        for (value, signal) in made.iter().enumerate() {
            assert_eq!(signals.get(*signal), Ok(&(value + 1)));
        }
        assert_eq!(signals.live(), FIRST * 4);
        assert!(
            signals
                .place(u32::try_from(FIRST * 8).unwrap_or(u32::MAX))
                .is_none()
        );
    }

    /// Verifies: R4.3. Technique: partition. Oracle: specification.
    #[test]
    fn each_runtime_s_signals_have_an_identity_and_a_stamp_of_their_own() {
        let all: Vec<Signals> = (0..64).map(|_| Signals::new()).collect();
        for signals in &all {
            assert_eq!(
                all.iter()
                    .filter(|other| other.identity() == signals.identity()
                        || other.stamp == signals.stamp)
                    .count(),
                1
            );
        }
        let identity: Identity = all[0].identity().clone();
        let shown = format!("{identity:?}");
        assert!(shown.starts_with("Identity(0x"), "{shown}");
        let hashed = atomos_lookup::Members::<Identity>::from_iter(
            all.iter().map(|signals| signals.identity().clone()),
        );
        assert_eq!(hashed.len(), all.len());
    }
}
