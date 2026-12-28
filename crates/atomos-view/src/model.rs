// SPDX-License-Identifier: Apache-2.0

//! Models (frameworks §7 rule 1): plain Rust values the runtime owns beside
//! the window's state, each reached by a typed handle, so that a part that
//! changes on its own -- a listing a folder's monitor fills -- is read and
//! written apart from the rest.

use std::any::{Any, type_name};
use std::fmt;
use std::marker::PhantomData;
use std::sync::atomic::{AtomicU64, Ordering};

/// A handle to a model of type `T`, valid with the runtime that made it.
///
/// It is a number, so it is copied freely and kept in the state, and it is
/// not [`Send`]: no worker can hold it (frameworks §7 rule 4).
///
/// ```
/// use atomos_view::{Model, Runtime};
///
/// struct Files {
///     listing: Model<Vec<String>>,
/// }
///
/// let mut runtime = Runtime::new(|models| Files { listing: models.add(Vec::new()) });
/// runtime.handle(|files| {
///     let listing = files.listing;
///     files.write(listing).push(String::from("notes.txt"));
/// })?;
/// assert_eq!(runtime.read(runtime.state().listing).len(), 1);
/// # Ok::<(), atomos_view::Error>(())
/// ```
pub struct Model<T> {
    store: u64,
    index: usize,
    value: PhantomData<*const T>,
}

impl<T> Model<T> {
    /// Where the model is among its runtime's models.
    pub(crate) fn index(self) -> usize {
        self.index
    }
}

impl<T> Clone for Model<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for Model<T> {}

impl<T> PartialEq for Model<T> {
    fn eq(&self, other: &Self) -> bool {
        self.store == other.store && self.index == other.index
    }
}

impl<T> Eq for Model<T> {}

impl<T> fmt::Debug for Model<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "Model<{}>({})", type_name::<T>(), self.index)
    }
}

/// Where a read value comes from, as the runtime keeps its subscriptions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Source {
    /// The window's state.
    State,
    /// The model at this index.
    Model(usize),
}

/// Where a value a view read comes from: the window's state, or one of the
/// models beside it.
///
/// ```
/// use atomos_view::{Cause, Kind, Model, Node, Origin, Runtime, ViewContext, scope};
///
/// struct Label;
/// impl Kind for Label {
///     const WORD: &'static str = "label";
/// }
///
/// fn count(view: &mut ViewContext<'_, Model<u64>>) -> Node<Model<u64>> {
///     let model = *view.state();
///     let count = view.select_from(model, |count: &u64| *count);
///     view.node(Label).key(count)
/// }
///
/// let mut runtime = Runtime::new(|models| models.add(0_u64));
/// runtime.mount(scope((), count))?;
/// runtime.handle(|count| {
///     let model = **count;
///     *count.write(model) += 1;
/// })?;
/// let Cause::Selected { origin, .. } = runtime.flush()?.reruns[0].cause else {
///     panic!("the view ran for the value it selected");
/// };
/// assert_eq!(origin, Origin::Model { index: 0, type_path: "u64" });
/// assert_eq!(origin.to_string(), "model 0 (u64)");
/// # Ok::<(), atomos_view::Error>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Origin {
    /// The window's state, which the runtime was made with.
    State,
    /// A model, by its place among the runtime's models and the path of its
    /// type.
    Model {
        /// Its place, in the order the models were made.
        index: usize,
        /// The path of its type.
        type_path: &'static str,
    },
}

impl fmt::Display for Origin {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::State => formatter.write_str("the state"),
            Self::Model { index, type_path } => write!(formatter, "model {index} ({type_path})"),
        }
    }
}

/// One model as the runtime keeps it.
struct Slot {
    value: Box<dyn Any>,
    type_path: &'static str,
}

/// The identities runtimes have taken in this process: each new one takes
/// the next, so that a handle is never taken for another runtime's.
static IDENTITIES: AtomicU64 = AtomicU64::new(0);

/// The models of one runtime. They live as long as the runtime: a model is
/// emptied or filled again, never taken away, so that no handle outlives
/// its model.
///
/// ```
/// use atomos_view::{Model, Runtime};
///
/// struct Window {
///     listing: Model<Vec<String>>,
///     selected: Model<Option<usize>>,
/// }
///
/// let runtime = Runtime::new(|models| Window {
///     listing: models.add(Vec::new()),
///     selected: models.add(None),
/// });
/// assert_eq!(*runtime.read(runtime.state().selected), None);
/// ```
pub struct Models {
    identity: u64,
    slots: Vec<Slot>,
}

impl Models {
    /// No models, with an identity of their own.
    pub(crate) fn new() -> Self {
        Self {
            // Ordering: Relaxed -- a sequence that makes identities unique; the
            // read-modify-write alone yields distinct values, and no other data is published
            // through it.
            identity: IDENTITIES.fetch_add(1, Ordering::Relaxed),
            slots: Vec::new(),
        }
    }

    /// The runtime's identity, by which its handles -- of models and of
    /// nodes -- are known as its own: the next number of the process's one
    /// count ([`IDENTITIES`]), which no later runtime takes over as it could
    /// an address, and which no two runtimes of the process share.
    pub(crate) fn identity(&self) -> u64 {
        self.identity
    }

    /// Adds a model holding `value`, and gives its handle.
    ///
    /// ```
    /// use atomos_view::Runtime;
    ///
    /// let runtime = Runtime::new(|models| [models.add(1_u8), models.add(2_u8)]);
    /// let [first, second] = *runtime.state();
    /// assert_ne!(first, second);
    /// assert_eq!((*runtime.read(first), *runtime.read(second)), (1, 2));
    /// ```
    pub fn add<T: 'static>(&mut self, value: T) -> Model<T> {
        let index = self.slots.len();
        self.slots.push(Slot {
            value: Box::new(value),
            type_path: type_name::<T>(),
        });
        Model {
            store: self.identity(),
            index,
            value: PhantomData,
        }
    }

    /// The model `model` names.
    ///
    /// # Panics
    ///
    /// Where `model` is a handle another runtime made: each window's
    /// runtime has its own models, and a handle is used with the runtime
    /// that gave it.
    pub(crate) fn get<T: 'static>(&self, model: Model<T>) -> &T {
        let value = (model.store == self.identity())
            .then(|| self.slots.get(model.index))
            .flatten()
            .and_then(|slot| slot.value.downcast_ref::<T>());
        let Some(value) = value else {
            panic!("{}", Self::foreign(model));
        };
        value
    }

    /// The model `model` names, to be changed.
    ///
    /// # Panics
    ///
    /// Where `model` is a handle another runtime made, as [`Models::get`].
    pub(crate) fn get_mut<T: 'static>(&mut self, model: Model<T>) -> &mut T {
        let identity = self.identity();
        let value = (model.store == identity)
            .then(|| self.slots.get_mut(model.index))
            .flatten()
            .and_then(|slot| slot.value.downcast_mut::<T>());
        let Some(value) = value else {
            panic!("{}", Self::foreign(model));
        };
        value
    }

    /// Where a value read from `source` comes from, as a record says it.
    pub(crate) fn origin(&self, source: Source) -> Origin {
        match source {
            Source::State => Origin::State,
            Source::Model(index) => {
                let type_path = self
                    .slots
                    .get(index)
                    .map_or("another runtime's", |slot| slot.type_path);
                Origin::Model { index, type_path }
            }
        }
    }

    /// What a panic says of a handle another runtime made.
    fn foreign<T>(model: Model<T>) -> String {
        format!(
            "a model handle is used only with the runtime that made it: {model:?} came from another runtime, so each window's state keeps the handles its own runtime gave"
        )
    }
}

impl fmt::Debug for Models {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_list()
            .entries(self.slots.iter().map(|slot| slot.type_path))
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::{Models, Origin, Source};

    /// Verifies: R4.3. Technique: partition. Oracle: specification.
    #[test]
    fn a_model_is_read_and_changed_through_the_handle_its_runtime_gave() {
        let mut models = Models::new();
        let count = models.add(7_u32);
        let name = models.add(String::from("seven"));
        *models.get_mut(count) += 1;
        assert_eq!(
            (*models.get(count), models.get(name).as_str()),
            (8, "seven")
        );
        assert_eq!(
            models.origin(Source::Model(name.index())),
            Origin::Model {
                index: 1,
                type_path: "alloc::string::String"
            }
        );
        assert_eq!(
            models.origin(Source::Model(1)).to_string(),
            "model 1 (alloc::string::String)"
        );
        assert_eq!(models.origin(Source::State).to_string(), "the state");
        assert_eq!(format!("{models:?}"), r#"["u32", "alloc::string::String"]"#);
        assert_eq!(format!("{count:?}"), "Model<u32>(0)");
        assert_eq!(count, count.clone());
        assert_ne!(count.index(), name.index());
    }

    /// Verifies: R4.3. Technique: partition. Oracle: specification.
    #[test]
    #[should_panic(expected = "a model handle is used only with the runtime that made it")]
    fn a_handle_another_runtime_made_is_refused_where_it_is_read() {
        let mut first = Models::new();
        let second = Models::new();
        let count = first.add(7_u32);
        let _ = second.get(count);
    }

    /// Verifies: R4.3. Technique: state-transition. Oracle: specification.
    #[test]
    #[should_panic(expected = "a model handle is used only with the runtime that made it")]
    fn a_handle_of_a_dropped_runtime_is_refused_by_the_runtime_made_after_it() {
        let count = Models::new().add(7_u32);
        // Made where the dropped models were, with a model of the same
        // type at the same place: only the identity tells the two apart.
        let mut later = Models::new();
        later.add(8_u32);
        let _ = later.get(count);
    }

    /// Verifies: R4.3. Technique: partition. Oracle: specification.
    #[test]
    fn each_runtime_s_models_have_an_identity_of_their_own() {
        let identities: Vec<u64> = (0..64).map(|_| Models::new().identity()).collect();
        let mut distinct = identities.clone();
        distinct.sort_unstable();
        distinct.dedup();
        assert_eq!(distinct.len(), identities.len());
    }

    /// Verifies: R4.3. Technique: partition. Oracle: specification.
    #[test]
    #[should_panic(expected = "a model handle is used only with the runtime that made it")]
    fn a_handle_another_runtime_made_is_refused_where_it_is_changed() {
        let mut first = Models::new();
        let mut second = Models::new();
        let count = first.add(7_u32);
        assert_eq!(
            second.origin(Source::Model(count.index())),
            Origin::Model {
                index: 0,
                type_path: "another runtime's"
            }
        );
        *second.get_mut(count) = 1;
    }
}
