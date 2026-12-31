// SPDX-License-Identifier: Apache-2.0

//! What a handler changes state through (frameworks §7 rule 3), and what an
//! effect reads it through once the views have run.
//!
//! A handler gets the state by `&mut`, through a context that marks what it
//! changes: the state when the handler takes it mutably, a model when it
//! writes the model. The runtime batches the marks of a turn's handlers and
//! works out in its one flush which scopes they reach.

use std::ops::{Deref, DerefMut};

use crate::model::{Model, Models, Source};
use crate::time::Schedule;

/// What the handlers of one turn changed.
#[derive(Debug, Default)]
pub(crate) struct Written {
    /// Whether the window's state was taken to be changed.
    pub(crate) state: bool,
    /// The models written, each once, in the order they were first written.
    pub(crate) models: Vec<usize>,
}

impl Written {
    /// Marks `source` changed.
    pub(crate) fn mark(&mut self, source: Source) {
        match source {
            Source::State => self.state = true,
            Source::Model(index) => {
                if !self.models.contains(&index) {
                    self.models.push(index);
                }
            }
        }
    }

    /// Each source changed, the state first.
    pub(crate) fn sources(&self) -> Vec<Source> {
        let state = self.state.then_some(Source::State);
        state
            .into_iter()
            .chain(self.models.iter().map(|index| Source::Model(*index)))
            .collect()
    }
}

/// Work a handler leaves for after the views have run.
pub(crate) type Effect<S> = Box<dyn FnOnce(&EffectContext<'_, S>)>;

/// What a handler changes state through. It dereferences to the window's
/// state: reading it marks nothing, taking it mutably marks the state
/// changed. A change through a shared reference -- a `Cell` in the state --
/// marks nothing either, so no scope runs for it: a release build shows
/// the views stale, and the debug check refuses it
/// ([`crate::Error::Written`]). State is changed by taking it mutably.
///
/// ```
/// use atomos_view::Runtime;
///
/// struct Calculator {
///     expression: String,
/// }
///
/// let mut runtime = Runtime::new(|_| Calculator { expression: String::new() });
/// runtime.handle(|calculator| calculator.expression.push('7'))?;
/// assert_eq!(runtime.state().expression, "7");
/// # Ok::<(), atomos_view::Error>(())
/// ```
pub struct WriteContext<'a, S: 'static> {
    state: &'a mut S,
    models: &'a mut Models,
    written: &'a mut Written,
    effects: &'a mut Vec<Effect<S>>,
    schedule: &'a mut Schedule<S>,
}

impl<'a, S: 'static> WriteContext<'a, S> {
    /// The context of a handler that changes `state` and `models`, marking
    /// into `written`, leaving effects in `effects` and asking time of
    /// `schedule`.
    pub(crate) fn new(
        state: &'a mut S,
        models: &'a mut Models,
        written: &'a mut Written,
        effects: &'a mut Vec<Effect<S>>,
        schedule: &'a mut Schedule<S>,
    ) -> Self {
        Self {
            state,
            models,
            written,
            effects,
            schedule,
        }
    }

    /// What the handler asks of time: timers, works and tasks, which the
    /// window's loop takes in after it.
    pub(crate) fn schedule(&mut self) -> &mut Schedule<S> {
        self.schedule
    }

    /// The model `model` names, unchanged and unmarked.
    ///
    /// # Panics
    ///
    /// Where `model` is a handle another runtime made.
    ///
    /// ```
    /// use atomos_view::Runtime;
    ///
    /// let mut runtime = Runtime::new(|models| models.add(vec![1_u32, 2, 3]));
    /// let sum = runtime.handle(|numbers| {
    ///     let model = (**numbers).clone();
    ///     numbers.read(&model).iter().sum::<u32>()
    /// })?;
    /// assert_eq!(sum, 6);
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    #[must_use]
    pub fn read<T: 'static>(&self, model: &Model<T>) -> &T {
        self.models.get(model)
    }

    /// The model `model` names, to be changed: it is marked changed.
    ///
    /// # Panics
    ///
    /// Where `model` is a handle another runtime made.
    ///
    /// ```
    /// use atomos_view::Runtime;
    ///
    /// let mut runtime = Runtime::new(|models| models.add(0_u32));
    /// runtime.handle(|count| {
    ///     let model = (**count).clone();
    ///     *count.write(&model) += 1;
    /// })?;
    /// assert_eq!(*runtime.read(runtime.state()), 1);
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    pub fn write<T: 'static>(&mut self, model: &Model<T>) -> &mut T {
        let value = self.models.get_mut(model);
        self.written.mark(Source::Model(model.index()));
        value
    }

    /// A new model holding `value`, and its handle, which the handler keeps
    /// in the state.
    ///
    /// ```
    /// use atomos_view::{Model, Runtime};
    ///
    /// let mut runtime = Runtime::new(|_| Vec::<Model<String>>::new());
    /// runtime.handle(|tabs| {
    ///     let tab = tabs.add(String::from("notes.txt"));
    ///     tabs.push(tab);
    /// })?;
    /// assert_eq!(runtime.read(&runtime.state()[0]), "notes.txt");
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    pub fn add<T: 'static>(&mut self, value: T) -> Model<T> {
        self.models.add(value)
    }

    /// Leaves `effect` to run once this turn's views have run, with the
    /// state as they showed it: a one-off act that needs what the views
    /// made, such as the focus moved to a node just shown. An effect reads
    /// and changes nothing, so that a turn ends.
    ///
    /// ```
    /// use std::sync::mpsc;
    ///
    /// use atomos_view::Runtime;
    ///
    /// let (sender, received) = mpsc::channel();
    /// let mut runtime = Runtime::new(|_| String::new());
    /// runtime.handle(|title| {
    ///     title.push_str("Notes");
    ///     title.effect(move |effect| sender.send(effect.state().clone()).unwrap_or_default());
    /// })?;
    /// // Nothing runs before the flush.
    /// assert!(received.try_recv().is_err());
    /// runtime.flush()?;
    /// assert_eq!(received.try_recv().ok(), Some(String::from("Notes")));
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    pub fn effect(&mut self, effect: impl FnOnce(&EffectContext<'_, S>) + 'static) {
        self.effects.push(Box::new(effect));
    }
}

impl<S: 'static> std::fmt::Debug for WriteContext<'_, S> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WriteContext")
            .field("models", &*self.models)
            .field("written", &*self.written)
            .field("effects", &self.effects.len())
            .field("schedule", &*self.schedule)
            .finish_non_exhaustive()
    }
}

impl<S: 'static> Deref for WriteContext<'_, S> {
    type Target = S;

    fn deref(&self) -> &S {
        self.state
    }
}

impl<S: 'static> DerefMut for WriteContext<'_, S> {
    fn deref_mut(&mut self) -> &mut S {
        self.written.mark(Source::State);
        self.state
    }
}

/// What an effect reads: the state and the models as the turn's views
/// showed them.
///
/// ```
/// use std::sync::mpsc;
///
/// use atomos_view::{EffectContext, Runtime};
///
/// let (sender, received) = mpsc::channel();
/// let mut runtime = Runtime::new(|_| 7_u32);
/// runtime.handle(|number| {
///     // A handler leaves the effect; the effect reads, after the views.
///     number.effect(move |effect: &EffectContext<'_, u32>| {
///         sender.send(*effect.state()).unwrap_or_default();
///     });
/// })?;
/// runtime.flush()?;
/// assert_eq!(received.try_recv().ok(), Some(7));
/// # Ok::<(), atomos_view::Error>(())
/// ```
#[derive(Debug)]
pub struct EffectContext<'a, S: 'static> {
    state: &'a S,
    models: &'a Models,
}

impl<'a, S: 'static> EffectContext<'a, S> {
    /// The context of the effects that run after the views over `state`
    /// and `models`.
    pub(crate) fn new(state: &'a S, models: &'a Models) -> Self {
        Self { state, models }
    }

    /// The window's state.
    ///
    /// ```
    /// use std::sync::mpsc;
    ///
    /// use atomos_view::Runtime;
    ///
    /// let (sender, received) = mpsc::channel();
    /// let mut runtime = Runtime::new(|_| 7_u32);
    /// runtime.handle(|number| {
    ///     **number += 1;
    ///     number.effect(move |effect| sender.send(*effect.state()).unwrap_or_default());
    /// })?;
    /// runtime.flush()?;
    /// assert_eq!(received.try_recv().ok(), Some(8));
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    #[must_use]
    pub fn state(&self) -> &'a S {
        self.state
    }

    /// The model `model` names.
    ///
    /// # Panics
    ///
    /// Where `model` is a handle another runtime made.
    ///
    /// ```
    /// use std::sync::mpsc;
    ///
    /// use atomos_view::Runtime;
    ///
    /// let (sender, received) = mpsc::channel();
    /// let mut runtime = Runtime::new(|models| models.add(String::from("notes.txt")));
    /// runtime.handle(|name| {
    ///     let model = (**name).clone();
    ///     name.effect(move |effect| sender.send(effect.read(&model).clone()).unwrap_or_default());
    /// })?;
    /// runtime.flush()?;
    /// assert_eq!(received.try_recv().ok(), Some(String::from("notes.txt")));
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    #[must_use]
    pub fn read<T: 'static>(&self, model: &Model<T>) -> &'a T {
        self.models.get(model)
    }
}

#[cfg(test)]
mod tests {
    use super::{EffectContext, WriteContext, Written};
    use crate::model::{Models, Source};

    /// Verifies: R4.3. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_handler_marks_what_it_takes_mutably_and_nothing_it_only_reads() {
        let mut state = 7_u32;
        let mut models = Models::new();
        let name = models.add(String::from("seven"));
        let count = models.add(1_u8);
        let mut written = Written::default();
        let mut effects = Vec::new();
        let mut schedule = crate::time::Schedule::default();
        let mut context = WriteContext::new(
            &mut state,
            &mut models,
            &mut written,
            &mut effects,
            &mut schedule,
        );
        assert_eq!((*context, context.read(&name).as_str()), (7, "seven"));
        context.write(&count);
        context.write(&count);
        let added = context.add(2_u16);
        *context += 1;
        context.effect(|effect: &EffectContext<'_, u32>| assert_eq!(*effect.state(), 8));
        assert_eq!(
            format!("{context:?}"),
            concat!(
                "WriteContext { models: [\"alloc::string::String\", \"u8\", \"u16\"], ",
                "written: Written { state: true, models: [1] }, effects: 1, ",
                "schedule: Schedule { requests: 0 }, .. }"
            )
        );
        assert_eq!(written.sources(), [Source::State, Source::Model(1)]);
        assert_eq!(effects.len(), 1);
        let effect_context = EffectContext::new(&state, &models);
        assert_eq!(*effect_context.read(&added), 2);
        for effect in effects {
            effect(&effect_context);
        }
    }

    /// Verifies: R4.3. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_handle_of_another_runtime_marks_nothing_where_it_is_refused() {
        let mut state = 7_u32;
        let mut models = Models::new();
        models.add(1_u8);
        let foreign = Models::new().add(2_u8);
        let mut written = Written::default();
        let mut effects = Vec::new();
        let mut schedule = crate::time::Schedule::default();
        let mut context = WriteContext::new(
            &mut state,
            &mut models,
            &mut written,
            &mut effects,
            &mut schedule,
        );
        let refused = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            *context.write(&foreign) = 3;
        }));
        assert!(refused.is_err());
        // This runtime's own model at the same place is not marked: no
        // scope that reads it runs for the refused write.
        assert_eq!(written.sources(), Vec::<Source>::new());
    }

    /// Verifies: R4.3. Technique: partition. Oracle: specification.
    #[test]
    fn a_turn_without_writes_marks_nothing() {
        let mut state = 7_u32;
        let mut models = Models::new();
        let mut written = Written::default();
        let mut effects = Vec::new();
        let mut schedule = crate::time::Schedule::default();
        let context = WriteContext::new(
            &mut state,
            &mut models,
            &mut written,
            &mut effects,
            &mut schedule,
        );
        assert_eq!(*context, 7);
        assert_eq!(written.sources(), Vec::<Source>::new());
    }
}
