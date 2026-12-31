// SPDX-License-Identifier: Apache-2.0

//! The one element type (frameworks §7 rule 8): what a view function
//! returns, for every component alike. An element is a node -- a kind, its
//! properties, its handlers and its children -- or a scope; its children are
//! elements again, so that a screen's type never grows with the screen.
//!
//! Kinds, properties and events are typed: each is a type of its own that
//! implements [`Kind`], [`Property`] or [`Event`], and an element names it by
//! that type, never by a string. A property's value is checked against the
//! property's type where the element is built.

use std::any::{Any, TypeId};
use std::borrow::Cow;
use std::fmt;

use atomos_terminal_text::Foreign;

use crate::change::Phase;
use crate::scope::Scoped;
use crate::write::WriteContext;

/// A kind of retained node: a component the library lays out and draws.
///
/// ```
/// use atomos_view::Kind;
///
/// /// A line of text.
/// struct Label;
///
/// impl Kind for Label {
///     const WORD: &'static str = "label";
/// }
/// ```
pub trait Kind: 'static {
    /// The word the kind is written with in a change, a record or an error.
    const WORD: &'static str;
}

/// A property a node of some kind has, of one type of value, and the phase
/// a change of it invalidates (frameworks §7 rule 9).
///
/// ```
/// use atomos_view::{Phase, Property};
///
/// /// What a label says.
/// struct Text;
///
/// impl Property for Text {
///     type Value = String;
///     const WORD: &'static str = "text";
///     const PHASE: Phase = Phase::Layout;
/// }
/// ```
pub trait Property: 'static {
    /// The type of its values.
    type Value: Into<Value>;
    /// The word the property is written with in a change or a record.
    const WORD: &'static str;
    /// What a change of its value invalidates.
    const PHASE: Phase;
}

/// Something a person or the system does to a node, which a handler
/// answers, with what it carries.
///
/// ```
/// use atomos_view::Event;
///
/// /// A button pressed.
/// struct Activate;
///
/// impl Event for Activate {
///     type Payload = ();
///     const WORD: &'static str = "activate";
/// }
/// ```
pub trait Event: 'static {
    /// What the event carries to its handler.
    type Payload: 'static;
    /// The word the event is written with in a record.
    const WORD: &'static str;
}

/// A [`Kind`], its type forgotten, as a change and a record carry it.
///
/// ```
/// use atomos_view::{Kind, KindId};
///
/// struct Label;
/// impl Kind for Label {
///     const WORD: &'static str = "label";
/// }
/// struct Button;
/// impl Kind for Button {
///     const WORD: &'static str = "label";
/// }
///
/// // Known by its type, never by its word.
/// assert_ne!(KindId::of::<Label>(), KindId::of::<Button>());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct KindId {
    type_id: TypeId,
    word: &'static str,
}

impl KindId {
    /// The kind `K` is.
    ///
    /// ```
    /// use atomos_view::{Kind, KindId};
    ///
    /// struct Label;
    /// impl Kind for Label {
    ///     const WORD: &'static str = "label";
    /// }
    ///
    /// assert_eq!(KindId::of::<Label>(), KindId::of::<Label>());
    /// ```
    #[must_use]
    pub fn of<K: Kind>() -> Self {
        Self {
            type_id: TypeId::of::<K>(),
            word: K::WORD,
        }
    }

    /// The word the kind is written with.
    ///
    /// ```
    /// use atomos_view::{Kind, KindId};
    ///
    /// struct Label;
    /// impl Kind for Label {
    ///     const WORD: &'static str = "label";
    /// }
    ///
    /// assert_eq!(KindId::of::<Label>().word(), "label");
    /// ```
    #[must_use]
    pub fn word(self) -> &'static str {
        self.word
    }
}

/// A [`Property`], its type forgotten, with the phase it invalidates.
///
/// ```
/// use atomos_view::{Phase, Property, PropertyId};
///
/// struct Colour;
/// impl Property for Colour {
///     type Value = i64;
///     const WORD: &'static str = "colour";
///     const PHASE: Phase = Phase::Paint;
/// }
///
/// let colour = PropertyId::of::<Colour>();
/// assert_eq!((colour.word(), colour.phase()), ("colour", Phase::Paint));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PropertyId {
    type_id: TypeId,
    word: &'static str,
    phase: Phase,
}

impl PropertyId {
    /// The property `P` is.
    ///
    /// ```
    /// use atomos_view::{Phase, Property, PropertyId};
    ///
    /// struct Colour;
    /// impl Property for Colour {
    ///     type Value = i64;
    ///     const WORD: &'static str = "colour";
    ///     const PHASE: Phase = Phase::Paint;
    /// }
    ///
    /// assert_eq!(PropertyId::of::<Colour>(), PropertyId::of::<Colour>());
    /// ```
    #[must_use]
    pub fn of<P: Property>() -> Self {
        Self {
            type_id: TypeId::of::<P>(),
            word: P::WORD,
            phase: P::PHASE,
        }
    }

    /// The word the property is written with.
    ///
    /// ```
    /// use atomos_view::{Phase, Property, PropertyId};
    ///
    /// struct Colour;
    /// impl Property for Colour {
    ///     type Value = i64;
    ///     const WORD: &'static str = "colour";
    ///     const PHASE: Phase = Phase::Paint;
    /// }
    ///
    /// assert_eq!(PropertyId::of::<Colour>().word(), "colour");
    /// ```
    #[must_use]
    pub fn word(self) -> &'static str {
        self.word
    }

    /// What a change of the property invalidates.
    ///
    /// ```
    /// use atomos_view::{Phase, Property, PropertyId};
    ///
    /// struct Text;
    /// impl Property for Text {
    ///     type Value = String;
    ///     const WORD: &'static str = "text";
    ///     const PHASE: Phase = Phase::Layout;
    /// }
    ///
    /// assert_eq!(PropertyId::of::<Text>().phase(), Phase::Layout);
    /// ```
    #[must_use]
    pub fn phase(self) -> Phase {
        self.phase
    }
}

/// An [`Event`], its type forgotten.
///
/// ```
/// use atomos_view::{Event, EventId};
///
/// struct Activate;
/// impl Event for Activate {
///     type Payload = ();
///     const WORD: &'static str = "activate";
/// }
///
/// assert_eq!(EventId::of::<Activate>().word(), "activate");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EventId {
    type_id: TypeId,
    word: &'static str,
}

impl EventId {
    /// The event `E` is.
    ///
    /// ```
    /// use atomos_view::{Event, EventId};
    ///
    /// struct Activate;
    /// impl Event for Activate {
    ///     type Payload = ();
    ///     const WORD: &'static str = "activate";
    /// }
    ///
    /// assert_eq!(EventId::of::<Activate>(), EventId::of::<Activate>());
    /// ```
    #[must_use]
    pub fn of<E: Event>() -> Self {
        Self {
            type_id: TypeId::of::<E>(),
            word: E::WORD,
        }
    }

    /// The word the event is written with.
    ///
    /// ```
    /// use atomos_view::{Event, EventId};
    ///
    /// struct Typed;
    /// impl Event for Typed {
    ///     type Payload = String;
    ///     const WORD: &'static str = "typed";
    /// }
    ///
    /// assert_eq!(EventId::of::<Typed>().word(), "typed");
    /// ```
    #[must_use]
    pub fn word(self) -> &'static str {
        self.word
    }
}

/// A property's value as the retained tree receives it: one of a closed set
/// of types, so that a value is held without an allocation of its own but
/// for a text built at run time.
///
/// Two numbers are equal when their bits are: a value set again to the same
/// `NaN` is no change, and `0.0` and `-0.0`, which draw differently, are two.
///
/// ```
/// use atomos_view::Value;
///
/// assert_eq!(Value::from(f64::NAN), Value::from(f64::NAN));
/// assert_ne!(Value::from(0.0), Value::from(-0.0));
/// assert_eq!(Value::from("seven"), Value::from(String::from("seven")));
/// ```
#[derive(Debug, Clone)]
pub enum Value {
    /// Yes or no: enabled, active, shown.
    Bool(bool),
    /// A whole number, or a component's variant by its number.
    Integer(i64),
    /// A number with a fraction: a fill level, an opacity.
    Number(f64),
    /// A text: a label's words, an icon's name.
    Text(Cow<'static, str>),
}

impl PartialEq for Value {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Bool(left), Self::Bool(right)) => left == right,
            (Self::Integer(left), Self::Integer(right)) => left == right,
            (Self::Number(left), Self::Number(right)) => left.to_bits() == right.to_bits(),
            (Self::Text(left), Self::Text(right)) => left == right,
            _ => false,
        }
    }
}

impl Eq for Value {}

impl From<bool> for Value {
    fn from(value: bool) -> Self {
        Self::Bool(value)
    }
}

impl From<i64> for Value {
    fn from(value: i64) -> Self {
        Self::Integer(value)
    }
}

impl From<f64> for Value {
    fn from(value: f64) -> Self {
        Self::Number(value)
    }
}

impl From<&'static str> for Value {
    fn from(value: &'static str) -> Self {
        Self::Text(Cow::Borrowed(value))
    }
}

impl From<String> for Value {
    fn from(value: String) -> Self {
        Self::Text(Cow::Owned(value))
    }
}

impl From<Cow<'static, str>> for Value {
    fn from(value: Cow<'static, str>) -> Self {
        Self::Text(value)
    }
}

/// What tells a child apart from its siblings across the runs of a view
/// (frameworks §7 rule 7): the entry of a model it shows, by the entry's own
/// identity, so that the child keeps its node when the list around it
/// changes.
///
/// ```
/// use atomos_view::Key;
///
/// assert_eq!(Key::from(7_u32), Key::from(7_u64));
/// // A text is said quoted, so that a key of spaces or none shows.
/// assert_eq!(Key::from("notes.txt").to_string(), "\"notes.txt\"");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Key {
    /// A number: an entry's index in its model's own table, a row's id.
    Number(u64),
    /// A text: a file's name, a setting's key.
    Text(Cow<'static, str>),
}

impl From<u64> for Key {
    fn from(key: u64) -> Self {
        Self::Number(key)
    }
}

impl From<u32> for Key {
    fn from(key: u32) -> Self {
        Self::Number(u64::from(key))
    }
}

impl From<&'static str> for Key {
    fn from(key: &'static str) -> Self {
        Self::Text(Cow::Borrowed(key))
    }
}

impl From<String> for Key {
    fn from(key: String) -> Self {
        Self::Text(Cow::Owned(key))
    }
}

impl fmt::Display for Key {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Number(number) => write!(formatter, "{number}"),
            Self::Text(text) => formatter.write_str(&Foreign::from(text.as_ref()).quoted()),
        }
    }
}

/// A handler an element holds for one event, its payload's type forgotten.
pub(crate) trait Handling<S: 'static> {
    /// Runs the handler with `payload` where it is its event's payload, and
    /// says whether it ran.
    fn call(&self, context: &mut WriteContext<'_, S>, payload: &dyn Any) -> bool;
}

/// A handler of the event whose payload is `P`.
struct Typed<F, P> {
    handler: F,
    payload: std::marker::PhantomData<fn(&P)>,
}

impl<S: 'static, P: 'static, F: Fn(&mut WriteContext<'_, S>, &P)> Handling<S> for Typed<F, P> {
    fn call(&self, context: &mut WriteContext<'_, S>, payload: &dyn Any) -> bool {
        payload.downcast_ref::<P>().is_some_and(|payload| {
            (self.handler)(context, payload);
            true
        })
    }
}

/// A handler of an element, by the event it answers.
pub(crate) struct Handler<S: 'static> {
    /// The event.
    pub(crate) event: EventId,
    /// What answers it.
    pub(crate) handling: Box<dyn Handling<S>>,
}

impl<S: 'static> Handler<S> {
    /// `handler`, answering the event `E`.
    pub(crate) fn new<E: Event>(
        handler: impl Fn(&mut WriteContext<'_, S>, &E::Payload) + 'static,
    ) -> Self {
        Self {
            event: EventId::of::<E>(),
            handling: Box::new(Typed {
                handler,
                payload: std::marker::PhantomData::<fn(&E::Payload)>,
            }),
        }
    }
}

/// A node element as it is built: its kind, its properties, its handlers
/// and its children. It becomes an [`Element`] wherever one is asked for.
///
/// A node is made in one way: by its view's context,
/// [`crate::ViewContext::node`], so that its state's type is known to every
/// handler given to it. A builder of a part of a view takes the context:
///
/// ```
/// use atomos_view::{Kind, Node, Phase, Property, Runtime, ViewContext, scope};
///
/// struct Row;
/// impl Kind for Row {
///     const WORD: &'static str = "row";
/// }
/// struct Label;
/// impl Kind for Label {
///     const WORD: &'static str = "label";
/// }
/// struct Text;
/// impl Property for Text {
///     type Value = String;
///     const WORD: &'static str = "text";
///     const PHASE: Phase = Phase::Layout;
/// }
///
/// /// A row of a label for each word: a part, built through the context.
/// fn words(view: &ViewContext<'_, Vec<String>>, words: &[String]) -> Node<Vec<String>> {
///     words
///         .iter()
///         .fold(view.node(Row), |row, word| row.child(view.node(Label).set(Text, word.clone())))
/// }
///
/// fn sentence(view: &mut ViewContext<'_, Vec<String>>) -> Node<Vec<String>> {
///     let said = view.select(|words: &Vec<String>| words.clone());
///     words(view, &said)
/// }
///
/// let mut runtime = Runtime::new(|_| vec![String::from("seven"), String::from("eight")]);
/// runtime.mount(scope((), sentence))?;
/// assert_eq!(runtime.nodes(), 3);
/// # Ok::<(), atomos_view::Error>(())
/// ```
///
/// There is no other way: the constructor is this crate's own, so a node
/// made without a view's context is refused where the library is used
/// (E0624, a private function). The same line compiles in this crate's own
/// test, so the refusal is the constructor's privacy and nothing else:
///
/// ```compile_fail
/// use atomos_view::{Kind, Node};
///
/// struct Label;
/// impl Kind for Label {
///     const WORD: &'static str = "label";
/// }
///
/// let node: Node<()> = Node::new(Label);
/// ```
pub struct Node<S: 'static> {
    key: Option<Key>,
    kind: KindId,
    properties: Vec<(PropertyId, Value)>,
    handlers: Vec<Handler<S>>,
    children: Vec<Element<S>>,
}

impl<S: 'static> Node<S> {
    /// A node of `kind`, without properties, handlers or children: what
    /// [`crate::ViewContext::node`] gives, the one way a node is made.
    pub(crate) fn new<K: Kind>(_kind: K) -> Self {
        Self {
            key: None,
            kind: KindId::of::<K>(),
            properties: Vec::new(),
            handlers: Vec::new(),
            children: Vec::new(),
        }
    }

    /// The node with `property` set to `value`, in place of a value set
    /// before.
    ///
    /// ```
    /// use atomos_view::{Change, Kind, Node, Phase, Property, Runtime, ViewContext, scope};
    ///
    /// struct Label;
    /// impl Kind for Label {
    ///     const WORD: &'static str = "label";
    /// }
    /// struct Text;
    /// impl Property for Text {
    ///     type Value = &'static str;
    ///     const WORD: &'static str = "text";
    ///     const PHASE: Phase = Phase::Layout;
    /// }
    ///
    /// fn set_twice(view: &mut ViewContext<'_, ()>) -> Node<()> {
    ///     view.node(Label).set(Text, "Six").set(Text, "Seven")
    /// }
    ///
    /// let mut runtime = Runtime::new(|_| ());
    /// let shown = runtime.mount(scope((), set_twice))?;
    /// // One value set: the one given last.
    /// assert!(matches!(
    ///     shown.changes.as_slice(),
    ///     [Change::Create { .. }, Change::Set { value, .. }, Change::Root { .. }] if *value == "Seven".into()
    /// ));
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    #[must_use]
    pub fn set<P: Property>(mut self, _property: P, value: impl Into<P::Value>) -> Self {
        let property = PropertyId::of::<P>();
        let value: Value = Into::<P::Value>::into(value).into();
        match self.properties.iter_mut().find(|(set, _)| *set == property) {
            Some(entry) => entry.1 = value,
            None => self.properties.push((property, value)),
        }
        self
    }

    /// The node with `handler` answering `event`, in place of a handler of
    /// it given before. The handler gets the runtime's write context, the
    /// only way to change state (frameworks §7 rule 3).
    ///
    /// ```
    /// use atomos_view::{Change, Event, Kind, Node, Runtime, ViewContext, scope};
    ///
    /// struct Button;
    /// impl Kind for Button {
    ///     const WORD: &'static str = "button";
    /// }
    /// struct Activate;
    /// impl Event for Activate {
    ///     type Payload = ();
    ///     const WORD: &'static str = "activate";
    /// }
    ///
    /// fn button(view: &mut ViewContext<'_, u32>) -> Node<u32> {
    ///     view.node(Button).on(Activate, |clicks, ()| **clicks += 1)
    /// }
    ///
    /// let mut runtime = Runtime::new(|_| 0_u32);
    /// let Some(Change::Root { node }) = runtime.mount(scope((), button))?.changes.last().cloned() else {
    ///     panic!("the first flush shows the root last");
    /// };
    /// runtime.dispatch(&node, Activate, &())?;
    /// assert_eq!(*runtime.state(), 1);
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    #[must_use]
    pub fn on<E: Event>(
        mut self,
        _event: E,
        handler: impl Fn(&mut WriteContext<'_, S>, &E::Payload) + 'static,
    ) -> Self {
        let handler = Handler::new::<E>(handler);
        match self
            .handlers
            .iter_mut()
            .find(|held| held.event == handler.event)
        {
            Some(held) => *held = handler,
            None => self.handlers.push(handler),
        }
        self
    }

    /// The node with `child` after its other children, told apart from its
    /// siblings by its place among those without a key: a part of the
    /// view's fixed shape. A list's entries are given by
    /// [`Node::keyed`], which takes each entry's key.
    ///
    /// ```
    /// use atomos_view::{Kind, Node, Runtime, ViewContext, scope};
    ///
    /// struct Column;
    /// impl Kind for Column {
    ///     const WORD: &'static str = "column";
    /// }
    /// struct Label;
    /// impl Kind for Label {
    ///     const WORD: &'static str = "label";
    /// }
    ///
    /// fn two(view: &mut ViewContext<'_, ()>) -> Node<()> {
    ///     view.node(Column).child(view.node(Label)).child(view.node(Label))
    /// }
    ///
    /// let mut runtime = Runtime::new(|_| ());
    /// runtime.mount(scope((), two))?;
    /// assert_eq!(runtime.nodes(), 3);
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    #[must_use]
    pub fn child(mut self, child: impl Into<Element<S>>) -> Self {
        self.children.push(child.into());
        self
    }

    /// The node with `children` after its other children, each told apart
    /// from its siblings by its key, whatever its place (frameworks §7 rule
    /// 7): a list's entries, which keep their nodes as the list changes.
    ///
    /// ```
    /// use atomos_view::{Change, Kind, Node, Runtime, ViewContext, scope};
    ///
    /// struct Column;
    /// impl Kind for Column {
    ///     const WORD: &'static str = "column";
    /// }
    /// struct Label;
    /// impl Kind for Label {
    ///     const WORD: &'static str = "label";
    /// }
    ///
    /// fn list(view: &mut ViewContext<'_, Vec<&'static str>>) -> Node<Vec<&'static str>> {
    ///     let names = view.select(|names: &Vec<&'static str>| names.clone());
    ///     view.node(Column).keyed(names.into_iter().map(|name| (name, view.node(Label))))
    /// }
    ///
    /// let mut runtime = Runtime::new(|_| vec!["ada", "grace", "hedy"]);
    /// runtime.mount(scope((), list))?;
    /// // The last entry first: one move, every node kept.
    /// runtime.handle(|names| names.rotate_right(1))?;
    /// let flushed = runtime.flush()?;
    /// assert!(matches!(flushed.changes.as_slice(), [Change::Move { .. }]));
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    #[must_use]
    pub fn keyed<K: Into<Key>, C: Into<Element<S>>>(
        mut self,
        children: impl IntoIterator<Item = (K, C)>,
    ) -> Self {
        self.children.extend(
            children
                .into_iter()
                .map(|(key, child)| child.into().key(key)),
        );
        self
    }

    /// The node told apart from its siblings, and from the node shown in
    /// its place before, by `key`: a node whose key changed is made new,
    /// with nothing of the one before kept.
    ///
    /// ```
    /// use atomos_view::{Change, Kind, Node, Runtime, ViewContext, scope};
    ///
    /// struct Editor;
    /// impl Kind for Editor {
    ///     const WORD: &'static str = "editor";
    /// }
    ///
    /// fn editor(view: &mut ViewContext<'_, String>) -> Node<String> {
    ///     let file = view.select(|file: &String| file.clone());
    ///     view.node(Editor).key(file)
    /// }
    ///
    /// let mut runtime = Runtime::new(|_| String::from("notes.txt"));
    /// runtime.mount(scope((), editor))?;
    /// // Another file: a new editor, not the old one changed.
    /// runtime.handle(|file| **file = String::from("todo.txt"))?;
    /// let flushed = runtime.flush()?;
    /// assert!(matches!(
    ///     flushed.changes.as_slice(),
    ///     [Change::Create { .. }, Change::Root { .. }, Change::Remove { .. }]
    /// ));
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    #[must_use]
    pub fn key(mut self, key: impl Into<Key>) -> Self {
        self.key = Some(key.into());
        self
    }
}

impl<S: 'static> fmt::Debug for Node<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Node")
            .field("key", &self.key)
            .field("kind", &self.kind.word)
            .field("properties", &self.properties)
            .field(
                "handlers",
                &self
                    .handlers
                    .iter()
                    .map(|held| held.event.word)
                    .collect::<Vec<_>>(),
            )
            .field("children", &self.children)
            .finish()
    }
}

/// What an element is.
pub(crate) enum Body<S: 'static> {
    /// A node of the retained tree.
    Node(NodeBody<S>),
    /// A scope: a view function and its props, whose output stands in its
    /// place.
    Scope(Box<dyn Scoped<S>>),
}

/// A node element's parts, as the runtime takes them apart.
pub(crate) struct NodeBody<S: 'static> {
    /// What the node is.
    pub(crate) kind: KindId,
    /// Its properties, each once.
    pub(crate) properties: Vec<(PropertyId, Value)>,
    /// Its handlers, each event once.
    pub(crate) handlers: Vec<Handler<S>>,
    /// Its children.
    pub(crate) children: Vec<Element<S>>,
}

/// What a view function returns and a node holds as its children: a node or
/// a scope, one concrete type for every component (frameworks §7 rule 8).
///
/// Two elements are equal when they show the same: the same key, kind,
/// properties, events handled and children, or the same view function with
/// equal props. A handler is compared by the event it answers, never by
/// what it does, which no program can compare.
///
/// ```
/// use atomos_view::{Element, Kind, Node, ViewContext, scope};
///
/// struct Label;
/// impl Kind for Label {
///     const WORD: &'static str = "label";
/// }
///
/// fn numbered(view: &mut ViewContext<'_, (), u64>) -> Node<()> {
///     view.node(Label).key(*view.props())
/// }
///
/// // A node and a scope are elements alike, and children of one node.
/// fn column(view: &mut ViewContext<'_, ()>) -> Node<()> {
///     let children: [Element<()>; 2] = [view.node(Label).into(), scope(7_u64, numbered)];
///     assert_ne!(children[0], children[1]);
///     children.into_iter().fold(view.node(Label), |node, child| node.child(child))
/// }
/// # let mut runtime = atomos_view::Runtime::new(|_| ());
/// # runtime.mount(scope((), column))?;
/// # Ok::<(), atomos_view::Error>(())
/// ```
pub struct Element<S: 'static> {
    key: Option<Key>,
    body: Body<S>,
}

impl<S: 'static> Element<S> {
    /// A scope's element, made by [`crate::scope`].
    pub(crate) fn scope(scoped: Box<dyn Scoped<S>>) -> Self {
        Self {
            key: None,
            body: Body::Scope(scoped),
        }
    }

    /// The element told apart from its siblings, and from the element shown
    /// in its place before, by `key`: [`Node::key`] for an element already
    /// made, such as a scope's.
    ///
    /// ```
    /// use atomos_view::{Element, Kind, Node, Runtime, ViewContext, scope};
    ///
    /// struct Label;
    /// impl Kind for Label {
    ///     const WORD: &'static str = "label";
    /// }
    ///
    /// fn file(view: &mut ViewContext<'_, ()>) -> Node<()> {
    ///     view.node(Label)
    /// }
    ///
    /// let mut runtime = Runtime::new(|_| ());
    /// runtime.mount(scope((), file).key("notes.txt"))?;
    /// // Another key: the scope is shown anew and runs as it is mounted.
    /// let flushed = runtime.mount(scope((), file).key("todo.txt"))?;
    /// assert_eq!(flushed.reruns[0].cause, atomos_view::Cause::Mounted);
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    #[must_use]
    pub fn key(mut self, key: impl Into<Key>) -> Self {
        self.key = Some(key.into());
        self
    }

    /// The element's key, if it has one.
    pub(crate) fn key_of(&self) -> Option<&Key> {
        self.key.as_ref()
    }

    /// The element `key` and `body` make.
    pub(crate) fn from_parts(key: Option<Key>, body: Body<S>) -> Self {
        Self { key, body }
    }

    /// The element taken apart into its key and what it is.
    pub(crate) fn into_parts(self) -> (Option<Key>, Body<S>) {
        (self.key, self.body)
    }

    /// What the element is.
    pub(crate) fn body(&self) -> &Body<S> {
        &self.body
    }
}

impl<S: 'static> From<Node<S>> for Element<S> {
    fn from(node: Node<S>) -> Self {
        Self {
            key: node.key,
            body: Body::Node(NodeBody {
                kind: node.kind,
                properties: node.properties,
                handlers: node.handlers,
                children: node.children,
            }),
        }
    }
}

impl<S: 'static> PartialEq for Element<S> {
    fn eq(&self, other: &Self) -> bool {
        self.key == other.key
            && match (&self.body, &other.body) {
                (Body::Node(left), Body::Node(right)) => {
                    left.kind == right.kind
                        && left.properties == right.properties
                        && left
                            .handlers
                            .iter()
                            .map(|held| held.event)
                            .eq(right.handlers.iter().map(|held| held.event))
                        && left.children == right.children
                }
                (Body::Scope(left), Body::Scope(right)) => {
                    left.same_view(right.as_ref()) && left.props_equal(right.as_ref())
                }
                _ => false,
            }
    }
}

impl<S: 'static> fmt::Debug for Element<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.body {
            Body::Node(node) => formatter
                .debug_struct("Element")
                .field("key", &self.key)
                .field("kind", &node.kind.word)
                .field("properties", &node.properties)
                .field(
                    "handlers",
                    &node
                        .handlers
                        .iter()
                        .map(|held| held.event.word)
                        .collect::<Vec<_>>(),
                )
                .field("children", &node.children)
                .finish(),
            Body::Scope(scoped) => formatter
                .debug_struct("Element")
                .field("key", &self.key)
                .field("scope", &scoped.view())
                .finish(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use super::{
        Element, Event, EventId, Handler, Key, Kind, KindId, Node, Property, PropertyId, Value,
    };
    use crate::change::Phase;
    use crate::write::WriteContext;

    struct Label;
    impl Kind for Label {
        const WORD: &'static str = "label";
    }

    /// Verifies: R4.3. Technique: partition. Oracle: specification.
    #[test]
    fn a_node_made_without_a_context_is_refused_outside_this_crate_alone() {
        // The line the documentation's refused example ends in, compiled
        // here, where the constructor is the crate's own.
        let node: Node<()> = Node::new(Label);
        assert_eq!(node.kind, KindId::of::<Label>());
        assert!(include_str!("element.rs").contains(concat!(
            "/// let node: Node<()> = Node::new(Label);\n",
            "/// ```\n",
            "pub struct Node<S: 'static> {"
        )));
    }

    struct Button;
    impl Kind for Button {
        const WORD: &'static str = "button";
    }
    struct Text;
    impl Property for Text {
        type Value = &'static str;
        const WORD: &'static str = "text";
        const PHASE: Phase = Phase::Layout;
    }
    struct Opacity;
    impl Property for Opacity {
        type Value = f64;
        const WORD: &'static str = "opacity";
        const PHASE: Phase = Phase::Paint;
    }
    struct Activate;
    impl Event for Activate {
        type Payload = ();
        const WORD: &'static str = "activate";
    }

    /// Verifies: R4.3. Technique: partition. Oracle: specification.
    #[test]
    fn a_kind_a_property_and_an_event_are_named_by_their_types_and_said_by_their_words() {
        assert_eq!(KindId::of::<Label>(), KindId::of::<Label>());
        assert_ne!(KindId::of::<Label>(), KindId::of::<Button>());
        assert_eq!(KindId::of::<Button>().word(), "button");
        let text = PropertyId::of::<Text>();
        assert_eq!((text.word(), text.phase()), ("text", Phase::Layout));
        assert_eq!(EventId::of::<Activate>().word(), "activate");
    }

    /// Verifies: R4.3. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_value_is_equal_to_another_only_of_its_own_type_and_a_number_by_its_bits() {
        assert_eq!(Value::from(true), Value::Bool(true));
        assert_eq!(Value::from(7_i64), Value::Integer(7));
        assert_eq!(Value::from(f64::NAN), Value::Number(f64::NAN));
        assert_ne!(Value::from(0.0), Value::from(-0.0));
        assert_eq!(Value::from("seven"), Value::from(String::from("seven")));
        assert_eq!(
            Value::from(Cow::Borrowed("seven")),
            Value::Text(Cow::Borrowed("seven"))
        );
        assert_ne!(Value::Integer(1), Value::Bool(true));
    }

    /// Verifies: R4.3. Technique: partition. Oracle: specification.
    #[test]
    fn a_key_is_said_as_its_number_or_its_quoted_text() {
        assert_eq!(Key::from(7_u64).to_string(), "7");
        assert_eq!(Key::from(7_u32), Key::Number(7));
        assert_eq!(
            Key::from("a b").to_string(),
            Key::from(String::from("a b")).to_string()
        );
        assert_eq!(Key::from("seven").to_string(), "\"seven\"");
    }

    /// Verifies: R4.3. Technique: partition. Oracle: specification.
    #[test]
    fn a_property_set_again_replaces_its_value_and_a_handler_given_again_its_handler() {
        let node: Node<()> = Node::new(Label)
            .set(Text, "one")
            .set(Opacity, 0.5)
            .set(Text, "two");
        let element: Element<()> = node
            .on(Activate, |_, ()| ())
            .on(Activate, |_, ()| ())
            .into();
        let expected: Element<()> = Node::new(Label)
            .set(Text, "two")
            .set(Opacity, 0.5)
            .on(Activate, |_, ()| ())
            .into();
        assert_eq!(element, expected);
        let without_handler: Element<()> =
            Node::new(Label).set(Text, "two").set(Opacity, 0.5).into();
        assert_ne!(element, without_handler);
    }

    /// Verifies: R4.3. Technique: partition. Oracle: specification.
    #[test]
    fn an_element_differs_by_its_key_its_kind_its_properties_or_its_children() {
        let base = || Node::<()>::new(Label).set(Text, "one");
        let plain: Element<()> = base().into();
        assert_ne!(plain, base().key(1_u64).into());
        assert_ne!(plain, Node::new(Button).set(Text, "one").into());
        assert_ne!(plain, base().set(Text, "two").into());
        assert_ne!(plain, base().child(Node::new(Label)).into());
        let keyed: Element<()> = Node::new(Label).keyed([(1_u64, Node::new(Label))]).into();
        let keyed_again: Element<()> = Node::new(Label)
            .child(Element::from(Node::new(Label)).key(1_u64))
            .into();
        assert_eq!(keyed, keyed_again);
        assert_ne!(keyed, Node::new(Label).child(Node::new(Label)).into());
        // A node is never a scope, nor a scope a node.
        let scoped = crate::scope::scope((), labelled);
        assert_ne!(plain, scoped);
        assert_ne!(scoped, plain);
    }

    /// A scope's view: a plain label.
    fn labelled(view: &mut crate::view::ViewContext<'_, ()>) -> Node<()> {
        view.node(Label)
    }

    /// Verifies: R4.3. Technique: partition. Oracle: specification.
    #[test]
    fn a_node_and_its_element_are_said_with_their_key_kind_properties_events_and_children() {
        let node: Node<()> = Node::new(Label)
            .key(1_u64)
            .set(Text, "one")
            .on(Activate, |_, ()| ())
            .child(Node::new(Button));
        let said = concat!(
            "{ key: Some(Number(1)), kind: \"label\", properties: [(PropertyId { type_id: TypeId(_), ",
            "word: \"text\", phase: Layout }, Text(\"one\"))], handlers: [\"activate\"], children: ",
            "[Element { key: None, kind: \"button\", properties: [], handlers: [], children: [] }] }"
        );
        let unhashed = |text: String| {
            let start = text.find("TypeId(").map_or(0, |at| at + "TypeId(".len());
            let end = text[start..]
                .find(')')
                .map_or(start, |length| start + length);
            format!("{}_{}", &text[..start], &text[end..])
        };
        assert_eq!(unhashed(format!("{node:?}")), format!("Node {said}"));
        let element = Element::from(node);
        assert_eq!(unhashed(format!("{element:?}")), format!("Element {said}"));
    }

    /// Verifies: R4.3. Technique: partition. Oracle: specification.
    #[test]
    fn a_handler_runs_only_with_its_own_event_s_payload() {
        let handler: Handler<u32> = Handler::new::<Activate>(|count, ()| **count += 1);
        let mut state = 0_u32;
        let mut models = crate::model::Models::new();
        let mut written = crate::write::Written::default();
        let mut effects = Vec::new();
        let mut schedule = crate::time::Schedule::default();
        let mut context = WriteContext::new(
            &mut state,
            &mut models,
            &mut written,
            &mut effects,
            &mut schedule,
        );
        assert!(handler.handling.call(&mut context, &()));
        assert!(!handler.handling.call(&mut context, &"another payload"));
        assert_eq!((*context, handler.event), (1, EventId::of::<Activate>()));
    }
}
