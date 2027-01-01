// SPDX-License-Identifier: Apache-2.0

//! The one element type (frameworks §7 rule 8): what a view function
//! returns, for every component and every app alike. An element is a node --
//! a kind, its properties, its handlers and its children -- or a scope; its
//! children are elements again, so that a screen's type never grows with the
//! screen. It names no app's state: its handlers are typed by their events'
//! payloads alone ([`Handler`]).
//!
//! Kinds, properties and events are typed: each is a type of its own that
//! implements [`Kind`], [`Property`] or [`Event`], and an element names it by
//! that type, never by a string. A property's value is checked against the
//! property's type where the element is built.

use std::any::TypeId;
use std::borrow::Cow;
use std::fmt;

use atomos_terminal_text::Foreign;

use crate::change::Phase;
use crate::handler::{Erased, Handler};
use crate::scope::Scope;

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
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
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

/// A handler a node holds, by the event it answers.
pub(crate) struct Held {
    /// The event.
    pub(crate) event: EventId,
    /// What answers it, its payload's type forgotten.
    pub(crate) handler: Erased,
}

/// A node element as it is built: its kind, its properties, its handlers
/// and its children. It becomes an [`Element`] wherever one is asked for.
///
/// A node is one type for every app: it names no state, and its handlers
/// are typed by what their events carry alone ([`Handler`]). So a
/// component -- a function that builds a part of a view -- is an ordinary
/// function, compiled once wherever it is written, and tested without an
/// app:
///
/// ```
/// use atomos_view::{Kind, Node, Phase, Property, Runtime, StateContext};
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
/// /// A row of a label for each word: a component, knowing no app.
/// fn words(words: &[String]) -> Node {
///     words
///         .iter()
///         .fold(Node::new(Row), |row, word| row.child(Node::new(Label).set(Text, word.clone())))
/// }
///
/// fn sentence(view: &mut StateContext<'_, Vec<String>>) -> Node {
///     let said = view.select(|words: &Vec<String>| words.clone());
///     words(&said)
/// }
///
/// let mut runtime = Runtime::new(|_| vec![String::from("seven"), String::from("eight")]);
/// runtime.mount((), sentence)?;
/// assert_eq!(runtime.nodes(), 3);
/// # Ok::<(), atomos_view::Error>(())
/// ```
///
/// A component that names the app's state type, as one did when a node
/// carried it, is refused: a node and an element have no state type to
/// name (E0107, a type given an argument it does not take).
///
/// ```compile_fail
/// use atomos_view::{Kind, Node};
///
/// struct Label;
/// impl Kind for Label {
///     const WORD: &'static str = "label";
/// }
/// struct Counter;
///
/// fn label() -> Node<Counter> {
///     Node::new(Label)
/// }
/// ```
///
/// Its twin, the same component naming no state, is accepted, so the
/// refusal above is the state type's and nothing else's:
///
/// ```
/// use atomos_view::{Kind, Node};
///
/// struct Label;
/// impl Kind for Label {
///     const WORD: &'static str = "label";
/// }
/// struct Counter;
///
/// fn label() -> Node {
///     Node::new(Label)
/// }
/// ```
pub struct Node {
    key: Option<Key>,
    kind: KindId,
    properties: Vec<(PropertyId, Value)>,
    handlers: Vec<Held>,
    children: Vec<Element>,
}

impl Node {
    /// A node of `kind`, without properties, handlers or children.
    ///
    /// ```
    /// use atomos_view::{Element, Kind, Node};
    ///
    /// struct Label;
    /// impl Kind for Label {
    ///     const WORD: &'static str = "label";
    /// }
    ///
    /// let label: Element = Node::new(Label).into();
    /// assert_eq!(label, Node::new(Label).into());
    /// ```
    #[must_use]
    pub fn new<K: Kind>(_kind: K) -> Self {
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
    /// use atomos_view::{Change, Kind, Node, Phase, Property, Runtime, StateContext};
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
    /// fn set_twice(_: &mut StateContext<'_, ()>) -> Node {
    ///     Node::new(Label).set(Text, "Six").set(Text, "Seven")
    /// }
    ///
    /// let mut runtime = Runtime::new(|_| ());
    /// let shown = runtime.mount((), set_twice)?;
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
    /// it given before. The handler is typed by what the event carries
    /// alone; the app's view made it from a closure over its state
    /// ([`crate::StateContext::handler`]), which gets the runtime's write
    /// context, the only way to change state (frameworks §7 rule 3).
    ///
    /// ```
    /// use atomos_view::{Change, Event, Kind, Node, Runtime, StateContext};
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
    /// fn button(view: &mut StateContext<'_, u32>) -> Node {
    ///     Node::new(Button).on(Activate, view.handler(|clicks, ()| **clicks += 1))
    /// }
    ///
    /// let mut runtime = Runtime::new(|_| 0_u32);
    /// let Some(Change::Root { node }) = runtime.mount((), button)?.changes.last().cloned() else {
    ///     panic!("the first flush shows the root last");
    /// };
    /// runtime.dispatch(&node, Activate, &())?;
    /// assert_eq!(*runtime.state(), 1);
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    #[must_use]
    pub fn on<E: Event>(mut self, _event: E, handler: Handler<E::Payload>) -> Self {
        let held = Held {
            event: EventId::of::<E>(),
            handler: handler.erased(),
        };
        match self
            .handlers
            .iter_mut()
            .find(|given| given.event == held.event)
        {
            Some(given) => *given = held,
            None => self.handlers.push(held),
        }
        self
    }

    /// The node with `child` after its other children, told apart from its
    /// siblings by its place among those without a key: a part of the
    /// view's fixed shape. A list's entries are given by
    /// [`Node::keyed`], which takes each entry's key.
    ///
    /// ```
    /// use atomos_view::{Kind, Node, Runtime, StateContext};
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
    /// fn two(_: &mut StateContext<'_, ()>) -> Node {
    ///     Node::new(Column).child(Node::new(Label)).child(Node::new(Label))
    /// }
    ///
    /// let mut runtime = Runtime::new(|_| ());
    /// runtime.mount((), two)?;
    /// assert_eq!(runtime.nodes(), 3);
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    #[must_use]
    pub fn child(mut self, child: impl Into<Element>) -> Self {
        self.children.push(child.into());
        self
    }

    /// The node with `children` after its other children, each told apart
    /// from its siblings by its key, whatever its place (frameworks §7 rule
    /// 7): a list's entries, which keep their nodes as the list changes.
    ///
    /// ```
    /// use atomos_view::{Change, Kind, Node, Runtime, StateContext};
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
    /// fn list(view: &mut StateContext<'_, Vec<&'static str>>) -> Node {
    ///     let names = view.select(|names: &Vec<&'static str>| names.clone());
    ///     Node::new(Column).keyed(names.into_iter().map(|name| (name, Node::new(Label))))
    /// }
    ///
    /// let mut runtime = Runtime::new(|_| vec!["ada", "grace", "hedy"]);
    /// runtime.mount((), list)?;
    /// // The last entry first: one move, every node kept.
    /// runtime.handle(|names| names.rotate_right(1))?;
    /// let flushed = runtime.flush()?;
    /// assert!(matches!(flushed.changes.as_slice(), [Change::Move { .. }]));
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    #[must_use]
    pub fn keyed<K: Into<Key>, C: Into<Element>>(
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
    /// use atomos_view::{Change, Kind, Node, Runtime, StateContext};
    ///
    /// struct Editor;
    /// impl Kind for Editor {
    ///     const WORD: &'static str = "editor";
    /// }
    ///
    /// fn editor(view: &mut StateContext<'_, String>) -> Node {
    ///     let file = view.select(|file: &String| file.clone());
    ///     Node::new(Editor).key(file)
    /// }
    ///
    /// let mut runtime = Runtime::new(|_| String::from("notes.txt"));
    /// runtime.mount((), editor)?;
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

impl fmt::Debug for Node {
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
pub(crate) enum Body {
    /// A node of the retained tree.
    Node(NodeBody),
    /// A scope: a view function and its props, whose output stands in its
    /// place.
    Scope(Scope),
}

/// A node element's parts, as the runtime takes them apart.
pub(crate) struct NodeBody {
    /// What the node is.
    pub(crate) kind: KindId,
    /// Its properties, each once.
    pub(crate) properties: Vec<(PropertyId, Value)>,
    /// Its handlers, each event once.
    pub(crate) handlers: Vec<Held>,
    /// Its children.
    pub(crate) children: Vec<Element>,
}

/// What a view function returns and a node holds as its children: a node or
/// a scope, one concrete type for every component and every app (frameworks
/// §7 rule 8).
///
/// Two elements are equal when they show the same: the same key, kind,
/// properties, events handled and children, or the same view function with
/// equal props. A handler is compared by the event it answers, never by
/// what it does, which no program can compare.
///
/// ```
/// use atomos_view::{Element, Kind, Node, StateContext, ViewContext, scope};
///
/// struct Label;
/// impl Kind for Label {
///     const WORD: &'static str = "label";
/// }
///
/// fn numbered(view: &mut ViewContext<'_, u64>) -> Node {
///     Node::new(Label).key(*view.props())
/// }
///
/// // A node and a scope are elements alike, and children of one node.
/// fn column(_: &mut StateContext<'_, ()>) -> Node {
///     let children: [Element; 2] = [Node::new(Label).into(), scope(7_u64, numbered)];
///     assert_ne!(children[0], children[1]);
///     children.into_iter().fold(Node::new(Label), |node, child| node.child(child))
/// }
/// # let mut runtime = atomos_view::Runtime::new(|_| ());
/// # runtime.mount((), column)?;
/// # Ok::<(), atomos_view::Error>(())
/// ```
///
/// A component that names the app's state type as its element's is refused
/// as a node's is: an element has no state type to name (E0107).
///
/// ```compile_fail
/// use atomos_view::{Element, Kind, Node};
///
/// struct Label;
/// impl Kind for Label {
///     const WORD: &'static str = "label";
/// }
/// struct Counter;
///
/// fn label() -> Element<Counter> {
///     Node::new(Label).into()
/// }
/// ```
///
/// Its twin, the same component naming no state, is accepted:
///
/// ```
/// use atomos_view::{Element, Kind, Node};
///
/// struct Label;
/// impl Kind for Label {
///     const WORD: &'static str = "label";
/// }
/// struct Counter;
///
/// fn label() -> Element {
///     Node::new(Label).into()
/// }
/// ```
pub struct Element {
    key: Option<Key>,
    body: Body,
}

impl Element {
    /// A scope's element, made by [`crate::scope`] or
    /// [`crate::StateContext::scope`].
    pub(crate) fn scope(scope: Scope) -> Self {
        Self {
            key: None,
            body: Body::Scope(scope),
        }
    }

    /// The element told apart from its siblings, and from the element shown
    /// in its place before, by `key`: [`Node::key`] for an element already
    /// made, such as a scope's.
    ///
    /// ```
    /// use atomos_view::{Element, Kind, Node, Runtime, StateContext, ViewContext, scope};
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
    /// fn file(_: &mut ViewContext<'_>) -> Node {
    ///     Node::new(Label)
    /// }
    ///
    /// fn shown(view: &mut StateContext<'_, &'static str>) -> Node {
    ///     let name = view.select(|name: &&'static str| *name);
    ///     Node::new(Column).child(scope((), file).key(name))
    /// }
    ///
    /// let mut runtime = Runtime::new(|_| "notes.txt");
    /// runtime.mount((), shown)?;
    /// // Another key: the scope is shown anew and runs as it is mounted.
    /// runtime.handle(|name| **name = "todo.txt")?;
    /// let flushed = runtime.flush()?;
    /// assert_eq!(flushed.reruns[1].cause, atomos_view::Cause::Mounted);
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
    pub(crate) fn from_parts(key: Option<Key>, body: Body) -> Self {
        Self { key, body }
    }

    /// The element taken apart into its key and what it is.
    pub(crate) fn into_parts(self) -> (Option<Key>, Body) {
        (self.key, self.body)
    }

    /// What the element is.
    pub(crate) fn body(&self) -> &Body {
        &self.body
    }
}

impl From<Node> for Element {
    fn from(node: Node) -> Self {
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

impl PartialEq for Element {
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
                (Body::Scope(left), Body::Scope(right)) => left.same(right),
                _ => false,
            }
    }
}

impl fmt::Debug for Element {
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
            Body::Scope(scope) => formatter
                .debug_struct("Element")
                .field("key", &self.key)
                .field("scope", &scope.view())
                .finish(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::any::TypeId;
    use std::borrow::Cow;
    use std::rc::Rc;

    use super::{Element, Event, EventId, Key, Kind, KindId, Node, Property, PropertyId, Value};
    use crate::change::Phase;
    use crate::handler::{Closure, Handler, Slot};
    use crate::model::{Identity, Models};
    use crate::view::{Pass, Record, ViewContext};

    struct Label;
    impl Kind for Label {
        const WORD: &'static str = "label";
    }

    /// Verifies: R4.3. Technique: partition. Oracle: specification.
    #[test]
    fn a_component_naming_a_state_type_and_its_accepted_twin_differ_by_the_state_type_alone() {
        let examples = crate::tests::examples(include_str!("element.rs"), "pub struct Node {");
        assert_eq!(examples.len(), 3);
        assert_eq!(
            examples[1].replace("-> Node<Counter> {", "-> Node {"),
            examples[2]
        );
        assert!(examples[1].contains("fn label() -> Node<Counter> {"));
        let examples = crate::tests::examples(include_str!("element.rs"), "pub struct Element {");
        assert_eq!(examples.len(), 3);
        assert_eq!(
            examples[1].replace("-> Element<Counter> {", "-> Element {"),
            examples[2]
        );
        assert!(examples[1].contains("fn label() -> Element<Counter> {"));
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

    /// A handler of a state of nothing that does nothing, as a view makes
    /// one.
    fn handler() -> Handler<()> {
        let nothing: Closure<(), ()> =
            Box::new(|_: &mut crate::write::WriteContext<'_, ()>, (): &()| ());
        Handler::new(Rc::new(Slot::new(
            Identity::new(),
            TypeId::of::<()>(),
            nothing,
        )))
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
        let node = Node::new(Label)
            .set(Text, "one")
            .set(Opacity, 0.5)
            .set(Text, "two");
        let first = handler();
        let element: Element = node
            .on(Activate, handler())
            .on(Activate, first.clone())
            .into();
        let expected: Element = Node::new(Label)
            .set(Text, "two")
            .set(Opacity, 0.5)
            .on(Activate, handler())
            .into();
        assert_eq!(element, expected);
        assert!(matches!(
            element.into_parts(),
            (_, super::Body::Node(body))
                if body.handlers.len() == 1 && body.handlers[0].handler == first.clone().erased()
        ));
        let without_handler: Element = Node::new(Label).set(Text, "two").set(Opacity, 0.5).into();
        assert_ne!(expected, without_handler);
    }

    /// Verifies: R4.3. Technique: partition. Oracle: specification.
    #[test]
    fn an_element_differs_by_its_key_its_kind_its_properties_or_its_children() {
        let base = || Node::new(Label).set(Text, "one");
        let plain: Element = base().into();
        assert_ne!(plain, base().key(1_u64).into());
        assert_ne!(plain, Node::new(Button).set(Text, "one").into());
        assert_ne!(plain, base().set(Text, "two").into());
        assert_ne!(plain, base().child(Node::new(Label)).into());
        let keyed: Element = Node::new(Label).keyed([(1_u64, Node::new(Label))]).into();
        let keyed_again: Element = Node::new(Label)
            .child(Element::from(Node::new(Label)).key(1_u64))
            .into();
        assert_eq!(keyed, keyed_again);
        assert_ne!(keyed, Node::new(Label).child(Node::new(Label)).into());
        // A node is never a scope, nor a scope a node.
        let scoped = crate::scope::scope((), labelled);
        assert_ne!(plain, scoped);
        assert_ne!(scoped, plain);
        let mut record = Record::default();
        let shown = labelled(&mut ViewContext::new(
            &Models::new(),
            &(),
            Pass::Tracking(&mut record),
        ));
        assert_eq!(Element::from(shown), Node::new(Label).into());
    }

    /// A scope's view: a plain label.
    fn labelled(_: &mut ViewContext<'_>) -> Node {
        Node::new(Label)
    }

    /// Verifies: R4.3. Technique: partition. Oracle: specification.
    #[test]
    fn a_node_and_its_element_are_said_with_their_key_kind_properties_events_and_children() {
        let node = Node::new(Label)
            .key(1_u64)
            .set(Text, "one")
            .on(Activate, handler())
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
}
