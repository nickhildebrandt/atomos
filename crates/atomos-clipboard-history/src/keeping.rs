// SPDX-License-Identifier: Apache-2.0

//! What the holder keeps of a copy, and when: the clipboard's text read
//! from each copy it is told, handed to the compositor as the copy's
//! stand-in once it is read whole, and let go when the compositor ends the
//! stand-in (D-20261224-1413-13). Written without the protocol's objects
//! -- an offer and a source are any values that tell themselves apart --
//! so that each step is a plain function of what the holder was told:
//! [`crate::holder`] turns the compositor's events into its calls and its
//! [`Action`]s into requests.
//!
//! What holds, by construction:
//!
//! - **Text alone** (the decision's "copied text"): an offer is read as
//!   the first of [`TEXT_TYPES`] it offers, UTF-8 by each type's meaning on
//!   atomos, whose locale is UTF-8; one that offers none is not read, and
//!   bytes that are no UTF-8 are not kept. The stand-in offers what was read
//!   as each of those types the copy offered, the same bytes, so that a
//!   program asks it as it asked the copy.
//! - **Bounded**: at most [`KEPT_BYTES`] are read of a copy; a longer one
//!   is let go unkept. At most one copy is read at a time, and a new
//!   selection ends the reading of the one before.
//! - **Never a secret**: the compositor tells the history no copy marked
//!   sensitive (decision 0303, item 7); an offer that offers the mark all
//!   the same is not read.
//! - **Nothing read of its own**: the offer the history is told after
//!   `kept` is of its own stand-in, made the clipboard, and is let go
//!   unread.

use std::sync::Arc;

use atomos_secret::Bounded;

/// The types the clipboard's text is read and offered as, the first the
/// copy offers read: the MIME type of UTF-8 text, X11's name for it that
/// `Xwayland`'s programs offer, and the bare text type, which GTK and Qt
/// offer beside the first in the locale's encoding, UTF-8 on atomos.
pub const TEXT_TYPES: [&str; 3] = ["text/plain;charset=utf-8", "UTF8_STRING", "text/plain"];

/// The mark of a secret a source may offer (decision 0303, item 7), which
/// the compositor tells the history as no copy at all.
pub const SECRET_MARK: &str = "x-kde-passwordManagerHint";

/// The most bytes of one copy kept: 4 MiB, a long document's text, so that
/// what a person copies to paste is kept whole while a program that offers
/// a huge text cannot make the holder grow past it.
pub const KEPT_BYTES: usize = 4 * 1024 * 1024;

/// What the holder is to do next, as [`Keeping`] says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action<O, S> {
    /// Ask `offer` for its data as `mime_type`, into a pipe whose reading
    /// end the holder reads.
    Receive {
        /// The offer.
        offer: O,
        /// The type asked.
        mime_type: &'static str,
    },
    /// Let `offer` go, unread or read: the pipe of its reading, where there
    /// is one, closed.
    Release(O),
    /// Make a source offering `bytes` as each of `types`, and give it to
    /// keep as the stand-in of the selection `offer` is of; then let
    /// `offer` go.
    Keep {
        /// The offer read.
        offer: O,
        /// What its source offered of [`TEXT_TYPES`], in their order.
        types: Vec<&'static str>,
        /// The text read.
        bytes: Text,
    },
    /// Destroy `source`, which the compositor ended.
    Forget(S),
}

/// A copy's text as it was read, in the buffer it was read into
/// ([`Bounded`]): never copied out, shared by its stand-in and each paste
/// of it, and wiped once the last of them lets it go. Printed as its
/// length alone.
#[derive(Clone)]
pub struct Text(Arc<Bounded>);

impl Text {
    /// The text's bytes, to be read: the one way to them, named as every
    /// read of a secret is.
    #[must_use]
    pub fn expose_secret(&self) -> &[u8] {
        self.0.expose_secret()
    }
}

impl PartialEq for Text {
    fn eq(&self, other: &Self) -> bool {
        self.expose_secret() == other.expose_secret()
    }
}

impl Eq for Text {}

impl std::fmt::Debug for Text {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "Text({} bytes)", self.expose_secret().len())
    }
}

/// A copy let go unkept: its offer released, and why.
pub type LetGo<O, S> = (Action<O, S>, Unkept);

/// Why a copy was let go unkept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unkept {
    /// It was longer than [`KEPT_BYTES`].
    TooLong,
    /// Its bytes are no UTF-8.
    NotUtf8,
    /// It was empty.
    Empty,
}

impl Unkept {
    /// Why, as the journal is told it.
    #[must_use]
    pub const fn said(self) -> &'static str {
        match self {
            Self::TooLong => "it is longer than the bound",
            Self::NotUtf8 => "its bytes are no UTF-8",
            Self::Empty => "it is empty",
        }
    }
}

/// The type to read of an offer of `types`: the first of [`TEXT_TYPES`]
/// it offers; none where it offers none, or offers [`SECRET_MARK`].
#[must_use]
pub fn chosen(types: &[String]) -> Option<&'static str> {
    if types.iter().any(|offered| offered == SECRET_MARK) {
        return None;
    }
    TEXT_TYPES
        .into_iter()
        .find(|text| types.iter().any(|offered| offered == text))
}

/// The types a stand-in of an offer of `types` offers: each of
/// [`TEXT_TYPES`] the offer offered, in their order.
#[must_use]
pub fn offered(types: &[String]) -> Vec<&'static str> {
    TEXT_TYPES
        .into_iter()
        .filter(|text| types.iter().any(|offered| offered == text))
        .collect()
}

/// A copy being read: its offer, what its stand-in will offer, and the
/// buffer it is read into, up to the bound ([`Bounded`]).
#[derive(Debug)]
struct Reading<O> {
    offer: O,
    types: Vec<&'static str>,
    bytes: Bounded,
}

/// The holder's state: the offers it was told and their types, the copy
/// it reads, its sources -- the stand-ins and the one made the clipboard --
/// with the text each offers, and whether the next selection it is told is
/// its own.
#[derive(Debug)]
pub struct Keeping<O, S> {
    announced: Vec<(O, Vec<String>)>,
    reading: Option<Reading<O>>,
    sources: Vec<(S, Text)>,
    own_next: bool,
}

impl<O, S> Default for Keeping<O, S> {
    fn default() -> Self {
        Self {
            announced: Vec::new(),
            reading: None,
            sources: Vec::new(),
            own_next: false,
        }
    }
}

impl<O: Clone + PartialEq, S: Clone + PartialEq> Keeping<O, S> {
    /// A new offer told, its types to come.
    pub fn announced(&mut self, offer: O) {
        self.announced.push((offer, Vec::new()));
    }

    /// `offer` offers `mime_type`.
    pub fn typed(&mut self, offer: &O, mime_type: String) {
        if let Some((_, types)) = self.announced.iter_mut().find(|(held, _)| held == offer) {
            types.push(mime_type);
        }
    }

    /// The clipboard is `offer` now, or none: the reading of the copy
    /// before let go; the copy read where it offers text and is none of
    /// the holder's own, else let go.
    pub fn selected(&mut self, offer: Option<O>) -> Vec<Action<O, S>> {
        let mut actions: Vec<Action<O, S>> = self
            .reading
            .take()
            .map(|reading| Action::Release(reading.offer))
            .into_iter()
            .collect();
        let Some(offer) = offer else {
            return actions;
        };
        let types = self.take_types(&offer);
        if std::mem::take(&mut self.own_next) {
            actions.push(Action::Release(offer));
            return actions;
        }
        match chosen(&types) {
            Some(mime_type) => {
                actions.push(Action::Receive {
                    offer: offer.clone(),
                    mime_type,
                });
                self.reading = Some(Reading {
                    offer,
                    types: offered(&types),
                    bytes: Bounded::new(KEPT_BYTES),
                });
            }
            None => actions.push(Action::Release(offer)),
        }
        actions
    }

    /// The primary selection is `offer` now, or none: never kept, its offer
    /// let go.
    pub fn primary(&mut self, offer: Option<O>) -> Vec<Action<O, S>> {
        offer
            .map(|offer| {
                let _ = self.take_types(&offer);
                Action::Release(offer)
            })
            .into_iter()
            .collect()
    }

    /// The offer being read, where one is.
    #[must_use]
    pub fn read_from(&self) -> Option<&O> {
        self.reading.as_ref().map(|reading| &reading.offer)
    }

    /// Where the next bytes of the copy being read are read into -- in
    /// place, in the copy's own buffer, at most [`atomos_secret::CHUNK`]
    /// bytes --; none where no copy is being read.
    pub fn room(&mut self) -> Option<&mut [u8]> {
        self.reading.as_mut().map(|reading| reading.bytes.room())
    }

    /// `count` bytes read into the [`Self::room`]: kept, or past
    /// [`KEPT_BYTES`] the copy let go.
    ///
    /// # Errors
    ///
    /// The copy let go, [`Unkept::TooLong`], where they take it past
    /// [`KEPT_BYTES`].
    pub fn filled(&mut self, count: usize) -> Result<(), LetGo<O, S>> {
        let past = self.reading.as_mut().is_some_and(|reading| {
            reading.bytes.filled(count);
            reading.bytes.is_past()
        });
        self.reading.take_if(|_| past).map_or(Ok(()), |reading| {
            Err((Action::Release(reading.offer), Unkept::TooLong))
        })
    }

    /// The copy read to its end: kept where it is UTF-8 text and not
    /// empty, else let go and why.
    pub fn ended(&mut self) -> Option<Result<Action<O, S>, LetGo<O, S>>> {
        let reading = self.reading.take()?;
        let text = reading.bytes.expose_secret();
        let unkept = if text.is_empty() {
            Some(Unkept::Empty)
        } else if std::str::from_utf8(text).is_err() {
            Some(Unkept::NotUtf8)
        } else {
            None
        };
        Some(match unkept {
            Some(why) => Err((Action::Release(reading.offer), why)),
            None => Ok(Action::Keep {
                offer: reading.offer,
                types: reading.types,
                bytes: Text(Arc::new(reading.bytes)),
            }),
        })
    }

    /// `source`, offering `bytes`, given to keep.
    pub fn given(&mut self, source: S, bytes: Text) {
        self.sources.push((source, bytes));
    }

    /// The compositor made a stand-in the clipboard: the next clipboard
    /// the holder is told is its own.
    pub fn kept(&mut self) {
        self.own_next = true;
    }

    /// `source` ended by the compositor: let go.
    pub fn cancelled(&mut self, source: &S) -> Action<O, S> {
        self.sources.retain(|(held, _)| held != source);
        Action::Forget(source.clone())
    }

    /// What `source` offers, to be sent; none for a source not the
    /// holder's.
    #[must_use]
    pub fn sent(&self, source: &S) -> Option<Text> {
        self.sources
            .iter()
            .find(|(held, _)| held == source)
            .map(|(_, bytes)| bytes.clone())
    }

    /// How many bytes the holder keeps: the text of each source it holds.
    #[must_use]
    pub fn held_bytes(&self) -> usize {
        self.sources
            .iter()
            .map(|(_, bytes)| bytes.expose_secret().len())
            .sum()
    }

    /// The types told of `offer`, taken.
    fn take_types(&mut self, offer: &O) -> Vec<String> {
        self.announced
            .iter()
            .position(|(held, _)| held == offer)
            .map_or_else(Vec::new, |at| self.announced.remove(at).1)
    }
}

#[cfg(test)]
mod tests {
    //! Requirement: D-20261224-1413-13 (copied text stays after its
    //! program is closed), bounded and never a secret (decision 0303,
    //! item 7). Technique: equivalence partitioning of the offers' types,
    //! boundary values of the bound, state transitions of a copy's
    //! reading, and properties over any chunking and any order of events.
    //! Oracle: the module's contract and the types' meaning.

    use proptest::prelude::*;

    use super::{
        Action, KEPT_BYTES, Keeping, LetGo, SECRET_MARK, TEXT_TYPES, Text, Unkept, chosen, offered,
    };

    type Kept = Keeping<u32, &'static str>;

    /// `chunk` read of the copy, as the holder reads a pipe: into the
    /// copy's own room, as much as each room takes.
    fn read(keeping: &mut Kept, chunk: &[u8]) -> Result<(), LetGo<u32, &'static str>> {
        let mut rest = chunk;
        while let Some(room) = keeping.room().filter(|_| !rest.is_empty()) {
            let count = room.len().min(rest.len());
            room[..count].copy_from_slice(&rest[..count]);
            keeping.filled(count)?;
            rest = &rest[count..];
        }
        Ok(())
    }

    fn types(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    /// A keeping told offer `offer` of `names` and that it is the clipboard.
    fn told(offer: u32, names: &[&str]) -> (Kept, Vec<Action<u32, &'static str>>) {
        let mut keeping = Kept::default();
        keeping.announced(offer);
        for name in names {
            keeping.typed(&offer, (*name).to_owned());
        }
        let actions = keeping.selected(Some(offer));
        (keeping, actions)
    }

    #[test]
    fn the_first_text_type_offered_is_read_and_a_secret_or_no_text_is_not() {
        assert_eq!(
            chosen(&types(&["text/plain", "UTF8_STRING"])),
            Some("UTF8_STRING")
        );
        assert_eq!(
            chosen(&types(&[
                "text/html",
                "text/plain",
                "text/plain;charset=utf-8"
            ])),
            Some("text/plain;charset=utf-8")
        );
        assert_eq!(chosen(&types(&["text/plain"])), Some("text/plain"));
        assert_eq!(chosen(&types(&["image/png", "STRING", "TEXT"])), None);
        assert_eq!(chosen(&types(&["text/plain", SECRET_MARK])), None);
        assert_eq!(chosen(&[]), None);
        assert_eq!(
            offered(&types(&[
                "text/plain",
                "image/png",
                "text/plain;charset=utf-8"
            ])),
            ["text/plain;charset=utf-8", "text/plain"]
        );
        assert_eq!(offered(&types(&TEXT_TYPES)), TEXT_TYPES);
    }

    #[test]
    fn a_copy_of_text_is_read_whole_and_given_to_keep_as_each_text_type_it_offered() {
        let (mut keeping, actions) = told(7, &["image/png", "text/plain", "UTF8_STRING"]);
        assert_eq!(
            actions,
            [Action::Receive {
                offer: 7,
                mime_type: "UTF8_STRING"
            }]
        );
        assert_eq!(keeping.read_from(), Some(&7));
        assert_eq!(read(&mut keeping, b"copied "), Ok(()));
        assert_eq!(read(&mut keeping, b"text"), Ok(()));
        let Some(Ok(Action::Keep {
            offer,
            types,
            bytes,
        })) = keeping.ended()
        else {
            panic!("the copy kept");
        };
        assert_eq!((offer, types), (7, vec!["UTF8_STRING", "text/plain"]));
        assert_eq!(bytes.expose_secret(), b"copied text");
        assert_eq!(keeping.read_from(), None);
        assert!(keeping.ended().is_none());
        // Given, it is what its source sends, until the compositor ends it.
        keeping.given("stand-in", bytes);
        assert_eq!(keeping.held_bytes(), 11);
        assert_eq!(
            keeping.sent(&"stand-in").as_ref().map(Text::expose_secret),
            Some(&b"copied text"[..])
        );
        assert_eq!(keeping.sent(&"another"), None);
        assert_eq!(keeping.cancelled(&"stand-in"), Action::Forget("stand-in"));
        assert_eq!((keeping.sent(&"stand-in"), keeping.held_bytes()), (None, 0));
    }

    #[test]
    fn a_copy_without_text_or_marked_is_let_go_unread() {
        for names in [
            &["image/png"][..],
            &["text/plain", SECRET_MARK][..],
            &[][..],
        ] {
            let (keeping, actions) = told(3, names);
            assert_eq!(actions, [Action::Release(3)], "{names:?}");
            assert_eq!(keeping.read_from(), None);
        }
    }

    /// Requirement: D-20261224-1413-13 -- what is read is what the copy
    /// offered. Technique: equivalence classes, a type told of an offer
    /// never announced. Oracle: ext-data-control-v1.xml (an offer's types
    /// follow its `data_offer`): the type belongs to no offer.
    #[test]
    fn a_type_told_of_an_offer_never_announced_belongs_to_none() {
        let mut keeping = Kept::default();
        keeping.announced(3);
        keeping.typed(&3, "image/png".to_owned());
        keeping.typed(&9, "text/plain".to_owned());
        assert_eq!(keeping.selected(Some(3)), [Action::Release(3)]);
        assert_eq!(keeping.selected(Some(9)), [Action::Release(9)]);
        assert_eq!(keeping.read_from(), None);
    }

    #[test]
    fn a_new_selection_or_none_ends_the_reading_before_it() {
        let (mut keeping, _) = told(1, &["text/plain"]);
        keeping.announced(2);
        keeping.typed(&2, "text/plain".to_owned());
        assert_eq!(
            keeping.selected(Some(2)),
            [
                Action::Release(1),
                Action::Receive {
                    offer: 2,
                    mime_type: "text/plain"
                }
            ]
        );
        assert_eq!(keeping.selected(None), [Action::Release(2)]);
        assert_eq!(keeping.selected(None), []);
        // A chunk with nothing read is no copy's.
        assert_eq!(read(&mut keeping, b"late"), Ok(()));
    }

    #[test]
    fn the_clipboard_told_after_kept_is_the_holder_s_own_and_left_unread() {
        let mut keeping = Kept::default();
        keeping.kept();
        keeping.announced(9);
        keeping.typed(&9, "text/plain".to_owned());
        assert_eq!(keeping.selected(Some(9)), [Action::Release(9)]);
        // Only the one after kept: the next copy is read.
        let actions = {
            keeping.announced(10);
            keeping.typed(&10, "text/plain".to_owned());
            keeping.selected(Some(10))
        };
        assert_eq!(
            actions,
            [Action::Receive {
                offer: 10,
                mime_type: "text/plain"
            }]
        );
    }

    #[test]
    fn the_primary_selection_is_never_read() {
        let mut keeping = Kept::default();
        keeping.announced(4);
        keeping.typed(&4, "text/plain".to_owned());
        assert_eq!(keeping.primary(Some(4)), [Action::Release(4)]);
        assert_eq!(keeping.primary(None), []);
        // Its types are let go with it: an offer of the same number told
        // later starts with none.
        keeping.announced(4);
        assert_eq!(keeping.selected(Some(4)), [Action::Release(4)]);
    }

    #[test]
    fn a_copy_is_kept_up_to_its_bound_and_let_go_past_it() {
        let (mut keeping, _) = told(5, &["text/plain"]);
        assert_eq!(read(&mut keeping, &vec![b'a'; KEPT_BYTES]), Ok(()));
        let Some(Ok(Action::Keep { bytes, .. })) = keeping.ended() else {
            panic!("a copy of the bound kept");
        };
        assert_eq!(bytes.expose_secret().len(), KEPT_BYTES);
        let (mut keeping, _) = told(6, &["text/plain"]);
        assert_eq!(read(&mut keeping, &vec![b'a'; KEPT_BYTES]), Ok(()));
        assert_eq!(
            read(&mut keeping, b"a"),
            Err((Action::Release(6), Unkept::TooLong))
        );
        assert!(keeping.ended().is_none());
    }

    /// Review 1, finding 3 of block clipboardholder: what was copied is
    /// read in place into one buffer, wiped when it goes and wherever it
    /// grew from (`atomos_secret::Bounded`), and kept there -- no chunk of
    /// it left elsewhere, no copy of it made (the oracle is the address the
    /// copy was read at).
    #[test]
    fn a_copy_is_kept_in_the_buffer_it_was_read_into() {
        let (mut keeping, _) = told(7, &["text/plain"]);
        let room = keeping.room().expect("a copy being read");
        room[..4].copy_from_slice(b"text");
        let place = room.as_ptr();
        assert_eq!(keeping.filled(4), Ok(()));
        let Some(Ok(Action::Keep { bytes, .. })) = keeping.ended() else {
            panic!("the copy kept");
        };
        assert_eq!(bytes.expose_secret(), b"text");
        assert_eq!(bytes.expose_secret().as_ptr(), place, "never copied out");
        assert_eq!(format!("{bytes:?}"), "Text(4 bytes)");
        assert_eq!(keeping.room(), None);
        // Given, its source sends that same text, shared, not copied.
        keeping.given("stand-in", bytes.clone());
        let sent = keeping.sent(&"stand-in");
        assert_eq!(sent, Some(bytes));
        assert_eq!(sent.map(|text| text.expose_secret().as_ptr()), Some(place));
    }

    #[test]
    fn bytes_that_are_no_utf8_or_none_are_not_kept() {
        let (mut keeping, _) = told(1, &["text/plain"]);
        assert_eq!(read(&mut keeping, &[0xff, 0xfe]), Ok(()));
        assert_eq!(
            keeping.ended(),
            Some(Err((Action::Release(1), Unkept::NotUtf8)))
        );
        let (mut keeping, _) = told(2, &["text/plain"]);
        assert_eq!(
            keeping.ended(),
            Some(Err((Action::Release(2), Unkept::Empty)))
        );
    }

    #[test]
    fn each_reason_a_copy_is_not_kept_is_said_apart() {
        let said: Vec<&str> = [Unkept::TooLong, Unkept::NotUtf8, Unkept::Empty]
            .into_iter()
            .map(Unkept::said)
            .collect();
        assert_eq!(
            said,
            [
                "it is longer than the bound",
                "its bytes are no UTF-8",
                "it is empty"
            ]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Property: however the copy comes in chunks, what is kept is
        /// their concatenation where it is UTF-8 within the bound, and
        /// nothing longer than the bound is ever held.
        #[test]
        fn what_is_kept_is_the_copy_however_it_is_chunked(
            text in "\\PC{0,64}",
            cuts in proptest::collection::vec(0usize..64, 0..8),
        ) {
            let (mut keeping, _) = told(1, &["text/plain;charset=utf-8"]);
            let bytes = text.as_bytes();
            let mut at = 0;
            for cut in cuts {
                let end = (at + cut).min(bytes.len());
                prop_assert_eq!(read(&mut keeping, &bytes[at..end]), Ok(()));
                at = end;
            }
            prop_assert_eq!(read(&mut keeping, &bytes[at..]), Ok(()));
            match keeping.ended() {
                Some(Ok(Action::Keep { bytes: kept, .. })) => {
                    prop_assert_eq!(kept.expose_secret(), bytes);
                    keeping.given("source", kept);
                    prop_assert!(keeping.held_bytes() <= KEPT_BYTES);
                }
                Some(Err((Action::Release(1), Unkept::Empty))) => prop_assert!(bytes.is_empty()),
                other => prop_assert!(false, "{:?}", other),
            }
        }

        /// Property: whatever the compositor tells, in whatever order --
        /// offers and their types, either selection, a copy's bytes in any
        /// chunks, its end, stand-ins kept and cancelled -- one copy at
        /// most is read at a time, and only one offering text and no mark;
        /// what is kept is UTF-8, not empty, within the bound, offered as
        /// text types the copy offered; and the holder holds exactly the
        /// bytes of the stand-ins it was given and not cancelled.
        #[test]
        fn any_order_of_events_keeps_text_alone_one_copy_at_a_time(
            told in proptest::collection::vec(event(), 0..48),
        ) {
            let mut keeping = Kept::default();
            let mut types_of: Vec<(u32, Vec<String>)> = Vec::new();
            let mut told_types: Vec<String> = Vec::new();
            let mut read_types: Vec<&'static str> = Vec::new();
            let mut reading: Option<u32> = None;
            let mut sources: Vec<(&'static str, usize)> = Vec::new();
            for event in told {
                let actions: Vec<Action<u32, &'static str>> = match event {
                    Event::Announced(offer) => {
                        keeping.announced(offer);
                        types_of.push((offer, Vec::new()));
                        Vec::new()
                    }
                    Event::Typed(offer, name) => {
                        keeping.typed(&offer, POOL[name].to_owned());
                        if let Some((_, types)) =
                            types_of.iter_mut().find(|(held, _)| *held == offer)
                        {
                            types.push(POOL[name].to_owned());
                        }
                        Vec::new()
                    }
                    Event::Selected(offer) => {
                        told_types = taken(&mut types_of, offer);
                        keeping.selected(offer)
                    }
                    Event::Primary(offer) => {
                        let _ = taken(&mut types_of, offer);
                        let actions = keeping.primary(offer);
                        prop_assert!(
                            actions.iter().all(|action| matches!(action, Action::Release(_)))
                        );
                        // The primary selection's offers are let go unread:
                        // what is read stays read.
                        prop_assert_eq!(keeping.read_from().copied(), reading);
                        Vec::new()
                    }
                    Event::Read(chunk) => match read(&mut keeping, &chunk) {
                        Ok(()) => Vec::new(),
                        Err((action, _)) => vec![action],
                    },
                    Event::Ended => match keeping.ended() {
                        Some(Ok(action) | Err((action, _))) => vec![action],
                        None => Vec::new(),
                    },
                    Event::Kept => {
                        keeping.kept();
                        Vec::new()
                    }
                    Event::Cancelled(pick) => {
                        if sources.is_empty() {
                            Vec::new()
                        } else {
                            let (source, _) = sources.remove(pick % sources.len());
                            vec![keeping.cancelled(&source)]
                        }
                    }
                };
                for action in actions {
                    match action {
                        Action::Receive { offer, mime_type } => {
                            prop_assert_eq!(reading, None);
                            prop_assert_eq!(chosen(&told_types), Some(mime_type));
                            reading = Some(offer);
                            read_types = offered(&told_types);
                        }
                        Action::Release(offer) => {
                            if reading == Some(offer) {
                                reading = None;
                            }
                        }
                        Action::Keep { offer, types, bytes } => {
                            prop_assert_eq!(reading, Some(offer));
                            reading = None;
                            let text = bytes.expose_secret();
                            prop_assert!(!text.is_empty() && text.len() <= KEPT_BYTES);
                            prop_assert!(std::str::from_utf8(text).is_ok());
                            prop_assert!(!types.is_empty());
                            prop_assert_eq!(&types, &read_types);
                            let source = SOURCES[sources.len() % SOURCES.len()];
                            if sources.iter().all(|(held, _)| *held != source) {
                                sources.push((source, bytes.expose_secret().len()));
                                keeping.given(source, bytes);
                            }
                        }
                        Action::Forget(_) => {}
                    }
                }
                prop_assert_eq!(keeping.read_from().copied(), reading);
                prop_assert_eq!(
                    keeping.held_bytes(),
                    sources.iter().map(|(_, length)| length).sum::<usize>()
                );
            }
        }
    }

    /// The types told of `offer`, taken as [`Keeping`] takes them once the
    /// offer is a selection: those of its first announcement not yet taken.
    fn taken(types_of: &mut Vec<(u32, Vec<String>)>, offer: Option<u32>) -> Vec<String> {
        offer
            .and_then(|offer| types_of.iter().position(|(held, _)| *held == offer))
            .map_or_else(Vec::new, |at| types_of.remove(at).1)
    }

    /// The types an offer of [`event`] offers: the text types, the mark,
    /// and types of no text.
    const POOL: [&str; 6] = [
        TEXT_TYPES[0],
        TEXT_TYPES[1],
        TEXT_TYPES[2],
        SECRET_MARK,
        "text/html",
        "image/png",
    ];

    /// The stand-ins [`event`]'s run gives, told apart by name.
    const SOURCES: [&str; 4] = ["first", "second", "third", "fourth"];

    /// One thing the compositor tells the holder.
    #[derive(Debug, Clone)]
    enum Event {
        Announced(u32),
        Typed(u32, usize),
        Selected(Option<u32>),
        Primary(Option<u32>),
        Read(Vec<u8>),
        Ended,
        Kept,
        Cancelled(usize),
    }

    /// Any [`Event`], among few offers so that they meet.
    fn event() -> impl Strategy<Value = Event> {
        prop_oneof![
            (0u32..4).prop_map(Event::Announced),
            (0u32..4, 0..POOL.len()).prop_map(|(offer, name)| Event::Typed(offer, name)),
            proptest::option::of(0u32..4).prop_map(Event::Selected),
            proptest::option::of(0u32..4).prop_map(Event::Primary),
            proptest::collection::vec(any::<u8>(), 0..8).prop_map(Event::Read),
            Just(Event::Ended),
            Just(Event::Kept),
            any::<usize>().prop_map(Event::Cancelled),
        ]
    }
}
