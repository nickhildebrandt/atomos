// SPDX-License-Identifier: Apache-2.0

//! A small component set for the tests: a column, a label and a button;
//! a text, which is laid out, and an emphasis and an enabled state, which
//! are only drawn; a press and a typed text.

use atomos_view::{Event, Kind, Phase, Property};

/// A column of children.
pub(crate) struct Column;

impl Kind for Column {
    const WORD: &'static str = "column";
}

/// A line of text.
pub(crate) struct Label;

impl Kind for Label {
    const WORD: &'static str = "label";
}

/// A button.
pub(crate) struct Button;

impl Kind for Button {
    const WORD: &'static str = "button";
}

/// What a label or a button says: laid out again when it changes.
pub(crate) struct Text;

impl Property for Text {
    type Value = String;
    const WORD: &'static str = "text";
    const PHASE: Phase = Phase::Layout;
}

/// Whether a label stands out: only drawn again when it changes.
pub(crate) struct Emphasis;

impl Property for Emphasis {
    type Value = bool;
    const WORD: &'static str = "emphasis";
    const PHASE: Phase = Phase::Paint;
}

/// How strongly a node is drawn, from 0 to 1.
pub(crate) struct Opacity;

impl Property for Opacity {
    type Value = f64;
    const WORD: &'static str = "opacity";
    const PHASE: Phase = Phase::Paint;
}

/// A button pressed.
pub(crate) struct Activate;

impl Event for Activate {
    type Payload = ();
    const WORD: &'static str = "activate";
}

/// A text typed into a node.
pub(crate) struct Typed;

impl Event for Typed {
    type Payload = String;
    const WORD: &'static str = "typed";
}
