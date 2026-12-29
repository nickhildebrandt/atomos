// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `src/math-display.vala`; ported to Rust, the proposal's properties
//! a gtk-rs subclass.
//!
//! The completion proposal's subclass.

use std::cell::RefCell;

use glib::prelude::*;
use glib::subclass::prelude::*;
use sourceview5::subclass::prelude::*;

/// The completion proposal's subclass.
#[derive(Debug, Default, glib::Properties)]
#[properties(wrapper_type = super::CompletionProposal)]
pub struct CompletionProposal {
    /// What the proposal inserts, and what the list filters by.
    #[property(get, construct_only)]
    pub(super) label: RefCell<String>,
    /// What the list says beside it.
    #[property(get, construct_only)]
    pub(super) details: RefCell<String>,
}

#[glib::object_subclass]
impl ObjectSubclass for CompletionProposal {
    const NAME: &'static str = "AtomosCalculatorCompletionProposal";
    type Type = super::CompletionProposal;
    type Interfaces = (sourceview5::CompletionProposal,);
}

#[glib::derived_properties]
impl ObjectImpl for CompletionProposal {}

impl CompletionProposalImpl for CompletionProposal {}
