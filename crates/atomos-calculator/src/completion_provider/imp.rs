// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `src/math-display.vala`; ported to Rust, one type of three kinds
//! where upstream had a class each.
//!
//! The completion provider's subclass.

use std::cell::{Cell, OnceCell};
use std::future::Future;
use std::pin::Pin;

use glib::subclass::prelude::*;
use gtk::prelude::*;
use sourceview5::subclass::prelude::*;

use super::Kind;
use crate::completion_proposal::CompletionProposal;
use crate::equation::Equation;

/// The completion provider's subclass.
#[derive(Debug, Default)]
pub struct CompletionProvider {
    /// What it proposes.
    pub(super) kind: Cell<Kind>,
    /// The equation whose names it proposes.
    pub(super) equation: OnceCell<glib::WeakRef<Equation>>,
}

#[glib::object_subclass]
impl ObjectSubclass for CompletionProvider {
    const NAME: &'static str = "AtomosCalculatorCompletionProvider";
    type Type = super::CompletionProvider;
    type Interfaces = (sourceview5::CompletionProvider,);
}

impl ObjectImpl for CompletionProvider {}

impl CompletionProviderImpl for CompletionProvider {
    fn title(&self) -> Option<glib::GString> {
        Some(self.obj().title().into())
    }

    fn priority(&self, _context: &sourceview5::CompletionContext) -> i32 {
        self.kind.get().priority()
    }

    fn is_trigger(&self, _iter: &gtk::TextIter, _character: char) -> bool {
        false
    }

    fn key_activates(
        &self,
        _context: &sourceview5::CompletionContext,
        _proposal: &sourceview5::CompletionProposal,
        keyval: gtk::gdk::Key,
        _state: gtk::gdk::ModifierType,
    ) -> bool {
        keyval == gtk::gdk::Key::Return || keyval == gtk::gdk::Key::KP_Enter
    }

    fn display(
        &self,
        _context: &sourceview5::CompletionContext,
        proposal: &sourceview5::CompletionProposal,
        cell: &sourceview5::CompletionCell,
    ) {
        let Some(proposal) = proposal.downcast_ref::<CompletionProposal>() else {
            return;
        };
        match cell.column() {
            sourceview5::CompletionColumn::TypedText => cell.set_text(Some(&proposal.label())),
            sourceview5::CompletionColumn::Comment => cell.set_text(Some(&proposal.details())),
            _ => {}
        }
    }

    fn activate(
        &self,
        context: &sourceview5::CompletionContext,
        proposal: &sourceview5::CompletionProposal,
    ) {
        if let Some(proposal) = proposal.downcast_ref::<CompletionProposal>() {
            super::CompletionProvider::activated(context, &proposal.label());
        }
    }

    fn refilter(&self, context: &sourceview5::CompletionContext, model: &gio::ListModel) {
        if let Some(model) = model.downcast_ref::<gtk::FilterListModel>() {
            model.set_filter(Some(&super::filter(&context.word())));
        }
    }

    fn populate_future(
        &self,
        context: &sourceview5::CompletionContext,
    ) -> Pin<Box<dyn Future<Output = Result<gio::ListModel, glib::Error>>>> {
        Box::pin(std::future::ready(Ok(self.obj().proposals(context))))
    }
}
