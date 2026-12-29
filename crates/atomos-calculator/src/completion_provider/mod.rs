// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `src/math-display.vala`; ported to Rust, one type of three kinds,
//! the currencies' provider not ported.
//!
//! The display's completion of a name being typed: the built-in keywords,
//! the functions and the variables, each a provider of its own (GNOME
//! Calculator's `BuiltinCompletionProvider`,
//! `FunctionCompletionProvider` and `VariableCompletionProvider`,
//! `src/math-display.vala`; its currencies' providers are not ported). One
//! type, of three kinds, where upstream had a class each.

mod imp;

use gtk::prelude::*;
use gtk::subclass::prelude::*;

use crate::completion_proposal::CompletionProposal;
use crate::equation::Equation;
use crate::messages::{self, translated};

/// What a provider proposes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Kind {
    /// The conversion keywords, `in` and `to`.
    #[default]
    Builtin,
    /// The functions, built in and defined.
    Function,
    /// The variables.
    Variable,
}

impl Kind {
    /// The name the settings' `enabled-completions` gives the kind.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Builtin => "builtin",
            Self::Function => "function",
            Self::Variable => "variable",
        }
    }

    /// The kinds, in the order upstream adds them.
    pub const ALL: [Self; 3] = [Self::Builtin, Self::Function, Self::Variable];

    /// Where the kind's proposals stand in the list, as upstream.
    fn priority(self) -> i32 {
        match self {
            Self::Builtin => 4,
            Self::Function => 0,
            Self::Variable => 3,
        }
    }
}

glib::wrapper! {
    /// A provider of the display's completion.
    pub struct CompletionProvider(ObjectSubclass<imp::CompletionProvider>)
        @implements sourceview5::CompletionProvider;
}

impl CompletionProvider {
    /// A provider of a kind, for an equation.
    #[must_use]
    pub fn new(kind: Kind, equation: &Equation) -> Self {
        let provider: Self = glib::Object::new();
        provider.imp().kind.set(kind);
        let _ = provider.imp().equation.set(equation.downgrade());
        provider
    }

    /// What the provider's list is titled.
    fn title(&self) -> String {
        translated(match self.imp().kind.get() {
            Kind::Builtin => messages::BUILT_IN_KEYWORDS,
            Kind::Function => messages::DEFINED_FUNCTIONS,
            Kind::Variable => messages::DEFINED_VARIABLES,
        })
    }

    /// The proposals for the word being typed.
    fn proposals(&self, context: &sourceview5::CompletionContext) -> gio::ListModel {
        let store = gio::ListStore::new::<CompletionProposal>();
        let typed: String = context
            .bounds()
            .map_or_else(String::new, |(start, end)| start.slice(&end).into());
        let equation = self.imp().equation.get().and_then(glib::WeakRef::upgrade);
        for (label, details) in matches(self.imp().kind.get(), &typed, equation.as_ref()) {
            store.append(&CompletionProposal::new(&label, &details));
        }
        gtk::FilterListModel::new(Some(store), Some(filter(&context.word()))).upcast()
    }

    /// Completes the word typed with the proposal's rest; a function's
    /// brackets take the cursor.
    fn activated(context: &sourceview5::CompletionContext, proposed: &str) {
        let Some((start, mut end)) = context.bounds() else {
            return;
        };
        let typed: String = start.slice(&end).into();
        let buffer = end.buffer();
        // The equation rewrites the buffer from its editor on every
        // insertion, which invalidates each iterator: the word's end is
        // kept as an offset.
        let mut word_end = end.offset();
        if proposed.to_lowercase().starts_with(&typed.to_lowercase()) {
            let rest: String = proposed.chars().skip(typed.chars().count()).collect();
            buffer.insert(&mut end, &rest);
            word_end += i32::try_from(rest.chars().count()).unwrap_or(0);
        }
        if proposed.ends_with("()") {
            buffer.place_cursor(&buffer.iter_at_offset(word_end - 1));
        }
    }
}

/// The proposals of a kind for a typed prefix: each a word and what it is.
#[must_use]
pub fn matches(kind: Kind, typed: &str, equation: Option<&Equation>) -> Vec<(String, String)> {
    match kind {
        Kind::Builtin => [messages::IN, messages::TO]
            .into_iter()
            .map(translated)
            .filter(|keyword| keyword.to_lowercase().starts_with(&typed.to_lowercase()))
            .map(|keyword| (keyword.clone(), keyword))
            .collect(),
        Kind::Function => equation.map_or_else(Vec::new, |equation| {
            equation.with_editor(|editor| editor.function_completions(typed))
        }),
        Kind::Variable => equation.map_or_else(Vec::new, |equation| {
            let found = equation.with_editor(|editor| editor.variable_completions(typed));
            found
                .into_iter()
                .map(|(name, value)| {
                    let details = format!(
                        "{name}={}",
                        equation.written(&value, equation.number_base())
                    );
                    (name, details)
                })
                .collect()
        }),
    }
}

/// The filter of proposals beginning with a word, in any case.
fn filter(word: &str) -> gtk::StringFilter {
    let filter = gtk::StringFilter::new(Some(gtk::PropertyExpression::new(
        CompletionProposal::static_type(),
        None::<&gtk::Expression>,
        "label",
    )));
    filter.set_match_mode(gtk::StringFilterMatchMode::Prefix);
    filter.set_ignore_case(true);
    filter.set_search(Some(word));
    filter
}
