// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! A dialog's answer, awaited: the program's own dialogs are asked as
//! `adw::AlertDialog::choose` is, the answer given when the person
//! confirms, and nothing when they close the dialog.

use std::cell::RefCell;
use std::future::Future;
use std::pin::Pin;

use adw::prelude::*;

/// What a dialog gives once the person answers or closes it.
pub type Chosen<T> = Pin<Box<dyn Future<Output = Option<T>>>>;

/// The one who awaits a dialog's answer.
type Awaiting<T> = Box<dyn FnOnce(Option<T>)>;

/// Where a dialog keeps the one who awaits its answer.
pub struct Answer<T>(RefCell<Option<Awaiting<T>>>);

impl<T> Default for Answer<T> {
    fn default() -> Self {
        Self(RefCell::new(None))
    }
}

impl<T> std::fmt::Debug for Answer<T> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_tuple("Answer")
            .field(&self.0.borrow().is_some())
            .finish()
    }
}

impl<T> Answer<T> {
    /// Hands `given` to the one who awaits it, once: later answers, such
    /// as the closing after a confirmation, go nowhere.
    pub fn give(&self, given: Option<T>) {
        let done = self.0.take();
        if let Some(done) = done {
            done(given);
        }
    }
}

/// Makes closing `dialog` answer nothing; `answer` finds its answer.
pub fn closes<D, T>(dialog: &D, answer: fn(&D) -> &Answer<T>)
where
    D: IsA<adw::Dialog>,
    T: 'static,
{
    dialog.connect_closed(move |dialog| answer(dialog).give(None));
}

/// Shows `dialog` over `parent`, and gives its answer.
pub fn asked<D, T>(
    dialog: &D,
    parent: &impl IsA<gtk::Widget>,
    answer: fn(&D) -> &Answer<T>,
) -> Chosen<T>
where
    D: IsA<adw::Dialog>,
    T: 'static,
{
    let parent = parent.clone().upcast::<gtk::Widget>();
    Box::pin(gio::GioFuture::new(dialog, move |dialog: &D, _, result| {
        answer(dialog)
            .0
            .replace(Some(Box::new(move |given| result.resolve(given))));
        dialog.present(Some(&parent));
    }))
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::rc::Rc;

    use super::Answer;

    #[test]
    fn an_answer_is_given_once_and_says_whether_it_waits() {
        let answer = Answer::<u8>::default();
        assert_eq!(format!("{answer:?}"), "Answer(false)");
        answer.give(Some(1));
        let given = Rc::new(Cell::new(None));
        let held = given.clone();
        answer
            .0
            .replace(Some(Box::new(move |value| held.set(Some(value)))));
        assert_eq!(format!("{answer:?}"), "Answer(true)");
        answer.give(Some(2));
        answer.give(Some(3));
        assert_eq!(given.get(), Some(Some(2)));
    }
}
