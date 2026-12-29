// SPDX-License-Identifier: GPL-2.0-only

//! A reference into a value an [`Arc`] owns, held together with the `Arc`
//! so that the two live exactly as long as each other: what the Shell keeps
//! of a parsed script while a job, a function or a block of it runs -- the
//! node, and the script it is a node of (block M4, the language; fish kept
//! it as a raw pointer beside the script, `parse_tree.rs`'s `NodeRef`).
//!
//! A [`Projection`] is made in safe code only, and the three ways that
//! make one each guarantee that its target is borrowed from its owner, or
//! lives for the whole program. Both hold because the owner's type and the
//! target's type are `'static` -- they borrow nothing -- as yoke asks of
//! its carts and yokeables for the same reason: a type that borrows lets
//! the compiler infer bounds no closure wrote. A target `&'y i32`, say,
//! makes `&'a &'y i32` imply `'y: 'a`, so a selection could return a
//! reference to a local of the caller, and an owner contravariant in `'y`
//! would let a brand take one and then be named with `'static` (the two
//! refused cases in the crate's documentation):
//!
//! - [`Projection::new`] and [`Projection::map`] take a selection of every
//!   lifetime, `for<'a> FnOnce(&'a O) -> &'a T`, which, with `O` and `T`
//!   `'static`, can return only what it borrowed from the value it is
//!   handed, or a `'static` value.
//! - [`Projection::within`] and [`Brand::within`] lend the owner, or the
//!   target, for a lifetime `'b` the closure cannot name outside itself,
//!   together with a [`Brand`] of that lifetime; [`Brand::project`] takes
//!   only a reference of exactly `'b` to a `'static` type, which, the
//!   owner's type borrowing nothing, nothing but the lent value, what it
//!   holds, and a `'static` value outlives. The brand lends the
//!   value the `Arc` owns, never the `Arc` itself ([`Brand::owner`]): a
//!   reference to the handle would be of `'b` too, yet the handle may be
//!   gone while the allocation lives on. The brand is invariant in `'b`, so
//!   a brand of one owner never takes a reference into another.
//!
//! The preconditions the `// SAFETY:` comments below name:
//!
//! - **PR-1** A projection's target is reachable from its owner through
//!   shared references alone, or is `'static` (by the three ways above,
//!   with the owner's type and the target's type `'static`).
//! - **PR-2** The owner neither moves, nor is freed, nor is borrowed
//!   mutably while a projection of it exists: the projection holds one
//!   strong count of the `Arc`, whose allocation never moves; it hands out
//!   no `&mut Arc`, and `Arc::get_mut`, `Arc::try_unwrap` and
//!   `Arc::into_inner` on another count fail while it holds its own.
//!   Interior mutability cannot undo PR-1: a reference safe code borrows
//!   through a `RefCell` or a `Mutex` lives no longer than its guard, so it
//!   can be no projection's target.
//! - **PR-3** A projection is an `Arc<O>` and a `&T` held together, so it
//!   may go to or be shared with another thread exactly when both may:
//!   `O: Send + Sync` and `T: Sync`.

use std::fmt;
use std::marker::PhantomData;
use std::ops::Deref;
use std::ptr::NonNull;
use std::sync::Arc;

/// A reference to a `T` inside the value an `Arc<O>` owns, together with
/// the `Arc`; it reads as a `&T` ([`Deref`]) for as long as it lives.
pub struct Projection<O: ?Sized + 'static, T: ?Sized + 'static> {
    /// The owner, one strong count of it held (PR-2).
    owner: Arc<O>,
    /// The target, borrowed from the owner or `'static` (PR-1).
    target: NonNull<T>,
}

impl<O: ?Sized + 'static, T: ?Sized + 'static> Projection<O, T> {
    /// The projection of `owner` onto what `select` borrows from it.
    pub fn new(owner: Arc<O>, select: impl for<'a> FnOnce(&'a O) -> &'a T) -> Self {
        let target = NonNull::from(select(&owner));
        Projection { owner, target }
    }

    /// The projection of the same owner onto what `select` borrows from
    /// this projection's target.
    #[must_use]
    pub fn map<U: ?Sized + 'static>(
        &self,
        select: impl for<'a> FnOnce(&'a T) -> &'a U,
    ) -> Projection<O, U> {
        Projection {
            owner: Arc::clone(&self.owner),
            target: NonNull::from(select(self)),
        }
    }

    /// The owner.
    #[must_use]
    pub fn owner(&self) -> &Arc<O> {
        &self.owner
    }

    /// Runs `body` with the target and a [`Brand`] of the same owner,
    /// both of a lifetime `body` cannot name outside itself, and answers
    /// what `body` answers: within `body`, [`Brand::project`] makes a
    /// projection of anything borrowed from the target.
    pub fn within<R>(&self, body: impl for<'b> FnOnce(Brand<'b, O>, &'b T) -> R) -> R {
        body(Brand::of(&self.owner), self)
    }
}

impl<O: ?Sized + 'static, T: ?Sized + 'static> Clone for Projection<O, T> {
    fn clone(&self) -> Self {
        Projection {
            owner: Arc::clone(&self.owner),
            target: self.target,
        }
    }
}

impl<O: ?Sized + 'static, T: ?Sized + 'static> Deref for Projection<O, T> {
    type Target = T;

    fn deref(&self) -> &T {
        // SAFETY: PR-1: the target was borrowed from the owner, or is
        // 'static; PR-2: the owner this projection holds a count of has not
        // moved, been freed or been borrowed mutably since, so the borrow is
        // as valid as when it was made, for as long as `self` is borrowed.
        // Violated, this would read freed or changed memory.
        unsafe { self.target.as_ref() }
    }
}

impl<O: ?Sized + 'static, T: ?Sized + fmt::Debug + 'static> fmt::Debug for Projection<O, T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_tuple("Projection").field(&&**self).finish()
    }
}

// SAFETY: PR-3: a projection gives another thread an `Arc<O>`, which may go
// there when `O: Send + Sync`, and a `&T`, which may when `T: Sync`; it holds
// nothing else. Violated, a `T` that is not `Sync` would be read from two
// threads at once.
unsafe impl<O: ?Sized + Send + Sync + 'static, T: ?Sized + Sync + 'static> Send
    for Projection<O, T>
{
}

// SAFETY: PR-3: a shared projection hands out `&Arc<O>` and `&T` alone,
// shareable under the same bounds as for `Send`. Violated, as for `Send`.
unsafe impl<O: ?Sized + Send + Sync + 'static, T: ?Sized + Sync + 'static> Sync
    for Projection<O, T>
{
}

/// The owner of a [`Projection`] lent for the lifetime `'b`, which no code
/// outside the closure it is lent to can name: it makes projections of
/// references of exactly that lifetime.
pub struct Brand<'b, O: ?Sized + 'static> {
    /// The owner lent.
    owner: &'b Arc<O>,
    /// Makes the brand invariant in `'b`, so that it is never shortened to
    /// a lifetime another value's borrow outlives too.
    invariant: PhantomData<fn(&'b ()) -> &'b ()>,
}

impl<'b, O: ?Sized + 'static> Brand<'b, O> {
    /// The brand of `owner` for the lifetime of its borrow; private, so
    /// that a brand is made only where its lifetime is the closure's own.
    fn of(owner: &'b Arc<O>) -> Self {
        Brand {
            owner,
            invariant: PhantomData,
        }
    }

    /// Runs `body` with `owner` lent and its [`Brand`], of a lifetime
    /// `body` cannot name outside itself, and answers what `body` answers.
    pub fn within<R>(owner: &Arc<O>, body: impl for<'c> FnOnce(Brand<'c, O>, &'c O) -> R) -> R {
        body(Brand::of(owner), owner)
    }

    /// The projection of the lent owner onto `target`, which, of the
    /// brand's own lifetime and of a type that borrows nothing, is borrowed
    /// from the owner or `'static`.
    #[must_use]
    pub fn project<T: ?Sized + 'static>(&self, target: &'b T) -> Projection<O, T> {
        Projection {
            owner: Arc::clone(self.owner),
            target: NonNull::from(target),
        }
    }

    /// The value the lent owner owns -- never the `Arc` handle, which
    /// may be gone while the allocation lives on (PR-1).
    #[must_use]
    pub fn owner(&self) -> &'b O {
        self.owner
    }
}

impl<O: ?Sized + 'static> Clone for Brand<'_, O> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<O: ?Sized + 'static> Copy for Brand<'_, O> {}

impl<O: ?Sized + 'static> fmt::Debug for Brand<'_, O> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Brand").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::sync::Arc;

    use super::{Brand, Projection};

    /// An owner as the Shell's parsed script is one: a text, and a tree
    /// of values on the heap.
    #[derive(Debug)]
    #[expect(
        clippy::vec_box,
        reason = "each statement on a heap of its own, as the Shell's syntax tree holds its nodes"
    )]
    struct Script {
        text: String,
        statements: Vec<Box<Statement>>,
    }

    #[derive(Debug, PartialEq)]
    struct Statement {
        words: Vec<String>,
    }

    fn script() -> Arc<Script> {
        Arc::new(Script {
            text: "echo a; echo b".to_owned(),
            statements: vec![
                Box::new(Statement {
                    words: vec!["echo".to_owned(), "a".to_owned()],
                }),
                Box::new(Statement {
                    words: vec!["echo".to_owned(), "b".to_owned()],
                }),
            ],
        })
    }

    static KEYWORD: &str = "end";

    /// Verifies: REQ-SHELL-3, PR-2. Technique: scenario. Oracle: specification.
    #[test]
    fn a_projection_reads_its_target_after_every_other_count_of_its_owner_is_gone() {
        let owner = script();
        let second = Projection::new(Arc::clone(&owner), |script| &*script.statements[1]);
        drop(owner);
        assert_eq!(Arc::strong_count(second.owner()), 1);
        assert_eq!(second.words, ["echo", "b"]);
    }

    /// Verifies: REQ-SHELL-3, PR-1. Technique: scenario. Oracle: specification.
    #[test]
    fn a_mapped_projection_reads_what_the_selection_borrowed_from_the_target() {
        let first = Projection::new(script(), |script| &*script.statements[0]);
        let word = first.map(|statement| statement.words[1].as_str());
        drop(first);
        assert_eq!(&*word, "a");
        assert_eq!(word.owner().text, "echo a; echo b");
    }

    /// Verifies: REQ-SHELL-3, PR-1. Technique: partition. Oracle: specification.
    #[test]
    fn a_projection_onto_a_static_value_reads_it() {
        let keyword = Projection::new(script(), |_| KEYWORD);
        assert_eq!(&*keyword, "end");
    }

    /// Verifies: REQ-SHELL-3, PR-1. Technique: scenario. Oracle: specification.
    #[test]
    fn a_brand_projects_what_was_borrowed_from_the_lent_target() {
        let all = Projection::new(script(), |script| script.statements.as_slice());
        let last = all.within(|brand, statements| brand.project(&*statements[1]));
        drop(all);
        assert_eq!(last.words, ["echo", "b"]);
    }

    /// Verifies: REQ-SHELL-3, PR-1. Technique: scenario. Oracle: specification.
    #[test]
    fn a_brand_of_an_owner_projects_what_was_borrowed_from_it_and_lends_the_owner() {
        let owner = script();
        let (text, count, lent) = Brand::within(&owner, |brand, script| {
            let text = brand.project(script.text.as_str());
            (
                text,
                Arc::strong_count(&owner),
                std::ptr::eq(brand.owner(), script),
            )
        });
        assert_eq!(count, 2, "the owner's own count and the projection's");
        assert!(lent, "the brand lends the value the Arc owns");
        drop(owner);
        assert_eq!(&*text, "echo a; echo b");
    }

    /// Verifies: REQ-SHELL-3, PR-1. Technique: boundary. Oracle: specification.
    ///
    /// PR-1: what a brand lends as its owner is the value in the
    /// allocation, not the `Arc` handle it was lent through, so a projection
    /// of it reads on after the handle is gone.
    #[test]
    fn a_projection_of_the_lent_owner_outlives_the_handle_it_was_lent_through() {
        let whole = {
            let first = Projection::new(script(), |script| &*script.statements[0]);
            let whole = first.within(|brand, _| brand.project(brand.owner()));
            drop(first);
            whole
        };
        assert_eq!(Arc::strong_count(whole.owner()), 1);
        assert_eq!(whole.text, "echo a; echo b");
        let handle = script();
        let again = Brand::within(&handle, |brand, _| brand.project(brand.owner()));
        drop(handle);
        assert_eq!(again.statements[1].words, ["echo", "b"]);
    }

    /// Verifies: REQ-SHELL-3. Technique: partition. Oracle: specification.
    ///
    /// A brand is copied, or cloned, as the shared borrow it stands for:
    /// the copy lends the same owner.
    #[test]
    #[expect(
        clippy::clone_on_copy,
        reason = "the brand's Clone impl is what this test calls"
    )]
    fn a_cloned_brand_lends_the_same_owner() {
        let owner = script();
        let same = Brand::within(&owner, |brand, script| {
            let cloned = <Brand<'_, Script> as Clone>::clone(&brand);
            let copied = brand;
            std::ptr::eq(cloned.owner(), script) && std::ptr::eq(copied.owner(), script)
        });
        assert!(same);
    }

    /// Verifies: REQ-SHELL-3, PR-2. Technique: boundary. Oracle: specification.
    #[test]
    fn a_cloned_projection_holds_a_count_of_its_own() {
        let first = Projection::new(script(), |script| &*script.statements[0]);
        let copy = first.clone();
        assert_eq!(Arc::strong_count(first.owner()), 2);
        drop(first);
        assert_eq!(Arc::strong_count(copy.owner()), 1);
        assert_eq!(copy.words, ["echo", "a"]);
    }

    /// Verifies: REQ-SHELL-3, PR-2. Technique: decision-table. Oracle: specification.
    ///
    /// PR-2: while a projection holds its count, no other count of the
    /// owner can be borrowed mutably or taken apart.
    #[test]
    fn an_owner_with_a_projection_is_neither_mutable_nor_unwrapped_elsewhere() {
        let mut owner = script();
        let first = Projection::new(Arc::clone(&owner), |script| &*script.statements[0]);
        assert!(Arc::get_mut(&mut owner).is_none());
        let owner = Arc::try_unwrap(owner).expect_err("a projection holds a second count");
        assert!(Arc::into_inner(owner).is_none());
        assert_eq!(first.words, ["echo", "a"]);
    }

    /// Verifies: REQ-SHELL-3, PR-2. Technique: partition. Oracle: specification.
    ///
    /// PR-2: a reference borrowed through interior mutability lives no
    /// longer than its guard, so what a projection takes from such an owner
    /// is the cell itself, and the cell's own rules then hold.
    #[test]
    fn a_projection_into_a_cell_reaches_its_content_only_through_the_cell() {
        #[expect(
            clippy::arc_with_non_send_sync,
            reason = "an owner with interior mutability, on one thread, is the case under test"
        )]
        let owner = Arc::new(RefCell::new(vec![1, 2]));
        let cell = Projection::new(owner, |cell| cell);
        cell.borrow_mut().push(3);
        assert_eq!(*cell.borrow(), [1, 2, 3]);
    }

    /// Verifies: REQ-SHELL-3, PR-3. Technique: scenario. Oracle: observation.
    ///
    /// PR-3: a projection of a `Send + Sync` owner onto a `Sync` target
    /// moves to another thread and reads there.
    #[test]
    fn a_projection_moves_to_another_thread_and_reads_there() {
        let second = Projection::new(script(), |script| &*script.statements[1]);
        let shared = second.clone();
        let words = std::thread::spawn(move || shared.words.join(" "))
            .join()
            .expect("the reading thread ends without a panic");
        assert_eq!(words, "echo b");
        assert_eq!(Arc::strong_count(second.owner()), 1);
    }

    /// Verifies: REQ-SHELL-3. Technique: partition. Oracle: specification.
    #[test]
    fn a_projection_and_a_brand_say_what_they_hold_in_debug() {
        let first = Projection::new(script(), |script| &*script.statements[0]);
        assert_eq!(
            format!("{first:?}"),
            "Projection(Statement { words: [\"echo\", \"a\"] })"
        );
        let said = first.within(|brand, _| format!("{brand:?}"));
        assert_eq!(said, "Brand { .. }");
    }
}
