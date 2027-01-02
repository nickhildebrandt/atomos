// SPDX-License-Identifier: GPL-2.0-only

//! The line editor's `unsafe` (the Shell's block M3, `crates/atomos-aosh/src/reader/`):
//! four calls of the C library on a descriptor the reader holds as a
//! number, and the stack of the readers that are reading.
//!
//! fish 4.10.0 wrote these in its reader with `BorrowedFd::borrow_raw`,
//! `libc::tcsetattr` and an `UnsafeCell` of its own; here each is a
//! function that makes one call, or a type that holds one invariant, and
//! nothing else. No function here is `unsafe` to call. The preconditions
//! are named once, here, so that each `SAFETY:` comment says only which it
//! relies on, and each has a test that names it.
//!
//! - **RD-1** A descriptor handed in is a number the call reads and
//!   nothing more, borrowed (`BorrowedFd::borrow_raw`) for the one call
//!   where nix takes a borrowed descriptor: `read(2)`, `tcgetattr(3)`,
//!   `tcsetattr(3)` and `tcsetpgrp(3)` take any integer, and refuse one
//!   that names no open file with `EBADF` (one that names no terminal with
//!   `ENOTTY`), or act
//!   on the file it names -- never on memory of this process. Which file
//!   the number names is the caller's, as it was upstream's, which read
//!   its descriptors as numbers too: these calls take no ownership of a
//!   descriptor and close none, and a caller hands only a descriptor it
//!   holds or was given to read from (I/O safety is the caller's, as
//!   upstream's `BorrowedFd::borrow_raw` left it, not memory safety).
//! - **RD-2** The pointer handed to the C library points to memory this
//!   function borrows for the whole call, of the size the call names: the
//!   buffer `read(2)` fills, up to its length. (The terminal's settings go
//!   through nix, which owns the `struct termios` it hands the C library.)
//! - **RD-3** A [`ThreadStack`] is touched by one thread alone: it is
//!   neither `Send` nor `Sync` -- its items are raw pointers in an
//!   `UnsafeCell` -- so the compiler keeps it on the thread that made it,
//!   which keeps it in a `thread_local!`, and no two threads ever reach its
//!   items.
//! - **RD-4** An item of a [`ThreadStack`] is a box of its own, made by
//!   [`ThreadStack::push`] and freed by [`ThreadStack::pop`] or the stack's
//!   drop, exactly once; a reference [`ThreadStack::top`] gives lives while
//!   the item stays on the stack, and the caller uses one such reference
//!   at a time. The Shell holds this as upstream did: a reader is popped
//!   after its last use (`reader_pop`, `fake_scoped_reader`), and the
//!   reader that reads keeps the one reference while the builtins it runs
//!   reach the same reader again through the stack (`commandline`,
//!   `read`), which is the aliasing upstream's design relies on and the
//!   coordinator's list names (the Shell's ruling 6).

use std::cell::UnsafeCell;
use std::io;
use std::os::fd::{BorrowedFd, RawFd};

use nix::sys::termios::{self, SetArg, Termios};

/// The result of a call that says `-1` and sets `errno` on failure.
fn checked(answer: libc::c_int) -> Result<libc::c_int, io::Error> {
    if answer == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(answer)
    }
}

/// The descriptor `descriptor` borrowed for one call of nix's, or `EBADF`
/// where it is negative: such a number names no file, and `-1` is the one
/// number a `BorrowedFd` cannot hold, so it is refused here as the C
/// library refuses it.
fn borrowed(descriptor: RawFd) -> Result<BorrowedFd<'static>, io::Error> {
    if descriptor < 0 {
        return Err(io::Error::from_raw_os_error(libc::EBADF));
    }
    // SAFETY: RD-1 -- a number that is not negative, borrowed for the one
    // call it is handed to and closed by nobody here.
    Ok(unsafe { BorrowedFd::borrow_raw(descriptor) })
}

/// `read(2)` of the descriptor `descriptor` into `buffer`: the number of
/// bytes read, `0` at the end of the file.
///
/// # Errors
///
/// The error `read(2)` sets: `EINTR`, `EAGAIN`, `EBADF` and the rest.
pub fn read(descriptor: RawFd, buffer: &mut [u8]) -> Result<usize, io::Error> {
    // SAFETY: RD-1; RD-2 -- the buffer is borrowed mutably for the call,
    // and the call writes at most its length.
    let answer = unsafe { libc::read(descriptor, buffer.as_mut_ptr().cast(), buffer.len()) };
    if answer < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(answer.unsigned_abs())
}

/// `tcgetattr(3)` of the terminal `descriptor` names, through nix, which
/// gives the settings with their fields filled from the structure read.
///
/// # Errors
///
/// The error `tcgetattr(3)` sets: `ENOTTY` where it names no terminal,
/// `EBADF` where it names no open file.
pub fn terminal_attributes(descriptor: RawFd) -> Result<Termios, io::Error> {
    termios::tcgetattr(borrowed(descriptor)?).map_err(io::Error::from)
}

/// `tcsetattr(3)` of the terminal `descriptor` names, at once
/// (`TCSANOW`), through nix, which applies what was changed through the
/// settings' fields to the structure it hands the C library -- so that a
/// change made through a field is never dropped on the way.
///
/// # Errors
///
/// The error `tcsetattr(3)` sets: `EINTR`, `ENOTTY`, `EBADF` and the rest.
pub fn set_terminal_attributes(descriptor: RawFd, settings: &Termios) -> Result<(), io::Error> {
    termios::tcsetattr(borrowed(descriptor)?, SetArg::TCSANOW, settings).map_err(io::Error::from)
}

/// `tcsetpgrp(3)`: makes `group` the foreground process group of the
/// terminal `descriptor` names.
///
/// # Errors
///
/// The error `tcsetpgrp(3)` sets: `ENOTTY`, `EPERM`, `EBADF` and the rest.
pub fn set_terminal_foreground(descriptor: RawFd, group: libc::pid_t) -> Result<(), io::Error> {
    // SAFETY: RD-1 -- two integers, no pointer.
    checked(unsafe { libc::tcsetpgrp(descriptor, group) }).map(drop)
}

/// A stack of boxed items that one thread alone touches: the readers that
/// are reading, the newest on top.
///
/// It is neither `Send` nor `Sync` (RD-3): a thread keeps its own in a
/// `thread_local!`, leaked so that [`ThreadStack::top`] can give a
/// reference to the newest item that lives as long as the thread, which
/// the thread uses while the item stays on the stack (RD-4).
pub struct ThreadStack<T> {
    /// The items, each a box given up to a pointer by `push` and taken
    /// back by `pop` or the drop.
    items: UnsafeCell<Vec<*mut T>>,
}

impl<T> ThreadStack<T> {
    /// An empty stack.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            items: UnsafeCell::new(Vec::new()),
        }
    }

    /// The items, which only the thread that made the stack reaches (RD-3).
    fn items(&self) -> *mut Vec<*mut T> {
        self.items.get()
    }

    /// Puts `item` on top.
    pub fn push(&self, item: Box<T>) {
        let items = self.items();
        // SAFETY: RD-3 -- this thread's own vector, borrowed for this push
        // alone; RD-4 -- the box is given up to a pointer that `pop` or the
        // drop takes back.
        unsafe { (*items).push(Box::into_raw(item)) };
    }

    /// Takes the top item off, or none where the stack is empty.
    pub fn pop(&self) -> Option<Box<T>> {
        let items = self.items();
        // SAFETY: RD-3 -- this thread's own vector, borrowed for this pop
        // alone.
        let item = unsafe { (*items).pop() }?;
        // SAFETY: RD-4 -- the pointer was made by `Box::into_raw` in `push`
        // and leaves the stack here, so it is taken back exactly once.
        Some(unsafe { Box::from_raw(item) })
    }

    /// How many items the stack holds.
    #[must_use]
    pub fn len(&self) -> usize {
        let items = self.items();
        // SAFETY: RD-3 -- this thread's own vector, read for this call alone.
        unsafe { (*items).len() }
    }

    /// Whether the stack holds no item.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether any item, from the top down, answers `wanted`.
    ///
    /// `wanted` may reach the stack again: each item is read from the
    /// vector afresh by its place, with no borrow of the vector held while
    /// `wanted` runs, so a push or a pop inside it changes what is asked
    /// next and never leaves a pointer the stack no longer holds. The
    /// reference `wanted` is handed lives as RD-4 says.
    ///
    /// # Soundness
    ///
    /// This function is safe to call but not sound in every use: `wanted`
    /// is handed a `&T` while a `&mut T` to the same item that
    /// [`ThreadStack::top`] gave may be live (the reader that reads asks
    /// this through `reader_in_interactive_read` while it holds itself), and
    /// a `wanted` that pops the item it was handed and reads it afterwards
    /// reads freed memory. RD-4 is a precondition on the callers that no
    /// type enforces; it is upstream's design, kept, and tracked as the
    /// coordinator's finding (findings.tsv, severity high) with the brief
    /// `03-aoshreaderstack`, which closes it -- access through a closure or
    /// a checked guard -- before the Shell is on an image.
    pub fn any(&self, mut wanted: impl FnMut(&T) -> bool) -> bool {
        let mut unasked = self.len();
        while unasked > 0 {
            unasked -= 1;
            let items = self.items();
            // SAFETY: RD-3 -- this thread's own vector, read for this
            // statement alone, before `wanted` runs.
            let Some(item) = (unsafe { (&*items).get(unasked).copied() }) else {
                // `wanted` popped the items above this place.
                continue;
            };
            // SAFETY: RD-4 -- the pointer is on the stack now, so its box
            // is live.
            if wanted(unsafe { &*item }) {
                return true;
            }
        }
        false
    }

    /// The newest item, for as long as the stack lives, or none where it
    /// is empty: the caller uses it while the item stays on the stack, and
    /// one such reference at a time (RD-4).
    ///
    /// # Soundness
    ///
    /// This function is safe to call but not sound in every use: from safe
    /// code, two calls give two `&mut T` to one item, and a reference kept
    /// past a [`ThreadStack::pop`] of its item is a use after free. The
    /// Shell's reader relies on the first -- the builtins it runs reach the
    /// reader that reads through the stack while the read loop holds it --
    /// as upstream's design does. RD-4 is a precondition on the callers that
    /// no type enforces; it is tracked as the coordinator's finding
    /// (findings.tsv, severity high) with the brief `03-aoshreaderstack`,
    /// which closes it -- access through a closure or a checked guard, no
    /// `unsafe` back in the Shell's crates -- before the Shell is on an
    /// image.
    #[must_use]
    #[expect(
        clippy::mut_from_ref,
        reason = "the reader stack's one reference to the reader that reads, as upstream's (RD-4)"
    )]
    pub fn top(&'static self) -> Option<&'static mut T> {
        let items = self.items();
        // SAFETY: RD-3 -- this thread's own vector, read for this call alone.
        let item = unsafe { (*items).last().copied() }?;
        // SAFETY: RD-4 -- a live box of the stack, which stays allocated
        // until it is popped.
        Some(unsafe { &mut *item })
    }
}

impl<T> Default for ThreadStack<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> Drop for ThreadStack<T> {
    fn drop(&mut self) {
        for item in self.items.get_mut().drain(..) {
            // SAFETY: RD-4 -- each pointer was made by `Box::into_raw` in
            // `push` and is taken back here, once, as the stack ends.
            drop(unsafe { Box::from_raw(item) });
        }
    }
}

impl<T> std::fmt::Debug for ThreadStack<T> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ThreadStack")
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd, RawFd};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use nix::sys::termios::LocalFlags;

    use super::{
        ThreadStack, read, set_terminal_attributes, set_terminal_foreground, terminal_attributes,
    };

    /// A test's terminal: `openpty(3)`'s two ends, the controlling side and
    /// the side a program reads as its terminal.
    fn pseudo_terminal() -> (OwnedFd, OwnedFd) {
        let (mut controller, mut side) = (-1, -1);
        // SAFETY: RD-2 -- two integers of this frame the call writes the
        // descriptors into, and null for the name, the settings and the
        // size, which it then leaves as they are.
        let opened = unsafe {
            libc::openpty(
                &raw mut controller,
                &raw mut side,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
            )
        };
        assert_eq!(opened, 0, "openpty: {}", std::io::Error::last_os_error());
        // SAFETY: RD-1 -- both were just made by the call for this process,
        // and are owned by nothing else.
        unsafe { (OwnedFd::from_raw_fd(controller), OwnedFd::from_raw_fd(side)) }
    }

    /// Verifies: RD-1, RD-2, REQ-SHELL-288. Technique: partition. Oracle: specification.
    ///
    /// `read(2)` hands back exactly the bytes a pipe holds, up to the
    /// buffer's length, then the end of the file once the writer is gone.
    #[test]
    fn a_read_takes_what_a_pipe_holds_up_to_the_buffer_and_then_its_end() {
        let (reader, mut writer) = std::io::pipe().unwrap();
        writer.write_all(b"abcdef").unwrap();
        drop(writer);
        let mut buffer = [0_u8; 4];
        assert_eq!(read(reader.as_raw_fd(), &mut buffer).unwrap(), 4);
        assert_eq!(&buffer, b"abcd");
        assert_eq!(read(reader.as_raw_fd(), &mut buffer).unwrap(), 2);
        assert_eq!(&buffer[..2], b"ef");
        assert_eq!(read(reader.as_raw_fd(), &mut buffer).unwrap(), 0);
    }

    /// Verifies: RD-1, REQ-SHELL-288. Technique: partition. Oracle: specification.
    ///
    /// A number that names no open file is refused with `EBADF` by every
    /// call, and one that names a file but no terminal with `ENOTTY` by the
    /// terminal's calls (POSIX's `read`, `tcgetattr`, `tcsetattr`,
    /// `tcsetpgrp`).
    #[test]
    fn a_number_that_names_no_file_or_no_terminal_is_refused_by_its_call() {
        // Above every limit on descriptors, so never open; a closed
        // descriptor's number could be reused by a test beside this one.
        let closed = RawFd::MAX;
        let mut buffer = [0_u8; 1];
        let refused = |answer: std::io::Error| answer.raw_os_error();
        // A negative number, `-1` the descriptor a reader is given where it
        // has none, is refused as no open file too.
        for negative in [-1, RawFd::MIN] {
            assert_eq!(
                terminal_attributes(negative).map_err(refused).err(),
                Some(Some(libc::EBADF))
            );
            let settings = terminal_attributes(pseudo_terminal().1.as_raw_fd()).unwrap();
            assert_eq!(
                set_terminal_attributes(negative, &settings).map_err(refused),
                Err(Some(libc::EBADF))
            );
            assert_eq!(
                read(negative, &mut buffer).map_err(refused),
                Err(Some(libc::EBADF))
            );
        }
        assert_eq!(
            read(closed, &mut buffer).map_err(refused),
            Err(Some(libc::EBADF))
        );
        assert_eq!(
            terminal_attributes(closed).map_err(refused).err(),
            Some(Some(libc::EBADF))
        );
        let (pipe, _writer) = std::io::pipe().unwrap();
        let not_a_terminal = pipe.as_raw_fd();
        let settings = terminal_attributes(not_a_terminal).map_err(refused);
        assert_eq!(settings.err(), Some(Some(libc::ENOTTY)));
        let (_controller, side) = pseudo_terminal();
        let real = terminal_attributes(side.as_raw_fd()).unwrap();
        assert_eq!(
            set_terminal_attributes(not_a_terminal, &real).map_err(refused),
            Err(Some(libc::ENOTTY))
        );
        assert_eq!(
            set_terminal_foreground(not_a_terminal, 1).map_err(refused),
            Err(Some(libc::ENOTTY))
        );
    }

    /// Verifies: RD-1, REQ-SHELL-288. Technique: state-transition. Oracle: observation.
    ///
    /// A change made through the settings' fields alone is the one
    /// `tcgetattr(3)` reads back from the terminal after `tcsetattr(3)`:
    /// nothing changed through a field is dropped on the way.
    #[test]
    fn a_change_made_through_a_field_is_the_one_read_back_from_the_terminal() {
        let (_controller, side) = pseudo_terminal();
        let mut settings = terminal_attributes(side.as_raw_fd()).unwrap();
        settings.local_flags.toggle(LocalFlags::ECHO);
        let echo = settings.local_flags.contains(LocalFlags::ECHO);
        set_terminal_attributes(side.as_raw_fd(), &settings).unwrap();
        let read_back = terminal_attributes(side.as_raw_fd()).unwrap();
        assert_eq!(read_back.local_flags.contains(LocalFlags::ECHO), echo);
    }

    /// Verifies: RD-3, REQ-SHELL-288. Technique: partition. Oracle: specification.
    ///
    /// Each thread keeps a stack of its own in a `thread_local!`: what one
    /// thread pushes, another never sees on its stack.
    #[test]
    fn each_thread_keeps_a_stack_of_its_own_that_no_other_thread_sees() {
        thread_local! {
            static STACK: &'static ThreadStack<u32> = Box::leak(Box::new(ThreadStack::new()));
        }
        STACK.with(|stack| stack.push(Box::new(1)));
        let other = std::thread::spawn(|| {
            STACK.with(|stack| {
                let empty_at_first = stack.is_empty();
                stack.push(Box::new(2));
                (empty_at_first, stack.top().map(|item| *item))
            })
        });
        assert_eq!(other.join().unwrap(), (true, Some(2)));
        assert_eq!(
            STACK.with(|stack| (stack.len(), stack.top().map(|item| *item))),
            (1, Some(1))
        );
    }

    /// Verifies: RD-4, REQ-SHELL-288. Technique: state-transition. Oracle: invariant.
    ///
    /// The top is the newest item pushed and lives until it is popped; a
    /// popped item is handed back once, and the items left are dropped
    /// with the stack, each exactly once.
    #[test]
    fn the_top_is_the_newest_item_until_it_is_popped_and_each_is_freed_once() {
        static DROPPED: AtomicUsize = AtomicUsize::new(0);
        struct Counted(u32);
        impl Drop for Counted {
            fn drop(&mut self) {
                DROPPED.fetch_add(1, Ordering::SeqCst);
            }
        }
        let stack: &'static ThreadStack<Counted> = Box::leak(Box::new(ThreadStack::new()));
        assert!(stack.is_empty());
        assert!(stack.top().is_none());
        stack.push(Box::new(Counted(1)));
        stack.push(Box::new(Counted(2)));
        let top = stack.top().unwrap();
        assert_eq!(top.0, 2);
        top.0 = 3;
        assert!(stack.any(|item| item.0 == 3));
        assert!(stack.any(|item| item.0 == 1));
        assert!(!stack.any(|item| item.0 == 2));
        assert_eq!(stack.pop().map(|item| item.0), Some(3));
        assert_eq!(DROPPED.load(Ordering::SeqCst), 1);
        assert_eq!(stack.top().map(|item| item.0), Some(1));
        assert_eq!(stack.len(), 1);
        // SAFETY: RD-4 -- the leaked stack is taken back once, here, as its
        // last use, so that its drop frees the one item left.
        drop(unsafe { Box::from_raw(std::ptr::from_ref(stack).cast_mut()) });
        assert_eq!(DROPPED.load(Ordering::SeqCst), 2);
    }

    /// Verifies: RD-4, REQ-SHELL-288. Technique: state-transition. Oracle: invariant.
    ///
    /// The question `any` asks may push onto and pop off the stack it asks:
    /// the items above the asked one change, and every item asked is one
    /// still on the stack when it is asked.
    #[test]
    fn a_question_over_the_stack_may_push_and_pop_the_stack_it_asks() {
        let stack: &'static ThreadStack<u32> = Box::leak(Box::new(ThreadStack::new()));
        for item in 1..=3 {
            stack.push(Box::new(item));
        }
        let mut asked = Vec::new();
        let found = stack.any(|&item| {
            asked.push(item);
            if item == 3 {
                // Many pushes, so the vector grows into new memory.
                for pushed in 10..30 {
                    stack.push(Box::new(pushed));
                }
                for _ in 10..30 {
                    drop(stack.pop());
                }
                drop(stack.pop());
                drop(stack.pop());
            }
            false
        });
        assert!(!found);
        assert_eq!(asked, [3, 1]);
        assert_eq!(stack.len(), 1);
    }

    /// Verifies: RD-4, REQ-SHELL-288. Technique: partition. Oracle: specification.
    ///
    /// A stack made by default is as empty as a new one, and writes itself
    /// out by its type's name alone, never its items' addresses.
    #[test]
    fn a_default_stack_is_empty_and_writes_out_its_name_alone() {
        let stack: ThreadStack<u32> = ThreadStack::default();
        assert!(stack.is_empty());
        assert_eq!(stack.len(), 0);
        stack.push(Box::new(7));
        assert_eq!(format!("{stack:?}"), "ThreadStack { .. }");
    }
}
