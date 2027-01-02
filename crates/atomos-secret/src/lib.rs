// SPDX-License-Identifier: MIT OR Apache-2.0

//! A secret in memory, the one way: the box every secret of atomos's own is
//! held in ([`SecretBox`], decision 0156), the key every seal and derivation
//! takes ([`Key`]), a secret of any length ([`Bytes`]), a secret text
//! ([`SecretString`]) and a secret that grows as it is written
//! ([`Buffer`]) -- each in secret memory, wiped when it goes and never
//! printed (decision 0074) --, secret bytes read in place up to a bound
//! ([`Bounded`]), wiped as it grows and when it goes and never printed,
//! the one reader of a credential systemd hands a service and of a key
//! of a fixed length ([`credential`]), opened through no link and judged by
//! its open descriptor, and the one way a secret goes from one process to
//! another, in a file of secret memory ([`handover`]).
//!
//! **Secret memory** is memory the kernel itself does not map:
//! `memfd_secret(2)`'s, which `atomos_syscall_process::memory` makes and
//! shares out (decision 0156, its amendment of 2026-12-27). Neither root
//! nor the kernel reads a secret there -- not through `/proc/<pid>/mem`,
//! `ptrace` or `/proc/kcore` --; it is never swapped and never in a core
//! dump. A secret is copied into it as it is made, and whatever it was
//! made from -- a box, a text, a vector -- is wiped as it is taken. Where a
//! program can have no secret memory -- a kernel without the call, a
//! system call filter that refuses it, the memory-lock limit reached -- it
//! ends, saying why, as it would where it could have no memory at all: a
//! secret is never kept in ordinary memory in its place. Every unit of
//! atomos allows the call and has the limit that holds its secrets.
//!
//! One exception, written here once (archreview-r105 R105-14): a key
//! derived from a passphrase by Argon2id (`atomos_openssl::kdf::argon2id`)
//! hands OpenSSL the passphrase, which copies it on its ordinary heap --
//! into the parameters it is handed, wiped as the derivation returns, and
//! into the derivation's context, wiped as soon as its first hash is made
//! (`early_clean`, archreview-r112 R112-9), long before its memory-hard
//! passes end. No secure heap of OpenSSL's holds them instead: measured,
//! one costs nothing but protects little more, and
//! `CRYPTO_secure_malloc_init` cannot lock its arena under the 8 MiB
//! `RLIMIT_MEMLOCK` of atomos's units.
//!
//! **A secret is its process's alone, never a forked child's.** Secret
//! memory is withheld from a forked child (`MADV_DONTFORK`), and so is the
//! shared region a process's secrets are cut of: a child that a `fork(2)`
//! without an `exec` left running this program's code would find every
//! secret its parent made gone, and the next secret it made would be cut
//! of the parent's region -- a fault at its first touch (archreview-r124
//! R124-6, measured in the one place atomos ran so: AFL's fork server,
//! whose children run a fuzz target's inputs). No program atomos ships
//! does -- a fuzz target's harness, which AFL forks, makes its secrets in
//! the child (`fuzz/src/lib.rs`, C-FUZZ-1) --: every process that runs the
//! product's code is a program executed anew, so its secret memory starts
//! empty. A program is started by `pidfd_spawn`,
//! whose child shares the parent's memory until it executes the program,
//! or by the standard library's `Command`, whose child runs nothing of the
//! program's before it executes; `fork`, `vfork`, `forkpty` and `clone`
//! are refused by their resolved paths everywhere but `atomos-syscall`'s
//! raw module (CONTRIBUTING §3's enforcement, the rows of
//! `ci/owners.tsv`), their system-call numbers by rule C-PROCESS-2 (§3
//! starters), and a closure run between a fork and its `exec`
//! (`CommandExt::pre_exec`) by the `unsafe` it needs, which the crates
//! that start programs forbid. A process that forks and runs on without an
//! `exec` -- decision 0298's development environments, once they are
//! built: the environment's init, which forks the environment's first
//! process and executes nothing, and `atomos-environment enter` and `run`,
//! whose child waits to be placed in its unit before it executes the
//! command -- makes or holds no secret before its fork, and its child
//! makes none before it executes.
//!
//! A [`SecretBox`] holds one of three forms ([`Form`]): an array of bytes or
//! of another plain integer, bytes of any length, or text. It is read only
//! by naming [`SecretBox::expose_secret`], which a review finds by that
//! word. It has no `Clone` but for a text, no `Display`, no `PartialEq` --
//! secrets are compared in constant time, two of them as they are held by
//! `atomos_cryptography::secret::equal_held` -- and a `Debug` that says the
//! type and nothing of the value.
//!
//! This crate is a leaf on `zeroize`, `atomos-error` and
//! atomos-syscall-process -- its secret memory, and the `openat(2)` and
//! its flags a credential is opened by -- on no OpenSSL, so that every
//! crate holds its secrets in the same type: PID 1's system calls, the
//! login daemon and the polkit agent, which link no OpenSSL, as much as the
//! vault. It is the one crate that depends on `zeroize` (`deny.toml`): no
//! other can hold a secret in `Zeroizing`, so every secret is one of these
//! types by construction, and a buffer is wiped in place through
//! [`Zeroize`].

#![forbid(unsafe_code)]

mod buffer;
pub mod credential;
pub mod handover;

use std::fmt;
use std::os::fd::AsFd as _;

use atomos_syscall_process::memory::{self, SecretArray, SecretText};

pub use buffer::Buffer;
/// The longest secret handed over ([`handover`]) and why a file handed
/// over was not taken: the secret memory's own, re-exported so that a
/// program that hands a secret over names atomos-secret alone, never the
/// system-call crate beneath it.
pub use memory::{LONGEST_HANDED, Unhanded};
/// The trait a buffer is wiped in place with (`buffer.zeroize()`):
/// zeroize's own, re-exported because this crate is the one that depends on
/// zeroize (decision 0156; `deny.toml`), so that no other crate names its
/// `Zeroizing`, a second secret type.
pub use zeroize::Zeroize;

/// How long a key is, in bytes: 256 bits, the one size every seal and
/// derivation of atomos's own uses.
pub const KEY: usize = 32;

/// A secret, kept in secret memory, wiped when it goes and never printed.
pub struct SecretBox<S: Form + ?Sized> {
    /// The secret memory it is kept in.
    kept: S::Memory,
}

/// A key of [`KEY`] bytes, wiped when it goes and never printed.
pub type Key = SecretBox<[u8; KEY]>;

/// Secret bytes of any length, wiped when they go and never printed.
pub type Bytes = SecretBox<[u8]>;

/// A secret text -- a passphrase, a password, a token -- wiped when it goes
/// and never printed.
pub type SecretString = SecretBox<str>;

/// A form a secret is kept in: an array of bytes or of another plain
/// integer (`[u8; N]`, `[u16; N]`), bytes of any length (`[u8]`) or text
/// (`str`), each lent from the secret memory of its own kind. Implemented
/// here alone.
pub trait Form: Zeroize + sealed::Sealed {
    /// The secret memory a secret of this form is kept in.
    #[doc(hidden)]
    type Memory: fmt::Debug;

    /// `secret`, copied into secret memory of its own.
    #[doc(hidden)]
    fn copied(secret: &Self) -> Result<Self::Memory, memory::Error>;

    /// The secret, lent from its memory.
    #[doc(hidden)]
    fn lent(memory: &Self::Memory) -> &Self;

    /// The secret, lent from its memory to be written.
    #[doc(hidden)]
    fn lent_mut(memory: &mut Self::Memory) -> &mut Self;
}

impl<T: memory::Plain + Zeroize, const N: usize> Form for [T; N] {
    type Memory = SecretArray<T, N>;

    fn copied(secret: &Self) -> Result<Self::Memory, memory::Error> {
        let mut memory = SecretArray::new()?;
        memory.array_mut().copy_from_slice(secret);
        Ok(memory)
    }

    fn lent(memory: &Self::Memory) -> &Self {
        memory.array()
    }

    fn lent_mut(memory: &mut Self::Memory) -> &mut Self {
        memory.array_mut()
    }
}

impl Form for [u8] {
    /// A buffer's, so that the bytes a [`Buffer`] was written with become
    /// [`Bytes`] where they lie.
    type Memory = Buffer;

    fn copied(secret: &Self) -> Result<Self::Memory, memory::Error> {
        let mut memory = Buffer::made(secret.len())?;
        memory.extend_from_slice(secret);
        Ok(memory)
    }

    fn lent(memory: &Self::Memory) -> &Self {
        memory.expose_secret()
    }

    fn lent_mut(memory: &mut Self::Memory) -> &mut Self {
        memory.expose_secret_mut()
    }
}

impl Form for str {
    type Memory = SecretText;

    fn copied(secret: &Self) -> Result<Self::Memory, memory::Error> {
        SecretText::copied(secret)
    }

    fn lent(memory: &Self::Memory) -> &Self {
        memory.text()
    }

    fn lent_mut(memory: &mut Self::Memory) -> &mut Self {
        memory.text_mut()
    }
}

/// The forms are this crate's alone: a form is a kind of secret memory.
mod sealed {
    /// Implemented for the three forms alone.
    pub trait Sealed {}
    impl<T: atomos_syscall_process::memory::Plain, const N: usize> Sealed for [T; N] {}
    impl Sealed for [u8] {}
    impl Sealed for str {}
}

/// `made`, or the program ended saying why secret memory could not be had,
/// as it ends where it can have no memory at all (decision 0156's
/// amendment of 2026-12-27): its units allow the call and give the limit,
/// so a program without it is one whose unit is wrong, and a secret is
/// never kept in ordinary memory in its place.
pub(crate) fn kept<T>(made: Result<T, memory::Error>) -> T {
    match made {
        Ok(memory) => memory,
        Err(error) => panic!("a secret could not be kept: {}", said(&error)),
    }
}

/// `error` and every cause beneath it, each after a colon.
fn said(error: &dyn std::error::Error) -> String {
    let mut whole = error.to_string();
    let mut cause = error.source();
    while let Some(beneath) = cause {
        whole.push_str(": ");
        whole.push_str(&beneath.to_string());
        cause = beneath.source();
    }
    whole
}

impl<S: Form + ?Sized> SecretBox<S> {
    /// `secret`, copied into secret memory, and its box wiped as it goes.
    #[must_use]
    pub fn new(mut secret: Box<S>) -> Self {
        let kept = Self::copied(&secret);
        Zeroize::zeroize(&mut *secret);
        kept
    }

    /// `secret`, copied into secret memory; what it was copied from is the
    /// caller's to wipe.
    #[must_use]
    pub fn copied(secret: &S) -> Self {
        Self {
            kept: kept(S::copied(secret)),
        }
    }

    /// The secret, to be read: the one way to it, named so that every read
    /// is found by its word.
    #[must_use]
    pub fn expose_secret(&self) -> &S {
        S::lent(&self.kept)
    }

    /// The secret, to be written in place: where it is made inside its
    /// memory, so that no copy of it is left outside.
    #[must_use]
    pub fn expose_secret_mut(&mut self) -> &mut S {
        S::lent_mut(&mut self.kept)
    }
}

impl<T: memory::Plain + Zeroize, const N: usize> SecretBox<[T; N]> {
    /// A secret made in its memory: `write` writes it into an array that is
    /// already the secret memory's, all zero before, so that it never
    /// exists outside.
    #[must_use]
    pub fn init_with_mut(write: impl FnOnce(&mut [T; N])) -> Self {
        let mut secret = Self::default();
        write(secret.expose_secret_mut());
        secret
    }
}

impl<T: memory::Plain + Zeroize, const N: usize> Default for SecretBox<[T; N]> {
    /// `N` integers of secret memory, all zero.
    fn default() -> Self {
        Self {
            kept: kept(SecretArray::new()),
        }
    }
}

impl<S: Form + ?Sized> From<Box<S>> for SecretBox<S> {
    fn from(secret: Box<S>) -> Self {
        Self::new(secret)
    }
}

impl From<String> for SecretString {
    /// The text, copied into secret memory, and its buffer wiped whole --
    /// the room it had to spare as well -- as it goes.
    fn from(mut text: String) -> Self {
        let kept = Self::copied(&text);
        text.zeroize();
        kept
    }
}

impl From<&str> for SecretString {
    fn from(text: &str) -> Self {
        Self::copied(text)
    }
}

impl From<Vec<u8>> for Bytes {
    /// The bytes, copied into secret memory, and their buffer wiped whole
    /// as it goes.
    fn from(mut bytes: Vec<u8>) -> Self {
        let kept = Self::copied(&bytes);
        bytes.zeroize();
        kept
    }
}

impl From<Buffer> for Bytes {
    /// The bytes written, where they lie: nothing copied.
    fn from(buffer: Buffer) -> Self {
        Self { kept: buffer }
    }
}

impl From<Bytes> for Buffer {
    /// The bytes, where they lie: nothing copied -- what [`whole`] read,
    /// for what takes a buffer.
    fn from(mut bytes: Bytes) -> Self {
        // An empty buffer left in its place, for the box to wipe as it
        // goes.
        std::mem::take(&mut bytes.kept)
    }
}

impl From<SecretString> for Bytes {
    /// The text's bytes, copied from its secret memory into the bytes' own;
    /// the text is wiped as it goes.
    fn from(text: SecretString) -> Self {
        Self::copied(text.expose_secret().as_bytes())
    }
}

impl Clone for SecretString {
    fn clone(&self) -> Self {
        Self::from(self.expose_secret())
    }
}

impl<S: Form + ?Sized> Drop for SecretBox<S> {
    fn drop(&mut self) {
        self.expose_secret_mut().zeroize();
    }
}

impl<S: Form + ?Sized> fmt::Debug for SecretBox<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "SecretBox<{}>(withheld)",
            std::any::type_name::<S>()
        )
    }
}

/// `bytes`, copied into [`Bytes`]: for a secret a test or a protocol hands
/// over as it is. Where the bytes are the caller's to make, it makes them
/// in a [`Buffer`] or in the box.
#[must_use]
pub fn bytes(bytes: &[u8]) -> Bytes {
    SecretBox::copied(bytes)
}

/// Everything `reader` gives until its end, at most `longest` bytes, read
/// into a [`Buffer`] -- in secret memory, the room it leaves wiped -- and
/// kept as [`Bytes`] where it lies. The buffer starts at [`FIRST`] bytes,
/// cut of the shared region, and doubles only when what was read fills it:
/// `reader` is handed the room left, [`CHUNK`] bytes at most, so that an
/// input costs secret memory of its own length rounded up to a power of
/// two, never the bound's -- a profile of 300 bytes read under a bound of
/// 64 KiB lays no region of its own (the review of 2026-12-27). A read
/// interrupted by a signal is made again.
///
/// # Errors
///
/// What `reader` failed with; [`std::io::ErrorKind::FileTooLarge`] where it
/// gives more than `longest` bytes, which are not read further.
pub fn whole(reader: &mut impl std::io::Read, longest: usize) -> Result<Bytes, std::io::Error> {
    // One byte past the bound is read, to see a longer input for what it
    // is.
    let most = longest.saturating_add(1);
    let mut buffer = Buffer::with_capacity(FIRST.min(most));
    loop {
        let left = most - buffer.len();
        if left == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::FileTooLarge,
                format!("more than {longest} bytes"),
            ));
        }
        if buffer.len() == buffer.capacity() {
            // Full: twice the room, the bytes copied and the old room wiped.
            buffer.reserve(1);
        }
        let room = (buffer.capacity() - buffer.len()).min(left).min(CHUNK);
        match buffer.fill_from(reader, room) {
            Ok(0) => break,
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(Bytes::from(buffer))
}

/// Standard input, read through its own descriptor: the reader a secret
/// given there is read by, with [`whole`]. The standard library's
/// `std::io::stdin` reads through a buffer of its own, in ordinary memory,
/// and reads ahead into it; this reader has none, so that every byte it
/// gives goes straight into the room it is handed and none is read before
/// it is asked for. The one way a program of atomos's own reads a secret
/// from its standard input (`atomos_tui::Secret` for `-`, the login helper's
/// `verify`).
///
/// # Errors
///
/// What duplicating the descriptor failed with (`fcntl(2)`'s
/// `F_DUPFD_CLOEXEC`).
pub fn standard_input() -> Result<std::fs::File, std::io::Error> {
    std::io::stdin()
        .as_fd()
        .try_clone_to_owned()
        .map(std::fs::File::from)
}

/// The most of [`whole`]'s buffer, or of a [`Bounded`] one, handed to a
/// reader at once.
pub const CHUNK: usize = 64 * 1024;

/// The room [`whole`]'s buffer starts with: the longest secret cut of a
/// shared region of secret memory, a quarter of its page.
pub const FIRST: usize = memory::REGION / 4;

/// Secret bytes read in place up to a bound, `longest` bytes and one more:
/// handed to a reader [`CHUNK`] bytes at a time ([`Bounded::room`]), in a
/// buffer that grows as it is read into, doubling up to the bound -- so
/// that what it costs is what was read, not the bound -- and every place
/// it leaves wiped before it is freed, as the last is wiped, as far as it
/// was handed -- all a reader may have written --, when it goes. A buffer
/// that grows otherwise is moved and its old place freed unwiped. What was
/// read is kept where it was last read into, never copied out
/// ([`Bounded::expose_secret`]); never printed.
///
/// **In ordinary memory**, wiped, not in secret memory: its one reader,
/// the clipboard history, reads a copy of up to its `KEPT_BYTES` -- 4 MiB
/// -- and one byte more, 6 MiB and a byte at once while it doubles from 2
/// MiB, and holds every copy it keeps. In secret memory that would count
/// against the memory-lock limit of 8 MiB that every program of a person
/// shares (`atomos_syscall_process::memory`), and a long copy or two would
/// leave the person's other programs no room for a key or a password. A
/// copy its program marks secret is never read into one (decision 0303,
/// item 7).
pub struct Bounded {
    buffer: Box<[u8]>,
    bound: usize,
    handed: usize,
    filled: usize,
}

impl Bounded {
    /// A buffer for `longest` bytes and one more, nothing read into it and
    /// nothing taken for it yet.
    #[must_use]
    pub fn new(longest: usize) -> Self {
        Self {
            buffer: Box::default(),
            bound: longest.saturating_add(1),
            handed: 0,
            filled: 0,
        }
    }

    /// Where the next bytes are read into: at most [`CHUNK`] bytes after
    /// those read, none once more than the bound was read.
    pub fn room(&mut self) -> &mut [u8] {
        let end = self.bound.min(self.filled.saturating_add(CHUNK));
        if end > self.buffer.len() {
            self.grow(end);
        }
        self.handed = self.handed.max(end);
        &mut self.buffer[self.filled..end]
    }

    /// `count` bytes of the room read into: at most as many as it was.
    pub fn filled(&mut self, count: usize) {
        self.filled = self.filled.saturating_add(count).min(self.handed);
    }

    /// Whether more than the bound was read.
    #[must_use]
    pub fn is_past(&self) -> bool {
        self.filled == self.bound
    }

    /// The bytes read, to be read: the one way to them, named so that every
    /// read is found by its word.
    #[must_use]
    pub fn expose_secret(&self) -> &[u8] {
        &self.buffer[..self.filled]
    }

    /// The buffer made to hold `end` bytes at least, twice as many as it
    /// held where the bound leaves room: what was read moved over, and the
    /// place it leaves wiped before it is freed.
    fn grow(&mut self, end: usize) {
        let length = end.max(self.buffer.len().saturating_mul(2)).min(self.bound);
        let mut larger = vec![0; length].into_boxed_slice();
        larger[..self.filled].copy_from_slice(&self.buffer[..self.filled]);
        self.wipe();
        self.buffer = larger;
    }

    /// The buffer wiped as far as it was handed.
    fn wipe(&mut self) {
        let handed = self.handed.min(self.buffer.len());
        self.buffer[..handed].zeroize();
    }
}

impl Drop for Bounded {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl fmt::Debug for Bounded {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "Bounded({} bytes, withheld)", self.filled)
    }
}

#[cfg(test)]
mod tests;
