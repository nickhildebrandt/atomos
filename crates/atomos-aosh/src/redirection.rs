// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/redirection.rs`; its documentation and tests by
//! atomos's rules, and the open flags of a redirection asked of its mode alone.
//!
//! This file supports specifying and applying redirections.

use std::os::fd::RawFd;

use atomos_syscall::fs::OFlags;

use crate::io::IoChain;
use crate::prelude::*;
use crate::wutil::fish_wcstoi;

/// The kind of a redirection a script writes, which decides whether a file is opened and how.
#[derive(Debug, Clone, Copy, PartialEq, Hash)]
pub enum RedirectionMode {
    /// A normal redirection: `> file.txt`.
    Overwrite,
    /// An appending redirection: `>> file.txt`.
    Append,
    /// An input redirection: `< file.txt`.
    Input,
    /// A try-input redirection: `<? file.txt`, which reads `/dev/null` where the file cannot be
    /// opened.
    TryInput,
    /// A descriptor redirection: `2>&1`, or `2>&-` to close one.
    Fd,
    /// A noclobber redirection: `>? file.txt`, which refuses a file that exists.
    NoClob,
}

/// A type that represents the action dup2(src, target).
/// If target is negative, this represents close(src).
/// Note none of the fds here are considered 'owned'.
#[derive(Debug, Clone, Copy)]
pub struct Dup2Action {
    /// The descriptor duplicated, or the one closed where `target` is negative.
    pub src: i32,
    /// The descriptor `src` is duplicated onto, or a negative value to close `src`.
    pub target: i32,
}

/// A class representing a sequence of basic redirections.
#[derive(Debug, Default)]
pub struct Dup2List {
    /// The list of actions.
    pub actions: Vec<Dup2Action>,
}

impl RedirectionMode {
    /// The open flags for this redirection mode, or none for a descriptor redirection, which
    /// opens no file.
    #[must_use]
    pub fn oflags(self) -> Option<OFlags> {
        match self {
            RedirectionMode::Append => Some(OFlags::CREATE | OFlags::APPEND | OFlags::WRONLY),
            RedirectionMode::Overwrite => Some(OFlags::CREATE | OFlags::WRONLY | OFlags::TRUNC),
            RedirectionMode::NoClob => Some(OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY),
            RedirectionMode::Input | RedirectionMode::TryInput => Some(OFlags::RDONLY),
            RedirectionMode::Fd => None,
        }
    }
}

/// A struct which represents a redirection specification from the user.
/// Here the file descriptors don't represent open files - it's purely textual.
#[derive(Debug, Clone)]
pub struct RedirectionSpec {
    /// The redirected fd, or -1 on overflow.
    /// In the common case of a pipe, this is 1 (`STDOUT_FILENO`).
    /// For example, in the case of "3>&1" this will be 3.
    pub fd: RawFd,

    /// The redirection mode.
    pub mode: RedirectionMode,

    /// The target of the redirection.
    /// For example in "3>&1", this will be "1".
    /// In "< file.txt" this will be "file.txt".
    pub target: WString,
}

impl RedirectionSpec {
    /// A redirection of `fd` in `mode` to `target`, as the parser read it.
    #[must_use]
    pub fn new(fd: RawFd, mode: RedirectionMode, target: WString) -> Self {
        Self { fd, mode, target }
    }

    /// Return if this is a close-type redirection.
    #[must_use]
    pub fn is_close(&self) -> bool {
        self.mode == RedirectionMode::Fd && self.target == "-"
    }

    /// Attempt to parse target as an fd.
    #[must_use]
    pub fn get_target_as_fd(&self) -> Option<RawFd> {
        fish_wcstoi(&self.target).ok()
    }
}

/// The redirections of one command or block, in the order the script writes them.
pub type RedirectionSpecList = Vec<RedirectionSpec>;

/// Produce a `Dup2List` from an `IoChain`. This may not be called before `fork()`.
/// The result contains the list of fd actions (dup2 and close), as well as the list
/// of fds opened.
#[must_use]
pub fn dup2_list_resolve_chain(io_chain: &IoChain) -> Dup2List {
    let mut result = Dup2List { actions: vec![] };
    for io in &io_chain.0 {
        if io.source_fd() < 0 {
            result.add_close(io.fd());
        } else {
            result.add_dup2(io.source_fd(), io.fd());
        }
    }
    result
}

impl Dup2List {
    /// An empty list, which leaves every descriptor as it is.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Return the list of dup2 actions.
    #[must_use]
    pub fn get_actions(&self) -> &[Dup2Action] {
        &self.actions
    }

    /// Return the fd ultimately dup'd to a target fd, or -1 if the target is closed.
    /// For example, if target fd is 1, and we have a dup2 chain 5->3 and 3->1, then we will
    /// return 5. If the target is not referenced in the chain, returns target.
    #[must_use]
    pub fn fd_for_target_fd(&self, target: RawFd) -> RawFd {
        // Paranoia.
        if target < 0 {
            return target;
        }
        // Note we can simply walk our action list backwards, looking for src -> target dups.
        let mut cursor = target;
        for action in self.actions.iter().rev() {
            if action.target == cursor {
                // cursor is replaced by action.src
                cursor = action.src;
            } else if action.src == cursor && action.target < 0 {
                // cursor is closed.
                cursor = -1;
                break;
            }
        }
        cursor
    }

    /// Append a dup2 action.
    ///
    /// # Panics
    ///
    /// If `src` or `target` is negative: a dup2 action is made only of open descriptors.
    pub fn add_dup2(&mut self, src: RawFd, target: RawFd) {
        assert!(src >= 0 && target >= 0, "Invalid fd in add_dup2");
        // Note: record these even if src and target is the same.
        // This is a note that we must clear the CLOEXEC bit.
        self.actions.push(Dup2Action { src, target });
    }

    /// Append a close action.
    ///
    /// # Panics
    ///
    /// If `fd` is negative: only an open descriptor is closed.
    pub fn add_close(&mut self, fd: RawFd) {
        assert!(fd >= 0, "Invalid fd in add_close");
        self.actions.push(Dup2Action {
            src: fd,
            target: -1,
        });
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use crate::io::{IoChain, IoClose, IoFd};
    use crate::redirection::dup2_list_resolve_chain;

    /// Verifies: REQ-SHELL-491. Technique: partition (a close, a duplication and a file in one
    /// chain). Oracle: specification (each redirection applied in its order).
    #[test]
    fn a_chain_resolves_to_its_closes_and_dup2s_in_order() {
        let mut chain = IoChain::new();
        chain.push(Arc::new(IoClose::new(17)));
        chain.push(Arc::new(IoFd::new(3, 19)));
        let list = dup2_list_resolve_chain(&chain);
        assert_eq!(list.get_actions().len(), 2);

        let act1 = list.get_actions()[0];
        assert_eq!(act1.src, 17);
        assert_eq!(act1.target, -1);

        let act2 = list.get_actions()[1];
        assert_eq!(act2.src, 19);
        assert_eq!(act2.target, 3);
    }

    /// Verifies: REQ-SHELL-491. Technique: partition (a target duplicated through several
    /// descriptors). Oracle: specification (the descriptor the chain leads back to).
    #[test]
    fn the_descriptor_for_a_target_follows_the_dup2_chain_back_to_its_source() {
        let mut chain = IoChain::new();
        // note io_fd_t params are backwards from dup2.
        chain.push(Arc::new(IoClose::new(10)));
        chain.push(Arc::new(IoFd::new(9, 10)));
        chain.push(Arc::new(IoFd::new(5, 8)));
        chain.push(Arc::new(IoFd::new(1, 4)));
        chain.push(Arc::new(IoFd::new(3, 5)));
        let list = dup2_list_resolve_chain(&chain);

        assert_eq!(list.fd_for_target_fd(3), 8);
        assert_eq!(list.fd_for_target_fd(5), 8);
        assert_eq!(list.fd_for_target_fd(8), 8);
        assert_eq!(list.fd_for_target_fd(1), 4);
        assert_eq!(list.fd_for_target_fd(4), 4);
        assert_eq!(list.fd_for_target_fd(100), 100);
        assert_eq!(list.fd_for_target_fd(0), 0);
        assert_eq!(list.fd_for_target_fd(-1), -1);
        assert_eq!(list.fd_for_target_fd(9), -1);
        assert_eq!(list.fd_for_target_fd(10), -1);
    }
}
