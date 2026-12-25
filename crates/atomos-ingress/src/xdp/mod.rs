// SPDX-License-Identifier: Apache-2.0

//! atomos's XDP ingress program (decision 0086) as the kernel is asked to
//! run it: its object read, the loader, its runs, the ports a network's
//! frames arrive on, and how the program is attached to an interface
//! ([`Mode`]).
//!
//! What the build, the units and the test daemon share of the program -- a
//! network's attachment and its reader, the budgets, the layout of its maps
//! and pins, Kea's leases -- is the definition's, `atomos-ingress-definition`,
//! which this crate reads as they do.
//!
//! - [`loader`]: the program loaded and pinned, its tables written and its
//!   links made, by atomos-syscall's `bpf` calls; which interface the kernel
//!   runs a link on, by what it says of the link.
//! - [`object`]: the program's object, read as the loader loads it.
//! - [`ports`]: which port a network's frames arrive on.
//! - [`runs`]: a run of the program by the kernel, made again where the
//!   kernel cut it short, and told apart from one it refused.

pub mod loader;
pub mod object;
pub mod ports;
pub mod runs;

/// How the program is attached to an interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// By the driver, before it makes a socket buffer of the frame.
    Native,
    /// By the kernel, before its packet taps, where the driver has no XDP
    /// of its own: what nftables costs, about, and still the one place
    /// before Kea's packet socket (decision 0086).
    Generic,
}

impl Mode {
    /// The word the journal says it with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Generic => "generic",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Mode;

    #[test]
    fn a_mode_is_said_by_its_word() {
        let words: Vec<&str> = [Mode::Native, Mode::Generic]
            .into_iter()
            .map(Mode::word)
            .collect();
        assert_eq!(words, ["native", "generic"]);
    }
}
