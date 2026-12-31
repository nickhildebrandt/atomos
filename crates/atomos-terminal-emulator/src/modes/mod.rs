// SPDX-License-Identifier: GPL-3.0-or-later
//
// From VTE 0.80.1 (src/modes.hh), by Christian Persch, under the
// LGPL-3.0-or-later, conveyed under the GPL-3.0-or-later as section 2 of
// the LGPL lets; the notice is in this crate's ATTRIBUTION.md; changed for
// atomos as docs/desktop/ports/terminal.md records.

//! Follows `vte`: `src/modes.hh`; translated into Rust.
//!
//! The modes the terminal keeps: those of SM and RM (CSI Pm h, ECMA-48's)
//! and those of DECSET and DECRST (CSI ? Pm h, DEC's private ones).
//!
//! Which modes there are, and which of them the terminal keeps rather than
//! holding fixed, is the table generated from VTE's `modes.py`
//! ([`ecma`], [`private`]); each set keeps its modes as the bits of one
//! number, as VTE does, beside the bits it starts from and resets to.

mod table;

pub use table::{EcmaMode, Lookup, PrivateMode, ecma, private};

// Every mode kept has a bit of its set's number.
const _: () = assert!(EcmaMode::ALL.len() <= 8 && PrivateMode::ALL.len() <= 32);

/// The modes of SM and RM the terminal keeps (VTE's `modes::ECMA`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EcmaModes {
    /// The modes, a bit each.
    modes: u8,
}

impl Default for EcmaModes {
    fn default() -> Self {
        Self::new()
    }
}

impl EcmaModes {
    /// The modes set at the start and after a reset: BDSM.
    pub const DEFAULTS: u8 = 1 << EcmaMode::Bdsm.bit();

    /// The modes at the start.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            modes: Self::DEFAULTS,
        }
    }

    /// Whether `mode` is set.
    #[must_use]
    pub const fn get(&self, mode: EcmaMode) -> bool {
        self.modes >> mode.bit() & 1 != 0
    }

    /// Sets or resets `mode`.
    pub const fn set(&mut self, mode: EcmaMode, value: bool) {
        if value {
            self.modes |= 1 << mode.bit();
        } else {
            self.modes &= !(1 << mode.bit());
        }
    }

    /// Every mode's bit.
    #[must_use]
    pub const fn bits(&self) -> u8 {
        self.modes
    }

    /// Sets every mode by its bit.
    pub const fn set_bits(&mut self, bits: u8) {
        self.modes = bits;
    }

    /// Back to the modes at the start.
    pub const fn reset(&mut self) {
        self.modes = Self::DEFAULTS;
    }
}

/// The modes of DECSET and DECRST the terminal keeps (VTE's
/// `modes::Private`), and those XTSAVE saved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrivateModes {
    /// The modes, a bit each.
    modes: u32,
    /// The modes saved, a bit each.
    saved: u32,
}

impl Default for PrivateModes {
    fn default() -> Self {
        Self::new()
    }
}

impl PrivateModes {
    /// The modes set at the start and after a reset, the hand list of
    /// VTE's modes.hh: autowrap, the visible cursor, the arrow keys swapped
    /// in right-to-left text, the alternate screen's scrolling, Meta sending
    /// ESC, and SIXEL's private colour registers.
    pub const DEFAULTS: u32 = (1 << PrivateMode::DecAutowrap.bit())
        | (1 << PrivateMode::DecTextCursor.bit())
        | (1 << PrivateMode::VteBidiSwapArrowKeys.bit())
        | (1 << PrivateMode::XtermAltbufScroll.bit())
        | (1 << PrivateMode::XtermMetaSendsEscape.bit())
        | (1 << PrivateMode::XtermSixelPrivateColorRegisters.bit());

    /// The modes at the start, none saved.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            modes: Self::DEFAULTS,
            saved: 0,
        }
    }

    /// Whether `mode` is set.
    #[must_use]
    pub const fn get(&self, mode: PrivateMode) -> bool {
        self.modes >> mode.bit() & 1 != 0
    }

    /// Sets or resets `mode`.
    pub const fn set(&mut self, mode: PrivateMode, value: bool) {
        if value {
            self.modes |= 1 << mode.bit();
        } else {
            self.modes &= !(1 << mode.bit());
        }
    }

    /// Every mode's bit.
    #[must_use]
    pub const fn bits(&self) -> u32 {
        self.modes
    }

    /// Sets every mode by its bit.
    pub const fn set_bits(&mut self, bits: u32) {
        self.modes = bits;
    }

    /// Back to the modes at the start; what was saved stays.
    pub const fn reset(&mut self) {
        self.modes = Self::DEFAULTS;
    }

    /// Saves whether `mode` is set (XTSAVE).
    pub const fn push_saved(&mut self, mode: PrivateMode) {
        if self.get(mode) {
            self.saved |= 1 << mode.bit();
        } else {
            self.saved &= !(1 << mode.bit());
        }
    }

    /// Whether `mode` was saved set, forgetting it (XTRESTORE); a mode never
    /// saved was not set.
    pub const fn pop_saved(&mut self, mode: PrivateMode) -> bool {
        let set = self.saved >> mode.bit() & 1 != 0;
        self.saved &= !(1 << mode.bit());
        set
    }

    /// Forgets every mode saved.
    pub const fn clear_saved(&mut self) {
        self.saved = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::{EcmaMode, EcmaModes, Lookup, PrivateMode, PrivateModes, ecma, private};

    /// Verifies: REQ-TERMINAL-4. Technique: state-transition. Oracle: VTE
    /// 0.80.1's modes-test (`test_modes_ecma`).
    #[test]
    fn the_ecma_modes_start_with_bdsm_and_reset_to_it() {
        let mut modes = EcmaModes::new();
        assert!(!modes.get(EcmaMode::Irm));
        assert!(modes.get(EcmaMode::Bdsm));
        modes.set(EcmaMode::Irm, true);
        assert!(modes.get(EcmaMode::Irm));
        assert!(modes.get(EcmaMode::Bdsm));
        modes.set(EcmaMode::Bdsm, false);
        assert!(modes.get(EcmaMode::Irm));
        assert!(!modes.get(EcmaMode::Bdsm));
        let mut copy = EcmaModes::default();
        copy.set_bits(modes.bits());
        assert_eq!(copy, modes);
        modes.reset();
        assert!(!modes.get(EcmaMode::Irm));
        assert!(modes.get(EcmaMode::Bdsm));
        assert_eq!(modes.bits(), EcmaModes::DEFAULTS);
    }

    /// Verifies: REQ-TERMINAL-4. Technique: state-transition. Oracle: VTE
    /// 0.80.1's modes-test (`test_modes_private`).
    #[test]
    fn a_private_mode_is_saved_restored_and_forgotten() {
        let mut modes = PrivateModes::new();
        assert!(modes.get(PrivateMode::DecAutowrap));
        assert!(modes.get(PrivateMode::XtermMetaSendsEscape));
        assert!(!modes.get(PrivateMode::XtermFocus));
        modes.set(PrivateMode::XtermFocus, true);
        assert!(modes.get(PrivateMode::XtermFocus));
        modes.push_saved(PrivateMode::XtermFocus);
        modes.set(PrivateMode::XtermFocus, false);
        assert!(!modes.get(PrivateMode::XtermFocus));
        let set = modes.pop_saved(PrivateMode::XtermFocus);
        assert!(set);
        modes.set(PrivateMode::XtermFocus, set);
        assert!(modes.get(PrivateMode::XtermFocus));
        modes.push_saved(PrivateMode::XtermFocus);
        modes.clear_saved();
        assert!(!modes.pop_saved(PrivateMode::XtermFocus));
        // A mode saved reset is restored reset, and a restore forgets it.
        modes.set(PrivateMode::XtermFocus, true);
        modes.push_saved(PrivateMode::XtermFocus);
        modes.set(PrivateMode::XtermFocus, false);
        modes.push_saved(PrivateMode::XtermFocus);
        assert!(!modes.pop_saved(PrivateMode::XtermFocus));
        modes.set(PrivateMode::XtermFocus, true);
        modes.push_saved(PrivateMode::XtermFocus);
        assert!(modes.pop_saved(PrivateMode::XtermFocus));
        assert!(!modes.pop_saved(PrivateMode::XtermFocus));
    }

    /// Verifies: REQ-TERMINAL-4. Technique: specification. Oracle: VTE
    /// 0.80.1's modes.hh (`Private`'s constructor and `reset`).
    #[test]
    fn the_private_modes_start_with_vte_s_defaults_and_reset_to_them() {
        let mut modes = PrivateModes::default();
        let set: Vec<PrivateMode> = PrivateMode::ALL
            .into_iter()
            .filter(|&mode| modes.get(mode))
            .collect();
        assert_eq!(
            set,
            [
                PrivateMode::DecAutowrap,
                PrivateMode::DecTextCursor,
                PrivateMode::XtermAltbufScroll,
                PrivateMode::XtermMetaSendsEscape,
                PrivateMode::XtermSixelPrivateColorRegisters,
                PrivateMode::VteBidiSwapArrowKeys,
            ]
        );
        modes.set_bits(0);
        modes.push_saved(PrivateMode::DecOrigin);
        modes.set(PrivateMode::DecOrigin, true);
        modes.reset();
        assert_eq!(modes.bits(), PrivateModes::DEFAULTS);
        assert!(!modes.get(PrivateMode::DecOrigin));
        assert!(!modes.pop_saved(PrivateMode::DecOrigin));
    }

    /// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: VTE 0.80.1's
    /// modes.py (writable, fixed and unknown modes).
    #[test]
    fn a_mode_s_number_names_a_kept_a_fixed_or_no_mode() {
        assert_eq!(ecma(4), Lookup::Kept(EcmaMode::Irm));
        assert_eq!(ecma(2), Lookup::AlwaysReset);
        assert_eq!(ecma(9999), Lookup::Unknown);
        assert_eq!(private(25), Lookup::Kept(PrivateMode::DecTextCursor));
        assert_eq!(
            private(1049),
            Lookup::Kept(PrivateMode::XtermOptAltbufSaveCursor)
        );
        assert_eq!(private(8), Lookup::AlwaysSet);
        assert_eq!(private(-1), Lookup::Unknown);
        assert_eq!(PrivateMode::XtermFocus.word(), "XTERM_FOCUS");
        assert_eq!(EcmaMode::Irm.word(), "IRM");
        let mut names: Vec<&str> = PrivateMode::ALL
            .into_iter()
            .map(PrivateMode::word)
            .collect();
        names.extend(EcmaMode::ALL.into_iter().map(EcmaMode::word));
        let all = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), all, "each mode its own name");
        for mode in PrivateMode::ALL {
            assert_eq!(
                private(i32::from(mode.number())),
                Lookup::Kept(mode),
                "{}",
                mode.word()
            );
        }
        for mode in EcmaMode::ALL {
            assert_eq!(
                ecma(i32::from(mode.number())),
                Lookup::Kept(mode),
                "{}",
                mode.word()
            );
        }
    }

    /// Verifies: REQ-TERMINAL-4. Technique: exhaustive. Oracle: VTE 0.80.1's
    /// modes.py, counted (of SM and RM 2 kept, 6 fixed set and 25 fixed
    /// reset; of DECSET and DECRST 28 kept, 9 set and 95 reset, of which
    /// mode 2026, which VTE does not keep, is kept here, and mode 2027
    /// added).
    #[test]
    fn every_mode_vte_names_is_known_with_its_kind() {
        /// How many numbers up to 10000 name a kept, a fixed set and a
        /// fixed reset mode.
        fn count<M>(lookup: fn(i32) -> Lookup<M>) -> [usize; 3] {
            let [mut kept, mut set, mut reset] = [0; 3];
            for number in 0..=10_000 {
                match lookup(number) {
                    Lookup::Kept(_) => kept += 1,
                    Lookup::AlwaysSet => set += 1,
                    Lookup::AlwaysReset => reset += 1,
                    Lookup::Unknown => {}
                }
            }
            [kept, set, reset]
        }
        assert_eq!(count(ecma), [2, 6, 25]);
        assert_eq!(count(private), [30, 9, 94]);
    }

    /// Verifies: REQ-TERMINAL-8. Technique: partition. Oracle: specification
    /// (the departures table: synchronised output, mode 2026, and grapheme
    /// clustering, mode 2027, kept beyond VTE 0.80.1, both reset at the
    /// start).
    #[test]
    fn synchronised_output_and_grapheme_clustering_are_kept_and_start_reset() {
        assert_eq!(private(2026), Lookup::Kept(PrivateMode::SynchronisedOutput));
        assert_eq!(private(2027), Lookup::Kept(PrivateMode::GraphemeClustering));
        let mut modes = PrivateModes::new();
        for mode in [
            PrivateMode::SynchronisedOutput,
            PrivateMode::GraphemeClustering,
        ] {
            assert!(!modes.get(mode));
            modes.set(mode, true);
            assert!(modes.get(mode));
        }
    }
}
