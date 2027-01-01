// SPDX-License-Identifier: Apache-2.0

//! Whether a function's prologue, as LLVM's x86-64 backend writes it,
//! probes its stack in a loop: what `-fstack-clash-protection` makes of a
//! frame of more than eight probes (`X86FrameLowering.cpp`,
//! `emitStackProbeInlineGeneric`: an allocation past eight times the probe
//! size, 32 KiB at its default 4,096 bytes) and of a frame aligned to the
//! probe size or more (`BuildStackAlignAND`) -- each a loop that moves the
//! rest of the function's first block into a block of its own (measurement
//! 0584).
//!
//! The loop begins, in both, by setting `%r11`, the register LLVM probes
//! against, to the loop's bound: the stack pointer copied into it and the
//! frame taken from it (`mov %rsp, %r11`, then `sub $<frame>, %r11` or
//! `and $-<alignment>, %r11`), or for a frame of 2 GiB or more, which no
//! 32-bit immediate subtracts, the frame's negation taken into it and the
//! stack pointer added (`movabs $-<frame>, %r11`, `add %rsp, %r11`;
//! `emitStackProbeInlineGenericLoop`'s `canUseSub`) -- after what every
//! prologue does first: the branch target of indirect branch tracking
//! (`endbr64`), the callee-saved registers pushed, the frame pointer set,
//! the stack aligned below the probe size, and the probes it makes one by
//! one (`sub $<n>, %rsp`, `movq $0, (%rsp)`). Those, and only those, are
//! read over, by their encodings (Intel's Software Developer's Manual,
//! volume 2); any other instruction ends the prologue, and a function
//! whose prologue ends before such a copy probes in no loop.

/// The most instructions read before the loop: the branch target, the
/// sixteen registers a prologue may push, the frame pointer, an alignment
/// and eight probes of two instructions each, with room to spare.
const MOST: usize = 48;

/// `mov %rsp, %r11`: the stack pointer copied into the register a loop
/// probes against (REX.W+B, `MOV r/m64, r64`, the `ModRM` byte of `%rsp` to `%r11`).
const STACK_INTO_R11: [u8; 3] = [0x49, 0x89, 0xe3];

/// `movabs $imm64, %r11`: a frame's negation taken into the register a
/// loop probes against (REX.W+B, `MOV r64, imm64`, B8 plus `%r11`'s
/// number); its eight bytes of immediate follow.
const WIDE_INTO_R11: [u8; 2] = [0x49, 0xbb];

/// Whether `code`, the bytes of a function from its entry on, begins with
/// a prologue that probes its stack in a loop.
pub(super) fn probes_in_a_loop(code: &[u8]) -> bool {
    let mut at = 0;
    for _ in 0..MOST {
        let rest = code.get(at..).unwrap_or_default();
        if rest.starts_with(&STACK_INTO_R11) && bounds_r11(rest.get(STACK_INTO_R11.len()..)) {
            return true;
        }
        if rest.starts_with(&WIDE_INTO_R11) && adds_the_stack(rest.get(WIDE_INTO_R11.len() + 8..)) {
            return true;
        }
        match setting_up(rest) {
            Some(length) => at += length,
            None => return false,
        }
    }
    false
}

/// Whether `next` begins with the instruction that sets the bound of the
/// loop in `%r11`: `sub $imm32, %r11` (REX.W+B 81 /5), or `and $imm, %r11`
/// (REX.W+B 81 /4 or 83 /4).
fn bounds_r11(next: Option<&[u8]>) -> bool {
    matches!(
        next,
        Some([0x49, 0x81, 0xeb, ..] | [0x49, 0x81 | 0x83, 0xe3, ..])
    )
}

/// Whether `next` begins with `add %rsp, %r11`, in either encoding:
/// REX.W+B 01 /r (`ADD r/m64, r64`) or REX.W+R 03 /r (`ADD r64, r/m64`).
fn adds_the_stack(next: Option<&[u8]>) -> bool {
    matches!(next, Some([0x49, 0x01, 0xe3, ..] | [0x4c, 0x03, 0xdc, ..]))
}

/// The length of the instruction `bytes` begin with, where it is one a
/// prologue sets the frame up with before a loop; none for any other.
fn setting_up(bytes: &[u8]) -> Option<usize> {
    match bytes {
        // push %rax .. %rdi; push %r8 .. %r15
        [0x50..=0x57, ..] => Some(1),
        [0x41, 0x50..=0x57, ..] => Some(2),
        // mov %rsp, %rbp
        [0x48, 0x89, 0xe5, ..] => Some(3),
        // endbr64; and $imm8, %rsp; sub $imm8, %rsp
        [0xf3, 0x0f, 0x1e, 0xfa, ..] | [0x48, 0x83, 0xe4 | 0xec, _, ..] => Some(4),
        // and $imm32, %rsp; sub $imm32, %rsp
        [0x48, 0x81, 0xe4 | 0xec, _, _, _, _, ..] => Some(7),
        // movq $0, (%rsp): a probe
        [0x48, 0xc7, 0x04, 0x24, 0, 0, 0, 0, ..] => Some(8),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::probes_in_a_loop;

    /// The prologue of a variadic function of a 64 KiB frame, as the
    /// line's Clang 23.1.8 wrote it with the line's profile (measurement
    /// 0584): the branch target, two registers pushed, the stack copied
    /// into `%r11` and the frame taken from it.
    const LOOPED: [u8; 17] = [
        0xf3, 0x0f, 0x1e, 0xfa, 0x41, 0x56, 0x53, 0x49, 0x89, 0xe3, 0x49, 0x81, 0xeb, 0x00, 0x00,
        0x01, 0x00,
    ];

    /// Verifies: REQ-BUILD-795. Technique: partition. Oracle: observation.
    ///
    /// Clang 23.1.8's own prologue of a 64 KiB frame probes in a loop.
    #[test]
    fn a_prologue_that_copies_the_stack_pointer_into_r11_and_bounds_it_probes_in_a_loop() {
        assert!(probes_in_a_loop(&LOOPED));
    }

    /// Verifies: REQ-BUILD-795. Technique: partition. Oracle: specification.
    ///
    /// A frame pointer, an alignment and probes made one by one are read
    /// over to the loop of an alignment, by either immediate.
    #[test]
    fn a_frame_pointer_an_alignment_and_probes_before_the_loop_are_read_over() {
        let mut code = vec![0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xe4, 0xe0];
        code.extend([0x48, 0x81, 0xe4, 0x00, 0xf0, 0xff, 0xff]);
        code.extend([0x48, 0x83, 0xec, 0x40]);
        code.extend([0x48, 0xc7, 0x04, 0x24, 0, 0, 0, 0]);
        code.extend([0x48, 0x81, 0xec, 0x00, 0x10, 0x00, 0x00]);
        // mov %rsp, %r11; and $-4096, %r11 -- the alignment's loop.
        code.extend([0x49, 0x89, 0xe3, 0x49, 0x81, 0xe3, 0x00, 0xf0, 0xff, 0xff]);
        assert!(probes_in_a_loop(&code));
        // The same alignment by an 8-bit immediate.
        let short = [0x49, 0x89, 0xe3, 0x49, 0x83, 0xe3, 0xc0];
        assert!(probes_in_a_loop(&short));
    }

    /// Verifies: REQ-BUILD-795. Technique: partition. Oracle: specification.
    ///
    /// An instruction no prologue sets up with ends it: a copy after it is
    /// no loop of the prologue.
    #[test]
    fn a_prologue_that_ends_before_the_copy_probes_in_no_loop() {
        // sub $216, %rsp; mov %edi, %ebx -- and the copy only after.
        let mut code = vec![0x48, 0x81, 0xec, 0xd8, 0x00, 0x00, 0x00, 0x89, 0xfb];
        code.extend(LOOPED);
        assert!(!probes_in_a_loop(&code));
    }

    /// Verifies: REQ-BUILD-795. Technique: boundary. Oracle: specification.
    ///
    /// A copy into `%r11` bounded by no loop's instruction, or cut short,
    /// is no loop.
    #[test]
    fn a_copy_into_r11_bounded_otherwise_or_cut_short_is_no_loop() {
        // mov %rsp, %r11; mov %rax, (%r11).
        assert!(!probes_in_a_loop(&[0x49, 0x89, 0xe3, 0x49, 0x89, 0x03]));
        assert!(!probes_in_a_loop(&[0x49, 0x89, 0xe3]));
        assert!(!probes_in_a_loop(&LOOPED[..3]));
        assert!(!probes_in_a_loop(&[]));
    }

    /// Verifies: REQ-BUILD-795. Technique: boundary. Oracle: specification.
    ///
    /// The loop is looked for within [`super::MOST`] instructions.
    #[test]
    fn a_prologue_longer_than_any_compiler_writes_is_read_no_further() {
        // Pushes past the bound, then the loop.
        let mut code = vec![0x50; super::MOST];
        code.extend(LOOPED);
        assert!(!probes_in_a_loop(&code));
        let mut within = vec![0x50; super::MOST - 1];
        within.extend(&LOOPED[7..]);
        assert!(probes_in_a_loop(&within));
    }

    /// Verifies: REQ-BUILD-795. Technique: partition, boundary. Oracle:
    /// specification.
    ///
    /// A frame of 2 GiB or more is bounded by its negation taken into
    /// `%r11` and the stack pointer added, in either encoding of the
    /// addition; another instruction after it, or one cut short, is no
    /// loop.
    #[test]
    fn a_frame_past_two_gib_bounded_by_its_negation_and_the_stack_added_probes_in_a_loop() {
        let mut wide = vec![0x55, 0x49, 0xbb];
        wide.extend((-0x8000_0000i64 - 4096).to_le_bytes());
        for add in [[0x49, 0x01, 0xe3], [0x4c, 0x03, 0xdc]] {
            let code = [wide.as_slice(), &add].concat();
            assert!(probes_in_a_loop(&code));
            assert!(!probes_in_a_loop(&code[..code.len() - 1]));
        }
        // add %rsp, %rax after it: no bound of `%r11`.
        assert!(!probes_in_a_loop(
            &[wide.as_slice(), &[0x48, 0x01, 0xe0]].concat()
        ));
    }
}
