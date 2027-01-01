// SPDX-License-Identifier: Apache-2.0

//! Programs of a few instructions, written as bytes: what a test of a
//! seccomp filter runs to make a system call no library of atomos's makes
//! -- `io_uring_setup`, `keyctl`, `bpf` -- and to make a call through
//! another architecture's ABI, without an `unsafe` block, a C compiler or
//! a program of the machine's. Each is a static program of one segment,
//! loaded at a fixed address, that the kernel runs as it is: no loader, no
//! library, nothing between the test and the call.

/// A program of x86-64 as small as one is: its header, one segment, and
/// `code` at its start, loaded at 4 MiB.
///
/// # Panics
///
/// Where `code` is longer than a file's length can say, which no test's
/// few instructions are.
#[must_use]
pub fn program_of_64_bits(code: &[u8]) -> Vec<u8> {
    let length = u64::try_from(64 + 56 + code.len()).expect("a few bytes");
    let mut file = Vec::new();
    file.extend_from_slice(b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0");
    file.extend_from_slice(&2_u16.to_le_bytes()); // an executable
    file.extend_from_slice(&0x3e_u16.to_le_bytes()); // x86-64
    file.extend_from_slice(&1_u32.to_le_bytes());
    file.extend_from_slice(&(0x40_0000_u64 + 120).to_le_bytes()); // its start
    file.extend_from_slice(&64_u64.to_le_bytes()); // its program header
    file.extend_from_slice(&0_u64.to_le_bytes());
    file.extend_from_slice(&0_u32.to_le_bytes());
    for half in [64_u16, 56, 1, 0, 0, 0] {
        file.extend_from_slice(&half.to_le_bytes());
    }
    file.extend_from_slice(&1_u32.to_le_bytes()); // loaded
    file.extend_from_slice(&5_u32.to_le_bytes()); // read and executed
    for word in [0, 0x40_0000, 0x40_0000, length, length, 0x1000] {
        file.extend_from_slice(&u64::to_le_bytes(word));
    }
    file.extend_from_slice(code);
    file
}

/// A relocatable object of x86-64 as small as one is -- its header, no
/// section, and `body` after it --: what a kernel module is to a signer
/// that holds what it signs to an unsigned ELF relocatable object of the
/// machine's (`atomos_elf::relocatable`), each `body` another module.
#[must_use]
pub fn object_of_64_bits(body: &[u8]) -> Vec<u8> {
    let mut file = Vec::new();
    file.extend_from_slice(b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0");
    file.extend_from_slice(&1_u16.to_le_bytes()); // relocatable
    file.extend_from_slice(&0x3e_u16.to_le_bytes()); // x86-64
    file.extend_from_slice(&1_u32.to_le_bytes());
    // No start, no program headers, no section headers, no flags.
    for word in [0_u64, 0, 0] {
        file.extend_from_slice(&word.to_le_bytes());
    }
    file.extend_from_slice(&0_u32.to_le_bytes());
    for half in [64_u16, 0, 0, 64, 0, 0] {
        file.extend_from_slice(&half.to_le_bytes());
    }
    file.extend_from_slice(body);
    file
}

/// A program of 32-bit x86, `code` at its start: what the kernel runs
/// through its IA-32 emulation, its calls those of another architecture.
///
/// # Panics
///
/// Where `code` is longer than 32 bits can say, which no test's few
/// instructions are.
#[must_use]
pub fn program_of_32_bits(code: &[u8]) -> Vec<u8> {
    let length = u32::try_from(52 + 32 + code.len()).expect("a few bytes");
    let mut file = Vec::new();
    file.extend_from_slice(b"\x7fELF\x01\x01\x01\0\0\0\0\0\0\0\0\0");
    file.extend_from_slice(&2_u16.to_le_bytes());
    file.extend_from_slice(&3_u16.to_le_bytes()); // i386
    file.extend_from_slice(&1_u32.to_le_bytes());
    for word in [0x0804_8000 + 84, 52, 0, 0] {
        file.extend_from_slice(&u32::to_le_bytes(word));
    }
    for half in [52_u16, 32, 1, 0, 0, 0] {
        file.extend_from_slice(&half.to_le_bytes());
    }
    for word in [1, 0, 0x0804_8000, 0x0804_8000, length, length, 5, 0x1000] {
        file.extend_from_slice(&u32::to_le_bytes(word));
    }
    file.extend_from_slice(code);
    file
}

/// `mov eax, 60; xor edi, edi; syscall`: `exit(0)`, x86-64's own call.
pub const EXIT_OF_64_BITS: &[u8] = &[0xb8, 0x3c, 0, 0, 0, 0x31, 0xff, 0x0f, 0x05];

/// `mov eax, 0x40000027; syscall`: `getpid` through x32's ABI, its number
/// with x32's bit.
pub const GETPID_OF_X32: &[u8] = &[0xb8, 0x27, 0, 0, 0x40, 0x0f, 0x05];

/// `mov eax, 1; xor ebx, ebx; int 0x80`: `exit(0)`, 32-bit x86's call.
pub const EXIT_OF_32_BITS: &[u8] = &[0xb8, 1, 0, 0, 0, 0x31, 0xdb, 0xcd, 0x80];

/// What [`calling`]'s program ends with where its call was answered as
/// one the kernel does not have: `ENOSYS`.
pub const UNSUPPORTED: i32 = 38;

/// The code of a program of x86-64 that makes the system call `number`
/// with `arguments` as its first three -- each a 32-bit value, widened with
/// noughts -- and noughts after them, and ends with the call's error
/// number as its status: nought where the call succeeded with nought,
/// [`UNSUPPORTED`] where it was answered as a call the kernel does not
/// have, and the low byte of the negated answer otherwise -- `253` for a
/// descriptor `3` it was given.
///
/// `mov eax, number; mov edi, a; mov esi, b; mov edx, c; xor r10d, r10d;
/// xor r8d, r8d; xor r9d, r9d; syscall; neg eax; mov edi, eax; mov eax,
/// 60; syscall`.
#[must_use]
pub fn calling(number: u32, arguments: [u32; 3]) -> Vec<u8> {
    let mut code = Vec::new();
    for (opcode, value) in [
        (0xb8, number),
        (0xbf, arguments[0]),
        (0xbe, arguments[1]),
        (0xba, arguments[2]),
    ] {
        code.push(opcode);
        code.extend_from_slice(&value.to_le_bytes());
    }
    code.extend_from_slice(&[0x45, 0x31, 0xd2, 0x45, 0x31, 0xc0, 0x45, 0x31, 0xc9]);
    code.extend_from_slice(&[0x0f, 0x05, 0xf7, 0xd8, 0x89, 0xc7]);
    code.extend_from_slice(&[0xb8, 0x3c, 0, 0, 0, 0x0f, 0x05]);
    program_of_64_bits(&code)
}

/// A program of x86-64 that waits for a signal, `pause(2)`, and ends with
/// status nought after one it was not ended by: a process that stays.
#[must_use]
pub fn pausing() -> Vec<u8> {
    program_of_64_bits(
        &[
            [0xb8, 0x22, 0, 0, 0, 0x0f, 0x05].as_slice(),
            EXIT_OF_64_BITS,
        ]
        .concat(),
    )
}

#[cfg(test)]
mod tests {
    use super::{UNSUPPORTED, calling, object_of_64_bits, program_of_64_bits};

    /// Verifies: REQ-PERM-189 (the program its breakers run). Technique:
    /// partition -- a call's number and each of its arguments. Oracle: the Intel SDM's encodings of `mov r32,
    /// imm32` (B8+r), `xor`, `syscall` (0F 05), `neg` (F7 /3) and `mov
    /// r/m32, r32` (89 /r).
    #[test]
    fn a_call_s_program_loads_its_number_and_arguments_and_ends_with_its_error() {
        let program = calling(425, [1, 2, 3]);
        let code = &program[120..];
        assert_eq!(&code[..5], &[0xb8, 0xa9, 1, 0, 0], "mov eax, 425");
        assert_eq!(&code[5..10], &[0xbf, 1, 0, 0, 0], "mov edi, 1");
        assert_eq!(&code[10..15], &[0xbe, 2, 0, 0, 0], "mov esi, 2");
        assert_eq!(&code[15..20], &[0xba, 3, 0, 0, 0], "mov edx, 3");
        assert_eq!(&code[29..31], &[0x0f, 0x05], "syscall");
        assert_eq!(
            &code[31..35],
            &[0xf7, 0xd8, 0x89, 0xc7],
            "its error, the status"
        );
        assert_eq!(program.len(), program_of_64_bits(code).len());
        // ENOSYS, 38 in asm-generic/errno.h.
        assert_eq!(UNSUPPORTED, 38);
    }

    /// Verifies: REQ-BUILD-785 (the module a signer's test hands it).
    /// Technique: example. Oracle: the one reader of ELF's, which takes it
    /// as a relocatable object of x86-64 (`EM_X86_64`, 62) of no section.
    #[test]
    fn an_object_is_relocatable_for_x86_64_and_carries_its_body() {
        let object = object_of_64_bits(b"a module");
        assert_eq!(
            atomos_elf::relocatable(&object, 62).map(|sections| sections.len()),
            Ok(0)
        );
        assert!(object.ends_with(b"a module"));
        assert_eq!(object.len(), 64 + 8);
    }
}
