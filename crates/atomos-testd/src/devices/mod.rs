// SPDX-License-Identifier: Apache-2.0

//! `grant-device`: a device granted to a running container the way
//! `KubeVirt`'s `virt-handler` grants a virtual machine's launcher a volume
//! hotplugged into it -- the second writer of the container's device
//! program that the claim `k3s:granted_devices` holds the cluster's
//! container runtime against (roadmap M11.22, kubevirt#14825).
//!
//! `virt-handler` finds the launcher's control group from
//! `/proc/<pid>/cgroup` and hands it, through `virt-chroot
//! set-cgroups-resources`, to the control-group code of runc
//! (`opencontainers/cgroups`, `fs2`) with the device rules it wants there:
//! a new `BPF_PROG_TYPE_CGROUP_DEVICE` program is loaded that allows them,
//! and attached in the place of the one program already there
//! (`BPF_F_REPLACE`; `devices/ebpf_linux.go`,
//! `LoadAttachCgroupDeviceFilter`, which attaches beside several and
//! detaches them after where there are more than one). Whoever
//! attached the program it replaces -- runc for the control-group file
//! system's driver, systemd for its own -- no longer knows of the grant:
//! under systemd's driver, systemd attaches its own program again whenever
//! it applies the container's unit anew (`daemon-reload`, `set-property`),
//! and every program attached must allow an access, so the granted device
//! is refused from then on.
//!
//! This subcommand does the same in Rust, through atomos-syscall's bpf(2):
//! the program is runc's `devicefilter` for the rules runc allows every
//! container ([`ALLOWED`], runc's `specconv.AllowedDevices`) and the one
//! device granted, read, written and made (`rwm`), and it is attached as
//! runc attaches it to a group with one program -- which a container's
//! group has under either driver (measurement 0408); a group with none or
//! several is refused rather than changed another way than the claim
//! measured. It says on its standard output what it found and what it
//! did; it changes nothing but the group's device program, and the device
//! node in the container is the caller's to make.
//!
//! What it decides -- the arguments, the device's kind, the rules, the
//! program's instructions, the program it replaces and what it says -- is
//! here and covered by the unit tests; the calls on the running machine
//! are [`kernel`]'s.

mod kernel;

use std::fmt;

use atomos_syscall::bpf::{
    DEVICE_ACCESS_MKNOD, DEVICE_ACCESS_READ, DEVICE_ACCESS_WRITE, DEVICE_BLOCK, DEVICE_CHARACTER,
};

pub(crate) use kernel::grant;

/// A device's kind, as a device program is told it
/// (`BPF_DEVCG_DEV_BLOCK`, `BPF_DEVCG_DEV_CHAR`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// A block device.
    Block,
    /// A character device.
    Character,
}

impl Kind {
    /// Its number in the program's context.
    const fn number(self) -> i32 {
        match self {
            Self::Block => DEVICE_BLOCK.cast_signed(),
            Self::Character => DEVICE_CHARACTER.cast_signed(),
        }
    }

    /// The kind of the file `node` is, by what its type says: a block or
    /// a character device's node, or refused.
    fn of(node: &str, block: bool, character: bool) -> Result<Self, String> {
        match (block, character) {
            (true, _) => Ok(Self::Block),
            (false, true) => Ok(Self::Character),
            (false, false) => Err(format!("{node} is no device node")),
        }
    }

    /// Its letter, as a rule of runc's and the kernel's v1 list say it.
    const fn letter(self) -> char {
        match self {
            Self::Block => 'b',
            Self::Character => 'c',
        }
    }
}

/// What a rule allows of its devices (`BPF_DEVCG_ACC_*`, the header's
/// numbers as atomos-syscall's oracle holds them): made by mknod.
const MKNOD: i32 = DEVICE_ACCESS_MKNOD.cast_signed();
/// Read.
const READ: i32 = DEVICE_ACCESS_READ.cast_signed();
/// Written.
const WRITE: i32 = DEVICE_ACCESS_WRITE.cast_signed();
/// Every access: `rwm`.
const EVERY: i32 = MKNOD | READ | WRITE;

/// One rule of a device program's list: the kind, the major and minor
/// numbers -- none for every one -- and the accesses it allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Rule {
    /// The kind of device.
    pub(crate) kind: Kind,
    /// The major number, or none for every major.
    pub(crate) major: Option<u32>,
    /// The minor number, or none for every minor.
    pub(crate) minor: Option<u32>,
    /// The accesses allowed, of [`MKNOD`], [`READ`] and [`WRITE`].
    pub(crate) access: i32,
}

impl fmt::Display for Rule {
    /// As the v1 device list says a rule: `c 1:3 rwm`, `b *:* m`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let number = |number: Option<u32>| number.map_or_else(|| "*".to_owned(), |n| n.to_string());
        let accesses: String = [(READ, 'r'), (WRITE, 'w'), (MKNOD, 'm')]
            .into_iter()
            .filter(|(access, _)| self.access & access != 0)
            .map(|(_, letter)| letter)
            .collect();
        write!(
            formatter,
            "{} {}:{} {accesses}",
            self.kind.letter(),
            number(self.major),
            number(self.minor)
        )
    }
}

/// A rule of one device.
const fn device(kind: Kind, major: u32, minor: u32) -> Rule {
    Rule {
        kind,
        major: Some(major),
        minor: Some(minor),
        access: EVERY,
    }
}

/// What runc allows every container, as `specconv.AllowedDevices` lists
/// it and `virt-handler` keeps for a launcher (`GenerateDefaultDeviceRules`
/// starts from it): any device made, but not opened; `/dev/null`,
/// `/dev/random`, `/dev/full`, `/dev/tty`, `/dev/zero`, `/dev/urandom`;
/// every pseudo-terminal and their multiplexer; the TUN device.
pub(crate) const ALLOWED: [Rule; 11] = [
    Rule {
        kind: Kind::Character,
        major: None,
        minor: None,
        access: MKNOD,
    },
    Rule {
        kind: Kind::Block,
        major: None,
        minor: None,
        access: MKNOD,
    },
    device(Kind::Character, 1, 3),
    device(Kind::Character, 1, 8),
    device(Kind::Character, 1, 7),
    device(Kind::Character, 5, 0),
    device(Kind::Character, 1, 5),
    device(Kind::Character, 1, 9),
    Rule {
        kind: Kind::Character,
        major: Some(136),
        minor: None,
        access: EVERY,
    },
    device(Kind::Character, 5, 2),
    device(Kind::Character, 10, 200),
];

/// The registers of eBPF the program uses: the context's address (R1, and
/// a scratch register once it is read), the verdict (R0), and the
/// context's kind (R2), access (R3), major (R4) and minor (R5).
const R0: u8 = 0;
/// R1.
const R1: u8 = 1;
/// R2.
const R2: u8 = 2;
/// R3.
const R3: u8 = 3;
/// R4.
const R4: u8 = 4;
/// R5.
const R5: u8 = 5;

/// One instruction, `struct bpf_insn` as the kernel reads it in the
/// machine's order: the operation, the destination and source registers,
/// the offset and the immediate.
fn instruction(code: u8, destination: u8, source: u8, offset: i16, immediate: i32) -> u64 {
    u64::from(code)
        | u64::from((destination & 0x0f) | (source << 4)) << 8
        | u64::from(offset.cast_unsigned()) << 16
        | u64::from(immediate.cast_unsigned()) << 32
}

/// `BPF_LDX | BPF_MEM | BPF_W`: a 32-bit word loaded from memory.
const LOAD_WORD: u8 = 0x61;
/// `BPF_ALU | BPF_AND | BPF_K`.
const AND_IMMEDIATE: u8 = 0x54;
/// `BPF_ALU | BPF_RSH | BPF_K`.
const SHIFT_RIGHT_IMMEDIATE: u8 = 0x74;
/// `BPF_ALU | BPF_MOV | BPF_X`.
const MOVE_REGISTER: u8 = 0xbc;
/// `BPF_ALU | BPF_MOV | BPF_K`.
const MOVE_IMMEDIATE: u8 = 0xb4;
/// `BPF_JMP | BPF_JNE | BPF_K`.
const JUMP_UNEQUAL_IMMEDIATE: u8 = 0x55;
/// `BPF_JMP | BPF_JNE | BPF_X`.
const JUMP_UNEQUAL_REGISTER: u8 = 0x5d;
/// `BPF_JMP | BPF_EXIT`.
const EXIT: u8 = 0x95;

/// The device program that allows what `rules` allow and refuses the rest,
/// as runc's `devicefilter` makes it: the context read into R2 to R5 once,
/// then for each rule its tests, each skipping to the next rule where it
/// fails, and an allowing exit where all pass; a refusing exit at the end.
///
/// # Errors
///
/// A rule whose number does not fit the signed immediate of an
/// instruction, which no device's does (a major of 12 bits, a minor of 20,
/// in Linux 6.12).
pub(crate) fn program(rules: &[Rule]) -> Result<Vec<u64>, String> {
    let mut instructions = vec![
        instruction(LOAD_WORD, R2, R1, 0, 0),
        instruction(AND_IMMEDIATE, R2, 0, 0, 0xffff),
        instruction(LOAD_WORD, R3, R1, 0, 0),
        instruction(SHIFT_RIGHT_IMMEDIATE, R3, 0, 0, 16),
        instruction(LOAD_WORD, R4, R1, 4, 0),
        instruction(LOAD_WORD, R5, R1, 8, 0),
    ];
    for rule in rules {
        let number =
            |number: u32| i32::try_from(number).map_err(|_| format!("{rule}: a number past 2^31"));
        let access = rule.access != EVERY;
        // The block's length, which each test's jump skips to the end of:
        // the kind's test, the access's three, the major's and the minor's
        // one each, and the allowing exit's two.
        let length: i16 = 1
            + if access { 3 } else { 0 }
            + i16::from(rule.major.is_some())
            + i16::from(rule.minor.is_some())
            + 2;
        let mut at: i16 = 1;
        instructions.push(instruction(
            JUMP_UNEQUAL_IMMEDIATE,
            R2,
            0,
            length - at,
            rule.kind.number(),
        ));
        if access {
            at += 3;
            instructions.extend([
                instruction(MOVE_REGISTER, R1, R3, 0, 0),
                instruction(AND_IMMEDIATE, R1, 0, 0, rule.access),
                instruction(JUMP_UNEQUAL_REGISTER, R1, R3, length - at, 0),
            ]);
        }
        for (register, value) in [(R4, rule.major), (R5, rule.minor)] {
            if let Some(value) = value {
                at += 1;
                instructions.push(instruction(
                    JUMP_UNEQUAL_IMMEDIATE,
                    register,
                    0,
                    length - at,
                    number(value)?,
                ));
            }
        }
        instructions.extend([
            instruction(MOVE_IMMEDIATE, R0, 0, 0, 1),
            instruction(EXIT, 0, 0, 0, 0),
        ]);
    }
    instructions.push(instruction(MOVE_IMMEDIATE, R0, 0, 0, 0));
    instructions.push(instruction(EXIT, 0, 0, 0, 0));
    Ok(instructions)
}

/// The program to replace among `there`, the numbers of the device
/// programs attached to a group: the one, as runc replaces it; none or
/// several refused (module).
pub(crate) fn the_one(there: &[u32]) -> Result<u32, String> {
    match there {
        [one] => Ok(*one),
        _ => Err(format!(
            "found the device programs {there:?}, where a container's group has one"
        )),
    }
}

/// What the kernel said refusing the program: `why`, and the verifier's
/// log as far as it wrote it, up to its first NUL.
pub(crate) fn refused(why: impl fmt::Display, log: &[u8]) -> String {
    let end = log.iter().position(|byte| *byte == 0).unwrap_or(log.len());
    format!(
        "the program refused: {why}: {}",
        String::from_utf8_lossy(&log[..end])
    )
}

/// The control group a process is in, as the unified hierarchy's line of
/// its `/proc/<pid>/cgroup` says it: `0::<path>`.
pub(crate) fn group_of(cgroup: &str) -> Result<&str, String> {
    cgroup
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .filter(|path| path.starts_with('/'))
        .ok_or_else(|| format!("no control group of the unified hierarchy in {cgroup:?}"))
}

/// What `grant-device` is asked: the process whose group is granted, and
/// the device node it is granted.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Asked<'a> {
    /// The process, by its number.
    pub(crate) pid: u32,
    /// The device node on this machine.
    pub(crate) node: &'a str,
}

/// `grant-device <pid> <device node>` read.
pub(crate) fn asked(arguments: &[String]) -> Result<Asked<'_>, String> {
    match arguments {
        [pid, node] => Ok(Asked {
            pid: pid
                .parse()
                .map_err(|_| format!("{pid:?} is no process's number"))?,
            node,
        }),
        _ => Err("asked as: grant-device <pid> <device node>".to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ALLOWED, Asked, Kind, Rule, asked, group_of, instruction, program, refused, the_one,
    };

    /// The program for the rules runc allows every container, a block for
    /// each rule of the shape runc's `devicefilter.go` gives one
    /// (`appendRule`) between the same prologue and refusing end (`init`,
    /// `finalize`): six to read the context, then the two `m` rules of six
    /// instructions -- the kind, the access masked and compared, the
    /// allowing exit -- the eight devices of five -- the kind, major and
    /// minor, the allowing exit -- the pseudo-terminals' of four, and the
    /// refusing exit. The blocks are in the list's order: runc passes its
    /// rules through its emulator of the v1 list first and appends them in
    /// another order, which for a list that only allows, ending refused,
    /// decides nothing (`the_program_allows_what_its_rules_allow`).
    ///
    /// Technique: equivalence classes of the rules' shapes. Oracle: the
    /// block shapes of runc's `appendRule`, from its documentation and
    /// tests; the verdicts by the interpreter below.
    #[test]
    fn the_program_is_runc_s_for_the_same_rules() {
        let instructions = program(&ALLOWED).expect("a program");
        assert_eq!(instructions.len(), 6 + 2 * 6 + 8 * 5 + 4 + 2);
        // The prologue: R2 the kind, R3 the access, R4 the major, R5 the
        // minor.
        assert_eq!(
            instructions[..6],
            [
                instruction(0x61, 2, 1, 0, 0),
                instruction(0x54, 2, 0, 0, 0xffff),
                instruction(0x61, 3, 1, 0, 0),
                instruction(0x74, 3, 0, 0, 16),
                instruction(0x61, 4, 1, 4, 0),
                instruction(0x61, 5, 1, 8, 0),
            ]
        );
        // `c *:* m`: past the kind, the access, and the allowing exit.
        assert_eq!(
            instructions[6..13],
            [
                instruction(0x55, 2, 0, 5, 2),
                instruction(0xbc, 1, 3, 0, 0),
                instruction(0x54, 1, 0, 0, 1),
                instruction(0x5d, 1, 3, 2, 0),
                instruction(0xb4, 0, 0, 0, 1),
                instruction(0x95, 0, 0, 0, 0),
                // The next rule's first: `b *:* m`.
                instruction(0x55, 2, 0, 5, 1),
            ]
        );
        // `c 1:3 rwm`: the kind, the major and the minor, each skipping
        // what is left of the block.
        assert_eq!(
            instructions[18..24],
            [
                instruction(0x55, 2, 0, 4, 2),
                instruction(0x55, 4, 0, 3, 1),
                instruction(0x55, 5, 0, 2, 3),
                instruction(0xb4, 0, 0, 0, 1),
                instruction(0x95, 0, 0, 0, 0),
                instruction(0x55, 2, 0, 4, 2),
            ]
        );
        // `c 136:* rwm`, no minor tested; and the refusing end.
        let pseudo = 6 + 2 * 6 + 6 * 5;
        assert_eq!(
            instructions[pseudo..pseudo + 4],
            [
                instruction(0x55, 2, 0, 3, 2),
                instruction(0x55, 4, 0, 2, 136),
                instruction(0xb4, 0, 0, 0, 1),
                instruction(0x95, 0, 0, 0, 0),
            ]
        );
        assert_eq!(
            instructions[instructions.len() - 2..],
            [instruction(0xb4, 0, 0, 0, 0), instruction(0x95, 0, 0, 0, 0)]
        );
    }

    /// The verdict of the device program `instructions` for an access of
    /// `access` to the device `kind` `major`:`minor`, by the eBPF semantics
    /// of the eight operations the program uses, as the kernel runs it on
    /// `struct bpf_cgroup_dev_ctx` (the kind in the low half of its first
    /// word, the access in the high half, then the major and the minor).
    fn verdict(instructions: &[u64], (kind, access, major, minor): (i32, i32, u32, u32)) -> u32 {
        let context = [
            u32::try_from((access << 16) | kind).expect("a word"),
            major,
            minor,
        ];
        let mut registers = [0_u64; 6];
        let mut at = 0_usize;
        loop {
            let word = *instructions.get(at).expect("within the program");
            let code = u8::try_from(word & 0xff).expect("a byte");
            let destination = usize::try_from((word >> 8) & 0x0f).expect("a register");
            let source = usize::try_from((word >> 12) & 0x0f).expect("a register");
            let offset = i16::from_ne_bytes(
                u16::try_from((word >> 16) & 0xffff)
                    .expect("16 bits")
                    .to_ne_bytes(),
            );
            let immediate = u64::from(u32::try_from(word >> 32).expect("32 bits"));
            let next = at + 1;
            let jump = |taken: bool| {
                if taken {
                    usize::try_from(i64::try_from(next).expect("small") + i64::from(offset))
                        .expect("within the program")
                } else {
                    next
                }
            };
            at = match code {
                0x61 => {
                    let field = usize::try_from(offset).expect("a field") / 4;
                    registers[destination] =
                        u64::from(*context.get(field).expect("a field of the context"));
                    next
                }
                0x54 => {
                    registers[destination] &= immediate;
                    next
                }
                0x74 => {
                    registers[destination] >>= immediate;
                    next
                }
                0xbc => {
                    registers[destination] = registers[source] & 0xffff_ffff;
                    next
                }
                0xb4 => {
                    registers[destination] = immediate;
                    next
                }
                0x55 => jump(registers[destination] != immediate),
                0x5d => jump(registers[destination] != registers[source]),
                0x95 => return u32::try_from(registers[0]).expect("a verdict"),
                other => panic!("no operation {other:#x} in a device program"),
            };
        }
    }

    /// Whether `rules` allow an access, as the v1 list reads an allowing
    /// list: one rule of the kind, whose numbers match or are any, whose
    /// accesses hold all of those asked.
    fn allowed(rules: &[Rule], (kind, access, major, minor): (i32, i32, u32, u32)) -> bool {
        rules.iter().any(|rule| {
            rule.kind.number() == kind
                && rule.major.is_none_or(|number| number == major)
                && rule.minor.is_none_or(|number| number == minor)
                && rule.access & access == access
        })
    }

    /// The program allows exactly what its rules allow, whatever their
    /// order: every kind, every access and its combinations, and devices
    /// listed, near those listed and of no rule -- runc's own defaults with
    /// a volume granted, in the list's order and reversed, as runc appends
    /// them.
    ///
    /// Technique: equivalence classes and boundary values of the accesses
    /// and numbers. Oracle: the v1 device list's semantics of an allowing
    /// list, by an interpreter of the program's eBPF.
    #[test]
    fn the_program_allows_what_its_rules_allow() {
        let granted = Rule {
            kind: Kind::Block,
            major: Some(230),
            minor: Some(0),
            access: 7,
        };
        let forward: Vec<Rule> = ALLOWED.into_iter().chain([granted]).collect();
        let reversed: Vec<Rule> = forward.iter().rev().copied().collect();
        let numbers = [
            (1, 3),
            (1, 4),
            (1, 8),
            (5, 0),
            (5, 2),
            (10, 200),
            (136, 0),
            (136, 7),
            (137, 0),
            (230, 0),
            (230, 1),
            (231, 0),
        ];
        let mut asked = 0;
        for rules in [&forward, &reversed] {
            let instructions = program(rules).expect("a program");
            for kind in [1, 2] {
                for access in 1..=7 {
                    for (major, minor) in numbers {
                        let access_of = (kind, access, major, minor);
                        assert_eq!(
                            verdict(&instructions, access_of) == 1,
                            allowed(rules, access_of),
                            "{access_of:?}"
                        );
                        asked += 1;
                    }
                }
            }
        }
        assert_eq!(asked, 2 * 2 * 7 * 12);
        // The granted volume read and written, and its neighbour refused.
        let instructions = program(&forward).expect("a program");
        assert_eq!(verdict(&instructions, (1, 6, 230, 0)), 1);
        assert_eq!(verdict(&instructions, (1, 6, 230, 1)), 0);
    }

    /// An instruction is `struct bpf_insn` in the machine's order: `r0 =
    /// 2; exit` as atomos-syscall's own test of a loaded program writes it,
    /// and a negative offset and immediate kept in their bits.
    ///
    /// Technique: known answers. Oracle: `<linux/bpf.h>`'s `struct
    /// bpf_insn`.
    #[test]
    fn an_instruction_is_laid_out_as_the_kernel_reads_it() {
        assert_eq!(instruction(0xb7, 0, 0, 0, 2), 0x0000_0002_0000_00b7);
        assert_eq!(instruction(0x95, 0, 0, 0, 0), 0x95);
        assert_eq!(instruction(0x5d, 1, 3, -1, -1), 0xffff_ffff_ffff_315d);
    }

    /// A number past what an immediate holds is refused, never wrapped into
    /// another device's.
    ///
    /// Technique: boundary value.
    #[test]
    fn a_number_past_an_immediate_is_refused() {
        let past = Rule {
            kind: Kind::Block,
            major: Some(1 << 31),
            minor: None,
            access: 7,
        };
        assert_eq!(
            program(&[past]),
            Err("b 2147483648:* rwm: a number past 2^31".to_owned())
        );
        let minor = Rule {
            minor: Some(u32::MAX),
            major: Some(7),
            ..past
        };
        assert!(program(&[minor]).is_err());
        let largest = Rule {
            major: Some((1 << 31) - 1),
            ..past
        };
        assert_eq!(
            program(&[largest]).map(|program| program.len()),
            Ok(6 + 4 + 2)
        );
    }

    /// A rule is said as the v1 list says one; one device's rule, as the
    /// list writes runc's devices, allows it every access.
    #[test]
    fn a_rule_is_said_as_the_device_list_says_it() {
        assert_eq!(super::device(Kind::Character, 1, 3), ALLOWED[2]);
        let said: Vec<String> = ALLOWED.iter().map(ToString::to_string).collect();
        assert_eq!(said[0], "c *:* m");
        assert_eq!(said[1], "b *:* m");
        assert_eq!(said[2], "c 1:3 rwm");
        assert_eq!(said[8], "c 136:* rwm");
        let written = Rule {
            access: 4,
            ..ALLOWED[2]
        };
        assert_eq!(written.to_string(), "c 1:3 w");
    }

    /// A block device's node and a character device's are each theirs,
    /// a file that is neither refused.
    ///
    /// Technique: equivalence classes. Oracle: stat(2)'s file types.
    #[test]
    fn a_device_node_s_kind_is_its_file_type() {
        assert_eq!(Kind::of("/dev/zd0", true, false), Ok(Kind::Block));
        assert_eq!(Kind::of("/dev/null", false, true), Ok(Kind::Character));
        assert_eq!(
            Kind::of("/x", false, false),
            Err("/x is no device node".to_owned())
        );
    }

    /// The one program of a group is replaced; none or several refused,
    /// naming what was found.
    ///
    /// Technique: boundary value.
    #[test]
    fn the_program_replaced_is_the_group_s_one() {
        assert_eq!(the_one(&[7]), Ok(7));
        assert_eq!(
            the_one(&[]),
            Err("found the device programs [], where a container's group has one".to_owned())
        );
        assert!(the_one(&[7, 8]).is_err());
    }

    /// A refusal says the kernel's error and the verifier's log up to its
    /// NUL, or all of it where it wrote none.
    ///
    /// Technique: boundary value.
    #[test]
    fn a_refusal_says_the_verifier_s_log() {
        assert_eq!(
            refused("EACCES", b"R0 !read_ok\n\0\0junk"),
            "the program refused: EACCES: R0 !read_ok\n"
        );
        assert_eq!(
            refused("EINVAL", b"all"),
            "the program refused: EINVAL: all"
        );
    }

    /// The unified hierarchy's line of a process's groups, whatever the
    /// lines of named hierarchies beside it; none, or a path that is none,
    /// refused.
    #[test]
    fn a_process_s_group_is_its_unified_line() {
        assert_eq!(
            group_of("0::/workload.slice/k3s.service/kubepods/x\n"),
            Ok("/workload.slice/k3s.service/kubepods/x")
        );
        assert_eq!(group_of("1:name=systemd:/a\n0::/b\n"), Ok("/b"));
        assert!(group_of("1:name=systemd:/a\n").is_err());
        assert!(group_of("0::x\n").is_err());
    }

    /// Asked with a process and a node, read; anything else refused with
    /// how it is asked.
    #[test]
    fn the_arguments_are_a_process_and_a_node() {
        let arguments = ["42".to_owned(), "/dev/loop0".to_owned()];
        assert_eq!(
            asked(&arguments),
            Ok(Asked {
                pid: 42,
                node: "/dev/loop0"
            })
        );
        let unnumbered = ["x".to_owned(), "/dev/loop0".to_owned()];
        assert_eq!(
            asked(&unnumbered),
            Err("\"x\" is no process's number".to_owned())
        );
        assert!(asked(&arguments[..1]).is_err());
        assert!(super::grant(&arguments[..1]).is_err());
        assert!(super::grant(&unnumbered).is_err());
    }
}
