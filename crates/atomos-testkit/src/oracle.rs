// SPDX-License-Identifier: Apache-2.0

//! Debian's programs an oracle test asks (§7), as an image installs them,
//! laid over the machine's own ([decision 0077]).
//!
//! The packages are pinned in `ci/oracles/packages.lock` and laid out by
//! `cargo xtask oracles lay`; the mechanism stage lays them out and names
//! the directory to the tests in [`ENVIRONMENT`]. A test lays that
//! directory's `usr` and `etc` over the machine's, as the first thing a
//! script does as root of a user and mount namespace of its own
//! ([`laid_over`]), and runs the programs there: Unbound and Kea are the
//! image's, at the image's version, on a machine that installed neither --
//! and the machine's own are untouched, outside the namespace and in it,
//! where whatever the environment does not hold is still the machine's.
//! What a test lays above the environment -- the files an image writes for
//! those programs -- goes into the same overlay ([`laid_over_with`]): an
//! overlay laid over another is refused once the stack is deeper than the
//! kernel's limit, which a machine whose root is an overlay reaches at once.
//!
//! A daemon started there is started in the sandbox its unit gives it as far
//! as a unit's words are a kernel's filter ([`confined`]): the address
//! families it may open, `RestrictAddressFamilies=`, as the seccomp filter
//! systemd installs for them. A family its unit leaves out is otherwise
//! found missing on the first machine that boots the image.
//!
//! [decision 0077]: ../../../docs/decisions/0077-oracles-from-pinned-debian-packages.md

use std::ffi::OsStr;
use std::path::Path;

/// The variable that names the laid-out environment to a test.
pub const ENVIRONMENT: &str = "ATOMOS_ORACLES";

/// What a script run as root of a user and mount namespace of its own does
/// first: the environment's `/usr` and `/etc` laid over the machine's, each
/// an overlay whose upper layer is the environment's.
///
/// # Panics
///
/// Where [`ENVIRONMENT`] names no directory, or one whose path an overlay's
/// options cannot say: an oracle test is run by the mechanism stage, which
/// lays the environment out and names it, or by hand after
/// `cargo xtask oracles lay`, whose answer is the directory to name.
#[must_use]
pub fn laid_over() -> String {
    laid_over_with(&[])
}

/// [`laid_over`], with `layers` above the environment, the topmost first:
/// one overlay over `/usr` and one over `/etc`, each carrying every layer
/// that has that directory, the environment's, and the machine's own
/// lowest. Each mount is a command of its own that ends the script where it
/// fails, so that a refused overlay is reported where it is refused rather
/// than by the first program that misses what it would have laid.
///
/// # Panics
///
/// As [`laid_over`], and where a layer's path is one an overlay's options
/// cannot say.
#[must_use]
pub fn laid_over_with(layers: &[&Path]) -> String {
    script(std::env::var_os(ENVIRONMENT).as_deref(), layers)
}

/// [`laid_over_with`], of the environment `named` names.
fn script(named: Option<&OsStr>, layers: &[&Path]) -> String {
    let root = named
        .and_then(OsStr::to_str)
        .filter(|root| Path::new(root).join("usr").is_dir())
        .unwrap_or_else(|| {
            panic!(
                "{ENVIRONMENT} names no environment laid out: an oracle test runs Debian's \
                 programs as `cargo xtask oracles lay` lays them out, and is run by \
                 `cargo xtask ci mechanism`, or with {ENVIRONMENT} set to the directory that \
                 command answers"
            )
        });
    sayable(&format!("{ENVIRONMENT} names"), root);
    let layers: Vec<(&Path, &str)> = layers
        .iter()
        .map(|layer| {
            let said = layer.to_str().unwrap_or_default();
            sayable("a layer is", said);
            (*layer, said)
        })
        .collect();
    ["usr", "etc"]
        .iter()
        .map(|top| {
            let lower: Vec<String> = layers
                .iter()
                .filter(|(layer, _)| layer.join(top).is_dir())
                .map(|(_, said)| format!("{said}/{top}"))
                .chain([format!("{root}/{top}"), format!("/{top}")])
                .collect();
            format!(
                "mount -t overlay overlay -o lowerdir={} /{top} || exit 1",
                lower.join(":")
            )
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// Refuse a path an overlay's options cannot say: they are separated by
/// commas and its layers by colons, and the script is the shell's -- a path
/// with any of them, or with a quote or a space, or none at all, is one the
/// mount cannot be told.
fn sayable(what: &str, path: &str) {
    assert!(
        !path.is_empty()
            && path
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/._-+".contains(&b)),
        "{what} {path:?}, a path an overlay's options cannot say"
    );
}

/// The address families the kernel knows by the names a unit's
/// `RestrictAddressFamilies=` gives them, those atomos's units name
/// (`<sys/socket.h>`).
const FAMILIES: [(&str, u32); 7] = [
    ("AF_UNIX", 1),
    ("AF_INET", 2),
    ("AF_INET6", 10),
    ("AF_NETLINK", 16),
    ("AF_PACKET", 17),
    ("AF_PPPOX", 24),
    ("AF_ALG", 38),
];

/// The audit architecture of x86-64 (`AUDIT_ARCH_X86_64`), the one the
/// images are built for.
const X86_64: u32 = 0xC000_003E;

/// `socket(2)`'s number on x86-64.
const SOCKET: u32 = 41;

/// Where the x32 system calls start, numbered over x86-64's under the same
/// audit architecture.
const X32: u32 = 0x4000_0000;

/// `EAFNOSUPPORT`, what systemd's filter answers a family it leaves out with.
const EAFNOSUPPORT: u32 = 97;

/// What a seccomp filter returns for a call it allows.
const ALLOW: u32 = 0x7FFF_0000;
/// What it returns for a call it refuses, the error number or'ed into it.
const ERRNO: u32 = 0x0005_0000;
/// What it returns to have the process killed.
const KILL: u32 = 0x8000_0000;

/// The classic BPF instruction that loads a word of `seccomp_data`
/// (`BPF_LD | BPF_W | BPF_ABS`).
const LOAD: u16 = 0x20;
/// The jump on equal (`BPF_JMP | BPF_JEQ | BPF_K`).
const JUMP_EQUAL: u16 = 0x15;
/// The jump on greater or equal (`BPF_JMP | BPF_JGE | BPF_K`).
const JUMP_GREATER_EQUAL: u16 = 0x35;
/// The return of a constant (`BPF_RET | BPF_K`).
const RETURN: u16 = 0x06;

/// Where `seccomp_data` holds the system call's number.
const NUMBER: u32 = 0;
/// Where it holds the architecture.
const ARCHITECTURE: u32 = 4;
/// Where it holds the first argument, whose low half is first on x86-64.
const FIRST_ARGUMENT: u32 = 16;

/// The seccomp filter systemd installs for `RestrictAddressFamilies=` with
/// `families` (an allow list): `socket(2)` of a family outside it refused
/// with `EAFNOSUPPORT`, every other call allowed, and any architecture but
/// x86-64's -- x32's calls under it among them -- killed, as the baseline's
/// `SystemCallArchitectures=native` does. A `sock_fprog`'s instructions, as
/// `bwrap --seccomp` reads them.
///
/// # Panics
///
/// Where a family is not one atomos's units name: `AF_UNIX`, `AF_INET`,
/// `AF_INET6`, `AF_NETLINK`, `AF_PACKET`, `AF_PPPOX` or `AF_ALG`.
#[must_use]
pub fn address_families(families: &[&str]) -> Vec<u8> {
    let mut program = vec![
        (LOAD, 0, 0, ARCHITECTURE),
        (JUMP_EQUAL, 1, 0, X86_64),
        (RETURN, 0, 0, KILL),
        (LOAD, 0, 0, NUMBER),
        (JUMP_GREATER_EQUAL, 0, 1, X32),
        (RETURN, 0, 0, KILL),
        // Any call but socket(2) allowed.
        (JUMP_EQUAL, 1, 0, SOCKET),
        (RETURN, 0, 0, ALLOW),
        (LOAD, 0, 0, FIRST_ARGUMENT),
    ];
    // Each family the unit names allowed, by the return after its test.
    for family in families {
        let (_, number) = FAMILIES
            .iter()
            .find(|(name, _)| name == family)
            .unwrap_or_else(|| panic!("{family} is not an address family this filter knows"));
        program.extend([(JUMP_EQUAL, 0, 1, *number), (RETURN, 0, 0, ALLOW)]);
    }
    program.push((RETURN, 0, 0, ERRNO | EAFNOSUPPORT));
    program
        .into_iter()
        .flat_map(|(code, then, otherwise, operand)| {
            let mut instruction = code.to_le_bytes().to_vec();
            instruction.extend([then, otherwise]);
            instruction.extend(operand.to_le_bytes());
            instruction
        })
        .collect()
}

/// A command started in the sandbox of a unit that says
/// `RestrictAddressFamilies=` with `families`: the [`address_families`]
/// filter written to `filter`, and the words a script puts before the
/// command -- bubblewrap, pinned in the environment, loading it over every
/// mount and namespace the script already has, as root of it with every
/// capability it has, and ended where bubblewrap is: a script that stops
/// the daemon by the process it started stops the daemon.
///
/// # Panics
///
/// As [`address_families`]; where `filter` cannot be written, or is a path
/// the script cannot say.
#[must_use]
pub fn confined(families: &[&str], filter: &Path) -> String {
    let said = filter.to_str().unwrap_or_default();
    sayable("the filter is", said);
    std::fs::write(filter, address_families(families)).unwrap_or_else(|error| {
        panic!(
            "the filter cannot be written to {said}: {}",
            atomos_error::said(&error)
        )
    });
    format!("3< {said} bwrap --dev-bind / / --cap-add ALL --die-with-parent --seccomp 3 --")
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::path::Path;

    use super::{ENVIRONMENT, address_families, confined, laid_over, laid_over_with, script};

    /// An environment laid out, as far as [`script`] looks: its `usr`.
    fn environment() -> tempfile::TempDir {
        let laid = tempfile::tempdir().expect("a directory of the test's own");
        std::fs::create_dir(laid.path().join("usr")).expect("made");
        laid
    }

    /// Verifies: REQ-CI-570. Technique: partition. Oracle: specification (the
    /// environment's root handed to the test, laid over the machine's).
    #[test]
    fn the_environment_s_usr_and_etc_are_laid_over_the_machine_s() {
        let laid = environment();
        let root = laid.path().to_str().expect("a plain path");
        assert_eq!(
            script(Some(OsStr::new(root)), &[]),
            format!(
                "mount -t overlay overlay -o lowerdir={root}/usr:/usr /usr || exit 1; mount -t \
                 overlay overlay -o lowerdir={root}/etc:/etc /etc || exit 1"
            )
        );
    }

    /// Verifies: REQ-CI-771. Technique: exhaustive. Oracle: specification
    /// (overlayfs's `lowerdir`, its topmost layer first).
    ///
    /// Every stack of up to three layers above the environment, each with
    /// `usr`, `etc`, both or neither: one overlay a directory however many
    /// layers -- an overlay over an overlay is refused past the kernel's
    /// depth, which a machine whose root is an overlay reaches with the
    /// second -- each layer that has the directory in it, in the order given,
    /// then the environment's, then the machine's; each mount ending the
    /// script where it is refused.
    #[test]
    fn every_stack_of_layers_is_one_overlay_a_directory_its_topmost_layer_first() {
        let laid = environment();
        let root = laid.path().to_str().expect("a plain path");
        // A layer of each kind: what it holds of `usr` and `etc`.
        let kinds = [[false, false], [true, false], [false, true], [true, true]];
        let made: Vec<tempfile::TempDir> = kinds
            .iter()
            .map(|holds| {
                let layer = tempfile::tempdir().expect("a directory of the test's own");
                for (top, held) in ["usr", "etc"].iter().zip(holds) {
                    if *held {
                        std::fs::create_dir(layer.path().join(top)).expect("made");
                    }
                }
                layer
            })
            .collect();
        let mut stacks: Vec<Vec<usize>> = vec![Vec::new()];
        for depth in 1..=3 {
            let shorter: Vec<Vec<usize>> = stacks
                .iter()
                .filter(|stack| stack.len() == depth - 1)
                .cloned()
                .collect();
            for stack in shorter {
                for kind in 0..kinds.len() {
                    stacks.push([stack.clone(), vec![kind]].concat());
                }
            }
        }
        assert_eq!(
            stacks.len(),
            1 + 4 + 16 + 64,
            "every stack of up to three layers"
        );
        for stack in stacks {
            let layers: Vec<&Path> = stack.iter().map(|kind| made[*kind].path()).collect();
            let expected: Vec<String> = ["usr", "etc"]
                .iter()
                .enumerate()
                .map(|(at, top)| {
                    let mut lower: Vec<String> = stack
                        .iter()
                        .filter(|kind| kinds[**kind][at])
                        .map(|kind| format!("{}/{top}", made[*kind].path().display()))
                        .collect();
                    lower.extend([format!("{root}/{top}"), format!("/{top}")]);
                    format!(
                        "mount -t overlay overlay -o lowerdir={} /{top} || exit 1",
                        lower.join(":")
                    )
                })
                .collect();
            assert_eq!(
                script(Some(OsStr::new(root)), &layers),
                expected.join("; "),
                "the layers {stack:?}"
            );
        }
    }

    #[test]
    fn the_environment_laid_over_is_the_one_the_variable_names() {
        // Set or not, as whoever runs the tests has it: the same script, or
        // the same refusal -- with layers above it or none.
        let named = std::env::var_os(ENVIRONMENT);
        assert_eq!(
            std::panic::catch_unwind(laid_over).ok(),
            std::panic::catch_unwind(|| script(named.as_deref(), &[])).ok()
        );
        let extra = tempfile::tempdir().expect("a directory of the test's own");
        assert_eq!(
            std::panic::catch_unwind(|| laid_over_with(&[extra.path()])).ok(),
            std::panic::catch_unwind(|| script(named.as_deref(), &[extra.path()])).ok()
        );
    }

    #[test]
    #[should_panic(expected = "ATOMOS_ORACLES names no environment laid out")]
    fn a_test_without_the_environment_says_how_it_is_laid_out() {
        let _ = script(None, &[]);
    }

    #[test]
    #[should_panic(expected = "ATOMOS_ORACLES names no environment laid out")]
    fn a_directory_without_its_usr_is_no_environment() {
        let empty = tempfile::tempdir().expect("a directory of the test's own");
        let _ = script(Some(empty.path().as_os_str()), &[]);
    }

    #[test]
    #[should_panic(expected = "a path an overlay's options cannot say")]
    fn a_path_an_overlay_cannot_be_told_is_refused() {
        let laid = tempfile::tempdir().expect("a directory of the test's own");
        let odd = laid.path().join("a,b");
        std::fs::create_dir_all(odd.join("usr")).expect("made");
        let _ = script(Some(odd.as_os_str()), &[]);
    }

    #[test]
    #[should_panic(expected = "a layer is \"/a:b\", a path an overlay's options cannot say")]
    fn a_layer_an_overlay_cannot_be_told_is_refused() {
        let laid = environment();
        let _ = script(Some(laid.path().as_os_str()), &[Path::new("/a:b")]);
    }

    /// What the seccomp filter `program` returns for system call `number`
    /// of architecture `architecture`, first argument `argument`: classic
    /// BPF, run as the kernel runs the instructions the filter is made of.
    fn ran(program: &[u8], architecture: u32, number: u32, argument: u32) -> u32 {
        let (words, rest) = program.as_chunks::<8>();
        assert!(rest.is_empty(), "whole instructions");
        let instructions: Vec<(u16, u8, u8, u32)> = words
            .iter()
            .map(|word| {
                (
                    u16::from_le_bytes([word[0], word[1]]),
                    word[2],
                    word[3],
                    u32::from_le_bytes([word[4], word[5], word[6], word[7]]),
                )
            })
            .collect();
        let (mut at, mut loaded) = (0, 0);
        loop {
            let (code, then, otherwise, operand) = instructions[at];
            let jump = |taken: bool| at + 1 + usize::from(if taken { then } else { otherwise });
            at = match code {
                0x20 => {
                    loaded = match operand {
                        0 => number,
                        4 => architecture,
                        16 => argument,
                        other => panic!("an offset the filter never reads: {other}"),
                    };
                    at + 1
                }
                0x15 => jump(loaded == operand),
                0x35 => jump(loaded >= operand),
                0x06 => return operand,
                other => panic!("an instruction the filter never has: {other:#x}"),
            };
        }
    }

    #[test]
    fn a_unit_s_address_families_are_the_filter_systemd_installs_for_them() {
        let filter = address_families(&["AF_UNIX", "AF_INET", "AF_NETLINK"]);
        // Refused with EAFNOSUPPORT, 97.
        let (x86_64, socket, allowed, refused, killed) =
            (0xC000_003E, 41, 0x7FFF_0000, 0x0005_0061, 0x8000_0000);
        // socket(2) of a family the unit names, and of one it leaves out.
        assert_eq!(ran(&filter, x86_64, socket, 1), allowed);
        assert_eq!(ran(&filter, x86_64, socket, 2), allowed);
        assert_eq!(ran(&filter, x86_64, socket, 16), allowed);
        assert_eq!(ran(&filter, x86_64, socket, 10), refused, "AF_INET6");
        assert_eq!(ran(&filter, x86_64, socket, 17), refused, "AF_PACKET");
        // Every other call, whatever its first argument.
        assert_eq!(ran(&filter, x86_64, 0, 17), allowed, "read(2)");
        // Another architecture's calls, and x32's under x86-64's.
        assert_eq!(ran(&filter, 0x4000_0003, socket, 1), killed, "i386");
        assert_eq!(ran(&filter, x86_64, 0x4000_0000 | socket, 1), killed);
        // And a unit that names none opens no socket at all.
        assert_eq!(ran(&address_families(&[]), x86_64, socket, 1), refused);
        // Every family atomos's units name is one the filter knows.
        let every = super::FAMILIES.map(|(name, _)| name);
        let all = address_families(&every);
        for (_, number) in super::FAMILIES {
            assert_eq!(ran(&all, x86_64, socket, number), allowed, "{number}");
        }
    }

    #[test]
    #[should_panic(expected = "AF_BLUETOOTH is not an address family this filter knows")]
    fn a_family_the_filter_does_not_know_is_refused() {
        let _ = address_families(&["AF_UNIX", "AF_BLUETOOTH"]);
    }

    #[test]
    fn a_confined_command_is_started_by_bubblewrap_loading_the_unit_s_filter() {
        let at = tempfile::tempdir().expect("a directory of the test's own");
        let filter = at.path().join("unbound.bpf");
        let said = filter.to_str().expect("a plain path");
        assert_eq!(
            confined(&["AF_UNIX", "AF_NETLINK"], &filter),
            format!(
                "3< {said} bwrap --dev-bind / / --cap-add ALL --die-with-parent --seccomp 3 --"
            )
        );
        assert_eq!(
            std::fs::read(&filter).expect("written"),
            address_families(&["AF_UNIX", "AF_NETLINK"])
        );
    }

    #[test]
    #[should_panic(expected = "the filter cannot be written to")]
    fn a_filter_that_cannot_be_written_is_said() {
        let at = tempfile::tempdir().expect("a directory of the test's own");
        let _ = confined(&["AF_UNIX"], &at.path().join("missing/unbound.bpf"));
    }

    #[test]
    #[should_panic(expected = "the filter is \"/a b\", a path an overlay's options cannot say")]
    fn a_filter_the_script_cannot_say_is_refused() {
        let _ = confined(&["AF_UNIX"], Path::new("/a b"));
    }
}
