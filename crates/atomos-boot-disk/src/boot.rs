// SPDX-License-Identifier: Apache-2.0

//! The words PID 1 and the build share for a start: the kernel's modules
//! the initramfs carries for `atomos-init` and where, the parameter atomos
//! Setup's profile adds to the image's own line, and the words and places
//! `atomos-init` is run by as a program of the started system (decisions
//! 0269 and 0293) -- written once, here, so that the build lays what PID 1
//! reads (archreview-r57) without linking PID 1. And the command line read
//! as the kernel reads it ([`parameters`]), with the question a start asks
//! of it on its own -- whether it is atomos Setup's -- which PID 1 and the
//! trial's generator ask alike.

/// The target atomos Setup starts into (storage design §9.1, roadmap
/// M8.24): the image's own system, its initialisation (`sysinit.target`)
/// and nothing that opens the vault, listens, reaches a network or takes a
/// login.
pub const SETUP_TARGET: &str = "atomos-setup.target";

/// The one parameter atomos Setup's profile of the UKI adds after the
/// image's own line -- `systemd.unit=`, systemd's, naming [`SETUP_TARGET`]
/// -- and the one the kernel's line may end in beyond the image's.
pub const SETUP_PARAMETER: (&str, &str) = ("systemd.unit", SETUP_TARGET);

/// A parameter as the kernel reads it: its name, and its value where it has
/// one.
pub type Parameter<'a> = (&'a str, Option<&'a str>);

/// The command line as text, whatever bytes a boot loader put in it.
///
/// Not refused for a byte that is not UTF-8: in somebody else's parameter it
/// would make the whole line unreadable, and with it the boot -- and
/// atomos Setup's parameter beside it. Ours are ASCII, and a value of ours with such a
/// byte in it is refused by PID 1's `read`, as any other wrong value is.
#[must_use]
pub fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// The command line as the kernel reads it, parameter by parameter: a name,
/// and the value after its first `=` when there is one.
///
/// `/proc/cmdline` is the text as it was given, quotes and all, and the kernel
/// splits it its own way (`next_arg` in `lib/cmdline.c`): at whitespace that is
/// not inside double quotes, with the quotes around a value -- or around the
/// whole parameter -- taken off. Split at every space instead, a quoted value
/// with atomos Setup's parameter in it would have been a start of Setup, and
/// `atomos.upper_size="4GiB"` not a size.
pub fn parameters(cmdline: &str) -> impl Iterator<Item = Parameter<'_>> {
    // What the kernel's `isspace` is among ASCII's characters, which is
    // one more than Rust's `is_ascii_whitespace`: the vertical tab.
    let space = |c: char| matches!(c, ' ' | '\t' | '\n' | '\x0b' | '\x0c' | '\r');
    let mut rest = cmdline;
    std::iter::from_fn(move || {
        rest = rest.trim_start_matches(space);
        if rest.is_empty() {
            return None;
        }
        let quoted = rest.starts_with('"');
        let start = usize::from(quoted);
        let mut in_quote = quoted;
        let length = rest[start..]
            .find(|c: char| {
                if space(c) && !in_quote {
                    return true;
                }
                if c == '"' {
                    in_quote = !in_quote;
                }
                false
            })
            .unwrap_or(rest.len() - start);
        let token = &rest[start..start + length];
        rest = &rest[start + length..];
        Some(as_the_kernel_reads(token, quoted))
    })
}

/// One parameter, its quotes taken off the way the kernel takes them off: the
/// one opening a value with the one closing the parameter, and otherwise the
/// one closing a parameter that opened with one -- never both.
fn as_the_kernel_reads(token: &str, quoted: bool) -> (&str, Option<&str>) {
    let closed = token.ends_with('"');
    let Some((name, value)) = token.split_once('=') else {
        let name = if quoted && closed {
            &token[..token.len() - 1]
        } else {
            token
        };
        return (name, None);
    };
    let value = match value.strip_prefix('"') {
        Some(inside) => inside.strip_suffix('"').unwrap_or(inside),
        None if quoted && closed => &value[..value.len() - 1],
        None => value,
    };
    (name, Some(value))
}

/// Whether the kernel's line `cmdline` ends in atomos Setup's
/// [`SETUP_PARAMETER`]: read on its own, for a boot that failed before
/// PID 1's `read` could hold the line -- a start of Setup is no try of the version
/// even then (roadmap M8.32), and what it says next is Setup's
/// (PID 1's `NextStep`).
#[must_use]
pub fn asks_for_setup(cmdline: &str) -> bool {
    parameters(cmdline).last() == Some((SETUP_PARAMETER.0, Some(SETUP_PARAMETER.1)))
}

/// The kernel modules to load first, in the order they are loaded:
/// `squashfs`, which the system is, then `overlay`, which lays the writable
/// layer over it. A module built into the kernel is not there to load, and
/// is no error. Roots of the initramfs's modules, as the build lays them
/// (`deliver::DECLARED`).
pub const MODULES: &[&str] = &["squashfs", "overlay"];

/// Where the initramfs keeps the kernel's modules `atomos-init` loads: a
/// tree of the kernel's own, by their places below its module directory,
/// with the `modules.dep`, `modules.softdep` and `modules.alias` of just
/// those -- [`MODULES`], the drivers that find the disks the system's slot
/// may be on and read the verified root from it ([`crate::verity::MODULES`]),
/// and the EFI variables' ([`crate::esp::EFIVARS_MODULE`]), each with what it
/// needs (decision 0061, roadmap M15.71).
pub const MODULE_DIRECTORY: &str = "/modules";

/// What `atomos-init` is asked, as a program of the started system rather
/// than its first process, to put every console back on the screen
/// (decision 0269): by the unit that a failure of a machine with a screen
/// starts -- emergency and rescue mode, a desktop session that cannot
/// start -- so that a failure never leaves the firmware's logo standing.
pub const CONSOLES_ONTO_THE_SCREEN: &str = "consoles-onto-the-screen";

/// What `atomos-init` is asked, as a program of the started system, to hold
/// a compositor's session's console for the session's life (decision 0293,
/// rule 2): as root, the leader of a session of its own whose controlling
/// terminal the console is, given it by systemd on its standard input, so
/// that no process of the person's -- which a console that is free would be
/// handed to -- ever takes it. It holds the one descriptor and nothing
/// else, until the session's unit, bound to it, is stopped with it.
pub const HOLD_THE_CONSOLE: &str = "hold-the-console";

/// What `atomos-init` is asked, as a program of the started system, before
/// the SSH host key made at this start is sealed to the TPM (decision
/// 0065): whether a key may be sealed at this boot -- PCR 12 noughts -- said
/// where it may not, before the TPM is asked anything
/// (`atomos_init::sealing::allowed`).
pub const SEALING_ALLOWED: &str = "sealing-allowed";

/// What `atomos-init` is asked, as a program of the started system, once
/// `systemd-creds` sealed the SSH host key made at this start: the sealing
/// proven, its record and the new key put on the ESP where none is, the
/// installation's mark and the public half taken away, in one process
/// (`atomos_init::sealing::keep`).
pub const KEEP_THE_SEALED_HOST_KEY: &str = "keep-the-sealed-host-key";

/// What `atomos-init` is asked, as a program of the started system, once
/// the unit that opens the sealed SSH host key PID 1 handed on stopped:
/// whether the key is in place, and where it is not, said in the journal
/// that this start offers no SSH, and the next step
/// (`atomos_init::sealing::Opening`).
pub const HOST_KEY_OPENED: &str = "host-key-opened";

/// The words `atomos-init` is asked as a program of the started system,
/// each alone.
pub const AS_A_PROGRAM: [&str; 5] = [
    CONSOLES_ONTO_THE_SCREEN,
    HOLD_THE_CONSOLE,
    SEALING_ALLOWED,
    KEEP_THE_SEALED_HOST_KEY,
    HOST_KEY_OPENED,
];

/// Where every image carries `atomos-init` in its root, for emergency and
/// rescue mode (`atomos_init::emergency`) and for the words of
/// [`AS_A_PROGRAM`] its units run it with: the initramfs it starts from
/// lies out of reach once the root is entered.
pub const IN_THE_ROOT: &str = "/usr/lib/atomos/atomos-init";

/// The unit that runs [`IN_THE_ROOT`] [`CONSOLES_ONTO_THE_SCREEN`], as
/// root, where a failure of a machine with a screen starts it.
pub const CONSOLES_UNIT: &str = "atomos-consoles.service";

#[cfg(test)]
mod tests {
    use super::{SETUP_PARAMETER, asks_for_setup, parameters, text};

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        #[test]
        fn plain_words_are_the_parameters_they_look_like(
            words in proptest::collection::vec("[a-z._]{1,8}(=[a-z0-9%]{0,6})?", 0..8),
            // Every character of the kernel's `isspace`, the vertical tab
            // that Rust's white space lacks among them.
            gaps in proptest::collection::vec("[ \t\n\x0B\x0C\r]{1,3}", 8),
        ) {
            // Without a quote anywhere, the kernel's way is splitting at
            // whitespace and then at the first `=`.
            let cmdline: String = words
                .iter()
                .zip(&gaps)
                .flat_map(|(word, gap)| [word.as_str(), gap.as_str()])
                .collect();
            let read: Vec<(&str, Option<&str>)> = parameters(&cmdline).collect();
            let expected: Vec<(&str, Option<&str>)> = words
                .iter()
                .map(|word| match word.split_once('=') {
                    Some((name, value)) => (name, Some(value)),
                    None => (word.as_str(), None),
                })
                .collect();
            proptest::prop_assert_eq!(read, expected);
        }

        #[test]
        fn a_quoted_value_with_spaces_is_one_value(
            name in "[a-z.]{1,8}",
            value in "[a-z0-9 ]{0,12}",
        ) {
            let cmdline = format!("ro {name}=\"{value}\" quiet");
            let read: Vec<(&str, Option<&str>)> = parameters(&cmdline).collect();
            proptest::prop_assert_eq!(
                read,
                vec![("ro", None), (name.as_str(), Some(value.as_str())), ("quiet", None)]
            );
        }

        #[test]
        fn any_command_line_is_read_without_a_panic(cmdline in "\\PC*") {
            // Whatever the bootloader was given: quotes left open, an `=`
            // first, a lone quote, anything. A panic in PID 1 is a machine
            // that does not boot.
            let _ = parameters(&cmdline).count();
            let _ = asks_for_setup(&cmdline);
        }
    }

    /// The cases the property `plain_words_are_the_parameters_they_look_like`
    /// draws since its gaps are every character of the kernel's `isspace`
    /// among ASCII's, pinned: each parts two parameters alone. Technique:
    /// equivalence partition (each blank its own class). Oracle:
    /// specification -- the kernel's `next_arg` splits at `isspace`.
    #[test]
    fn every_blank_of_the_kernel_s_isspace_parts_two_parameters() {
        for gap in [" ", "\t", "\n", "\x0b", "\x0c", "\r"] {
            let cmdline = format!("ro{gap}root=x");
            let read: Vec<(&str, Option<&str>)> = parameters(&cmdline).collect();
            assert_eq!(read, [("ro", None), ("root", Some("x"))], "{gap:?}");
        }
    }

    /// Verifies: REQ-BOOT-164. Technique: partition. Oracle: specification
    /// (the kernel's `next_arg` in `lib/cmdline.c`: quotes around a value or
    /// around the whole parameter taken off, and a quote left open running to
    /// the line's end).
    #[test]
    fn quotes_are_taken_off_as_the_kernel_takes_them_off() {
        let read: Vec<(&str, Option<&str>)> =
            parameters("\"quiet\" \"size=4G\" name=\"a b\" open=\"x y").collect();
        assert_eq!(
            read,
            [
                ("quiet", None),
                ("size", Some("4G")),
                ("name", Some("a b")),
                ("open", Some("x y")),
            ]
        );
        let unclosed: Vec<(&str, Option<&str>)> = parameters("\"word other").collect();
        assert_eq!(unclosed, [("word other", None)]);
    }

    /// Verifies: REQ-BOOT-164. Technique: partition. Oracle: specification
    /// (the kernel splits at `isspace`, and a word inside another parameter's
    /// quotes is part of its value).
    #[test]
    fn a_word_inside_another_parameters_quotes_is_not_a_parameter() {
        // One parameter, whose value happens to mention atomos Setup's:
        // split at every space, it was a start of Setup.
        let setup = format!("{}={}", SETUP_PARAMETER.0, SETUP_PARAMETER.1);
        assert!(!asks_for_setup(&format!("quiet note=\"then {setup}\"")));
        assert!(asks_for_setup(&format!("note=\"a b\"\t{setup}")));
        // And one the kernel splits at a vertical tab, which Rust's ASCII
        // white space does not include.
        assert!(asks_for_setup(&format!("ro\x0b{setup}")));
        assert!(!asks_for_setup("quiet ro"));
    }

    /// Verifies: REQ-BOOT-164. Technique: decision-table. Oracle:
    /// specification (atomos Setup's profile ends the image's line with its
    /// one parameter; roadmap M8.24, M8.32).
    #[test]
    fn atomos_setup_s_line_ends_in_its_parameter() {
        let setup = format!("ro quiet {}={}", SETUP_PARAMETER.0, SETUP_PARAMETER.1);
        assert!(asks_for_setup(&setup));
        assert!(!asks_for_setup(&format!("{setup} quiet")));
        assert!(!asks_for_setup("ro quiet"));
        assert!(!asks_for_setup(&format!("{setup} init=/bin/sh")));
        assert!(!asks_for_setup("ro systemd.unit=rescue.target"));
        assert!(!asks_for_setup(""));
    }

    /// Verifies: REQ-BOOT-164. Technique: partition. Oracle: specification
    /// (a byte that is not UTF-8 is replaced, never a reason to refuse the
    /// line).
    #[test]
    fn a_byte_that_is_not_utf_8_leaves_the_rest_of_the_line_readable() {
        let setup = format!("{}={}", SETUP_PARAMETER.0, SETUP_PARAMETER.1);
        let mut bytes = b"quiet label=caf\xe9 ".to_vec();
        bytes.extend_from_slice(setup.as_bytes());
        let line = text(&bytes);
        assert_eq!(line, format!("quiet label=caf\u{fffd} {setup}"));
        assert!(asks_for_setup(&line));
    }
}
