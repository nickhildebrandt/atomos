// SPDX-License-Identifier: Apache-2.0

//! The decisions, separated from the syscalls that act on them.
//!
//! Everything here is a pure function of the kernel command line and a number
//! read from the kernel. That is not tidiness: it is the only part of PID 1
//! that can be tested without booting a machine, so it is worth having all of
//! it in one place and none of the rest mixed into it.

/// How large the writable layer may grow.
///
/// The root filesystem is a read-only squashfs held in RAM with a tmpfs over
/// it, so this is a cap on the tmpfs — not an allocation. Nothing is reserved;
/// the number is what the overlay may reach before writes start failing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpperSize {
    /// A share of the machine's memory. What almost every system wants,
    /// because the right number depends on the machine and not on the image.
    Percent(u8),
    /// An exact number of bytes, for a machine where the share is wrong.
    Bytes(u64),
}

impl UpperSize {
    /// The option string `mount` wants for the tmpfs.
    ///
    /// A percentage is passed through as a percentage rather than resolved to
    /// bytes here: tmpfs understands it, and letting the kernel do the
    /// arithmetic means the cap follows the memory the kernel actually has
    /// rather than the number we happened to read.
    #[must_use]
    pub fn mount_option(self) -> String {
        match self {
            Self::Percent(share) => format!("size={share}%"),
            Self::Bytes(bytes) => format!("size={bytes}"),
        }
    }
}

/// What the command line asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// The cap on the writable layer.
    pub upper_size: UpperSize,
    /// Whether the rescue shell is reachable.
    ///
    /// Off unless asked for, by name, on the command line. A root shell that
    /// appears by itself on a physical console is a back door and not a
    /// convenience (master prompt section 17).
    pub rescue: bool,
}

/// The share of memory the writable layer may reach when nothing says
/// otherwise: half of it, below what the machine needs to run (Q-229,
/// measurement 0052).
pub const DEFAULT_UPPER_SHARE: u8 = 50;

/// The parameter that sets the cap.
const UPPER_SIZE: &str = "atomos.upper_size";

/// The parameter that opens the rescue shell.
const RESCUE: &str = "atomos.rescue";

impl Default for Options {
    fn default() -> Self {
        Self {
            upper_size: UpperSize::Percent(DEFAULT_UPPER_SHARE),
            rescue: false,
        }
    }
}

/// A value of ours that is there and wrong, named with what it should have
/// looked like.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "{UPPER_SIZE}={value}: {why}. Write a share of memory such as 80%, or a size such as 4G, \
     512M, 1024K or a plain number of bytes"
)]
pub struct Error {
    /// The value as written.
    pub value: String,
    /// What is wrong with it.
    pub why: Unsized,
}

/// Why a value is no size of the upper layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Unsized {
    /// A share that is no whole number.
    #[error("not a whole percentage between 1 and 100")]
    Fraction,
    /// A share outside 1 to 100.
    #[error("a share outside 1 to 100")]
    Share,
    /// A size that is no number.
    #[error("not a number")]
    NotNumber,
    /// More bytes than a number holds.
    #[error("a size larger than any machine has memory")]
    Huge,
    /// Nothing.
    #[error("a size of zero, which is a system that cannot write anything")]
    Zero,
}

/// Read the options out of a kernel command line.
///
/// Unknown parameters are ignored, because the command line is not ours: the
/// kernel's own parameters are on it, and so is anything the operator added.
///
/// # Errors
///
/// [`Error`], naming the parameter and what it should have looked like, for
/// a value that is there and wrong. Silently falling back to the default
/// would mean a machine that boots with a setting nobody chose.
pub fn read(cmdline: &str) -> Result<Options, Error> {
    let mut options = Options {
        rescue: asks_for_rescue(cmdline),
        ..Options::default()
    };
    for (name, value) in parameters(cmdline) {
        if name == UPPER_SIZE {
            // Named with nothing after it is there and wrong, like any other
            // value that is not a size.
            options.upper_size = parse_size(value.unwrap_or_default())?;
        }
    }
    Ok(options)
}

/// The command line as text, whatever bytes a boot loader put in it.
///
/// Not refused for a byte that is not UTF-8: in somebody else's parameter it
/// would make the whole line unreadable, and with it the boot -- and
/// `atomos.rescue` beside it. Ours are ASCII, and a value of ours with such a
/// byte in it is refused by [`read`], as any other wrong value is.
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
/// with `atomos.rescue` in it would have been a request for the rescue shell,
/// and `atomos.upper_size="4G"` not a size.
fn parameters(cmdline: &str) -> impl Iterator<Item = (&str, Option<&str>)> {
    // What the kernel's `isspace` is, which is one more than Rust's: the
    // vertical tab.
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

/// Whether the kernel puts a line of its log of this `priority` on the
/// console itself: where the priority's number is below the console's level,
/// the first number `/proc/sys/kernel/printk` holds. Unread, it is taken as
/// not -- a line said twice is better than a line not said at all.
#[must_use]
pub fn echoed(priority: u8, printk: &str) -> bool {
    printk
        .split_whitespace()
        .next()
        .and_then(|level| level.parse::<u8>().ok())
        .is_some_and(|level| priority < level)
}

/// Whether the command line asks for the rescue shell, by name and as a bare
/// word.
///
/// On its own rather than only through [`read`]: the boots the rescue shell
/// is for are the ones where something is wrong, and a wrong value in another
/// parameter is one of them — refusing to see `atomos.rescue` because of it
/// would turn the shell off exactly when it was asked for.
#[must_use]
pub fn asks_for_rescue(cmdline: &str) -> bool {
    parameters(cmdline).any(|parameter| parameter == (RESCUE, None))
}

/// `80%`, or a byte count with an optional `K`, `M` or `G`.
fn parse_size(value: &str) -> Result<UpperSize, Error> {
    let refuse = |why| {
        Err(Error {
            value: value.to_owned(),
            why,
        })
    };

    if let Some(digits) = value.strip_suffix('%') {
        let Ok(share) = digits.parse::<u8>() else {
            return refuse(Unsized::Fraction);
        };
        if !(1..=100).contains(&share) {
            return refuse(Unsized::Share);
        }
        return Ok(UpperSize::Percent(share));
    }

    let (digits, scale) = match value.as_bytes().last() {
        Some(b'K' | b'k') => (&value[..value.len() - 1], 1024),
        Some(b'M' | b'm') => (&value[..value.len() - 1], 1024 * 1024),
        Some(b'G' | b'g') => (&value[..value.len() - 1], 1024 * 1024 * 1024),
        _ => (value, 1),
    };
    let Ok(count) = digits.parse::<u64>() else {
        return refuse(Unsized::NotNumber);
    };
    let Some(bytes) = count.checked_mul(scale) else {
        return refuse(Unsized::Huge);
    };
    if bytes == 0 {
        return refuse(Unsized::Zero);
    }
    Ok(UpperSize::Bytes(bytes))
}

/// The kernel modules to load, in the order they are loaded.
///
/// `loop` first, because the squashfs is a file and needs a block device in
/// front of it. Then `squashfs`, then `overlay`. A module already built into
/// the kernel is not an error: the file is simply absent, and the driver is
/// there anyway.
pub const MODULES: &[&str] = &["loop", "squashfs", "overlay"];

/// Where the initramfs keeps them.
pub const MODULE_DIRECTORY: &str = "/modules";

/// The root filesystem, inside the initramfs -- where an image carries it
/// there rather than in a slot: a machine's booted over the network, which
/// has no disk (decision 0061, Q-404).
pub const IMAGE: &str = "/rootfs.squashfs";

/// The drivers that find the disks the system's slot may be on, and read
/// the verified root from it: a tree of the kernel's own modules, with the
/// `modules.dep` and `modules.alias` of just those -- the build's
/// `deliver::DISK_DRIVERS` (decision 0061).
pub const DISK_DRIVERS: &str = "/modules/disks";

/// A test's parts, where an image fitted for a test carries them: an archive
/// of their own beside the image's, the root's paths below it -- laid over
/// the root before it is entered, so that the root tested is the one that
/// ships (Q-184). The build's `deliver::TEST_LAYER`.
pub const TEST_LAYER: &str = "/atomos/test";

/// The candidates for the real init, in the order they are tried.
///
/// A list rather than one path because the name differs between distributions
/// and the image is not always ours to shape.
pub const INIT_CANDIDATES: &[&str] = &[
    "/sbin/init",
    "/lib/systemd/systemd",
    "/usr/lib/systemd/systemd",
];

#[cfg(test)]
mod tests {
    use super::{DEFAULT_UPPER_SHARE, Options, UpperSize, read};

    proptest::proptest! {
        #[test]
        fn any_command_line_is_read_without_a_panic(cmdline in "\\PC*") {
            // Whatever the bootloader was given: quotes left open, an `=`
            // first, a lone quote, anything. A refusal is an answer; a panic
            // in PID 1 is a machine that does not boot.
            let _ = read(&cmdline);
            let _ = super::asks_for_rescue(&cmdline);
        }

        #[test]
        fn plain_words_are_the_parameters_they_look_like(
            words in proptest::collection::vec("[a-z._]{1,8}(=[a-z0-9%]{0,6})?", 0..8),
            gaps in proptest::collection::vec("[ \t]{1,3}", 8),
        ) {
            // Without a quote anywhere, the kernel's way is splitting at
            // whitespace and then at the first `=`.
            let cmdline: String = words
                .iter()
                .zip(&gaps)
                .flat_map(|(word, gap)| [word.as_str(), gap.as_str()])
                .collect();
            let read: Vec<(&str, Option<&str>)> = super::parameters(&cmdline).collect();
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
            let read: Vec<(&str, Option<&str>)> = super::parameters(&cmdline).collect();
            proptest::prop_assert_eq!(
                read,
                vec![("ro", None), (name.as_str(), Some(value.as_str())), ("quiet", None)]
            );
        }
    }

    #[test]
    fn a_quoted_value_is_read_the_way_the_kernel_reads_it() {
        // `/proc/cmdline` keeps the quotes the kernel took off; a value
        // written in them is the same value.
        for cmdline in [
            "quiet atomos.upper_size=\"4G\" ro",
            "quiet \"atomos.upper_size=4G\" ro",
        ] {
            assert_eq!(
                read(cmdline).unwrap().upper_size,
                UpperSize::Bytes(4 * 1024 * 1024 * 1024),
                "{cmdline}"
            );
        }
        assert!(read("\"atomos.rescue\"").unwrap().rescue);
    }

    #[test]
    fn a_word_inside_another_parameters_quotes_is_not_a_parameter() {
        // One parameter, whose value happens to mention ours: split at every
        // space, it was a request for a root shell.
        let cmdline = "quiet note=\"boot with atomos.rescue if it hangs\" ro";
        assert!(!super::asks_for_rescue(cmdline));
        assert!(!read(cmdline).unwrap().rescue);
        assert!(super::asks_for_rescue("note=\"a b\"\tatomos.rescue"));
        // And one the kernel splits at a vertical tab, which Rust's own idea
        // of whitespace does not include.
        assert!(super::asks_for_rescue("ro\x0batomos.rescue"));
    }

    #[test]
    fn the_size_named_with_nothing_after_it_is_refused() {
        let error = read("quiet atomos.upper_size ro").unwrap_err().to_string();
        assert!(error.contains("not a number"), "{error}");
    }

    #[test]
    fn a_command_line_with_nothing_of_ours_on_it_gives_the_defaults() {
        // The usual case: the kernel's parameters and the operator's, and
        // nothing addressed to us.
        let options = read("ro quiet console=ttyS0 root=UUID=1234").unwrap();
        assert_eq!(
            options,
            Options {
                upper_size: UpperSize::Percent(DEFAULT_UPPER_SHARE),
                rescue: false,
            }
        );
    }

    #[test]
    fn a_share_and_a_size_are_both_understood() {
        for (written, expected) in [
            ("80%", UpperSize::Percent(80)),
            ("1%", UpperSize::Percent(1)),
            ("100%", UpperSize::Percent(100)),
            ("4G", UpperSize::Bytes(4 * 1024 * 1024 * 1024)),
            ("512M", UpperSize::Bytes(512 * 1024 * 1024)),
            ("1024K", UpperSize::Bytes(1024 * 1024)),
            ("65536", UpperSize::Bytes(65536)),
            ("2g", UpperSize::Bytes(2 * 1024 * 1024 * 1024)),
        ] {
            let options = read(&format!("quiet atomos.upper_size={written} ro")).unwrap();
            assert_eq!(options.upper_size, expected, "for {written}");
        }
    }

    #[test]
    fn a_value_that_is_there_and_wrong_is_refused_rather_than_defaulted() {
        // Falling back would give a machine that boots with a setting nobody
        // chose, and the only sign would be a line in a log.
        for (written, expected) in [
            ("0%", "outside 1 to 100"),
            ("101%", "outside 1 to 100"),
            ("half%", "whole percentage"),
            ("lots", "not a number"),
            ("0", "size of zero"),
            ("99999999999999999999G", "not a number"),
            ("18014398509481984G", "larger than any machine"),
        ] {
            let error = read(&format!("atomos.upper_size={written}"))
                .expect_err("a value that cannot mean anything")
                .to_string();
            assert!(
                error.contains(expected),
                "for {written} expected {expected:?}, got: {error}"
            );
            assert!(
                error.contains("such as 80%"),
                "the message must show what a good value looks like: {error}"
            );
        }
    }

    #[test]
    fn a_byte_that_is_not_utf_8_is_somebody_else_s_problem() {
        // A boot loader's Latin-1 in its own parameter leaves ours readable.
        let cmdline = super::text(b"quiet label=caf\xe9 atomos.upper_size=2G atomos.rescue");
        let options = read(&cmdline).expect("ours are all there");
        assert!(options.rescue);
        assert_eq!(options.upper_size, UpperSize::Bytes(2 << 30));
        // In ours it is a wrong value, said as one.
        let cmdline = super::text(b"atomos.upper_size=2\xe9G atomos.rescue");
        assert!(read(&cmdline).is_err());
        assert!(super::asks_for_rescue(&cmdline));
    }

    #[test]
    fn the_rescue_shell_is_asked_for_even_beside_a_parameter_that_is_wrong() {
        let cmdline = "quiet atomos.upper_size=4GB atomos.rescue";
        assert!(read(cmdline).is_err(), "the size is wrong");
        assert!(
            super::asks_for_rescue(cmdline),
            "and the shell is still asked for"
        );
        assert!(!super::asks_for_rescue("quiet atomos.upper_size=4G"));
    }

    #[test]
    fn the_rescue_shell_is_off_unless_it_is_asked_for_by_name() {
        assert!(!read("quiet ro").unwrap().rescue);
        assert!(read("quiet atomos.rescue ro").unwrap().rescue);
        assert!(
            !read("quiet atomos.rescue=0").unwrap().rescue,
            "a bare name is the switch; anything else is a parameter we do not have"
        );
    }

    #[test]
    fn a_later_value_wins_over_an_earlier_one() {
        // Which is how the kernel treats its own parameters, and how anyone
        // appending to a command line expects it to work.
        let options = read("atomos.upper_size=50% atomos.upper_size=2G").unwrap();
        assert_eq!(options.upper_size, UpperSize::Bytes(2 * 1024 * 1024 * 1024));
    }

    #[test]
    fn a_share_is_handed_to_tmpfs_as_a_share() {
        // Resolving it here would cap the overlay against the number we read
        // rather than the memory the kernel has, and those differ.
        assert_eq!(UpperSize::Percent(80).mount_option(), "size=80%");
        assert_eq!(UpperSize::Bytes(4096).mount_option(), "size=4096");
    }

    #[test]
    fn the_kernel_says_a_line_on_the_console_only_above_the_console_s_level() {
        use super::echoed;
        // Debian's kernel as it comes: the console at 7, everything but
        // debugging said there.
        assert!(echoed(6, "7\t4\t1\t7\n"));
        assert!(echoed(2, "7\t4\t1\t7\n"));
        assert!(!echoed(7, "7\t4\t1\t7\n"));
        // `quiet`: the console at 4, what was done is not said there by the
        // kernel, and atomos-init says it itself; a machine stopping is.
        assert!(!echoed(6, "4\t4\t1\t7\n"));
        assert!(echoed(2, "4\t4\t1\t7\n"));
        // Nothing read: said by atomos-init, rather than not at all.
        assert!(!echoed(2, ""));
        assert!(!echoed(2, "garbage"));
    }
}
