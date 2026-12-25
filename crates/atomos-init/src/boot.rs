// SPDX-License-Identifier: Apache-2.0

//! The decisions, separated from the syscalls that act on them.
//!
//! Everything here is a pure function of the kernel command line, the
//! image's own, and a number read from the kernel. That is not tidiness: it
//! is the only part of PID 1 that can be tested without booting a machine,
//! so it is worth having all of it in one place and none of the rest mixed
//! into it.
//!
//! **The image's own command line decides** (decision 0102). The UKI's
//! `.cmdline` is a section the firmware's boot entry can replace: with
//! Secure Boot off, systemd's stub takes the load options it is handed for
//! the kernel's command line, whatever they hold -- a firmware's own vendor
//! data among them. So the build writes the same line into the initramfs as
//! well, at [`atomos_image_names::COMMAND_LINE`], inside the UKI and measured with it, where
//! nothing that starts the image reaches; the root and every option are read
//! from there, and the kernel's line, `/proc/cmdline`, is held to it: the
//! same parameters in the same order, or the boot stops, saying how they
//! differ. A kernel started without the image's
//! hardening never starts the system.

use atomos_journal::Priority;

/// The target atomos Setup starts into (storage design §9.1, roadmap
/// M8.24): the image's own system, its initialisation (`sysinit.target`)
/// and nothing that opens the vault, listens, reaches a network or takes a
/// login.
pub const SETUP_TARGET: &str = "atomos-setup.target";

/// The one parameter atomos Setup's profile of the UKI adds after the
/// image's own line -- `systemd.unit=`, systemd's, naming [`SETUP_TARGET`]
/// -- and the one the kernel's line may end in beyond the image's.
pub const SETUP_PARAMETER: (&str, &str) = ("systemd.unit", SETUP_TARGET);

/// How large the writable layer may grow.
///
/// The root filesystem is the system's read-only squashfs in its slot, read
/// through dm-verity (decision 0061), with a tmpfs over it (Q-229), so this
/// is a cap on the tmpfs -- not an allocation. Nothing is reserved; the
/// number is what the overlay may reach before writes start failing.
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

/// What the image's command line asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// The cap on the writable layer.
    pub upper_size: UpperSize,
    /// Whether the kernel's line ends in atomos Setup's [`SETUP_PARAMETER`]:
    /// the start of the UKI's Setup profile, which the stub hands the PCR
    /// policy's key without its signature (decision 0260).
    pub setup: bool,
    /// Whether the image's own line is a test image's
    /// ([`atomos_image_names::fitted_for_a_test`]): the one image whose
    /// initramfs carries a test's parts, at
    /// [`atomos_image_names::TEST_LAYER`], laid over the root ([`Options::laid`]).
    pub test: bool,
}

/// The share of memory the writable layer may reach when nothing says
/// otherwise: half of it, below what the machine needs to run (Q-229,
/// measurement 0052).
pub const DEFAULT_UPPER_SHARE: u8 = 50;

/// The parameter that sets the cap.
const UPPER_SIZE: &str = "atomos.upper_size";

impl Default for Options {
    fn default() -> Self {
        Self {
            upper_size: UpperSize::Percent(DEFAULT_UPPER_SHARE),
            setup: false,
            test: false,
        }
    }
}

impl Options {
    /// Whether a test's parts are laid over the root, `found` whether the
    /// initramfs holds them: where it does and the image's own line is a
    /// test image's ([`Options::test`]). The line is the one thing of a
    /// start that tells a test image (decision 0062: a test image is never
    /// signed for a machine's db; Q-184: only a test image carries a test's
    /// parts): signed with the UKI, measured into PCR 11, and the kernel's
    /// line held to it word for word ([`read`]). The initramfs is not: a
    /// boot loader may hand the kernel an archive of its own before the
    /// image's -- a boot entry's `initrd`, which systemd's stub takes from
    /// release 261 on (`acquire_previous_initrd`) -- and its files stand
    /// wherever the image's own archive lays nothing.
    ///
    /// # Errors
    ///
    /// [`Error::Planted`] where the initramfs holds a test's parts and the
    /// line is no test image's: nothing of them is laid, and the boot
    /// stops, said.
    pub fn laid(&self, found: bool) -> Result<bool, Error> {
        match (found, self.test) {
            (false, _) => Ok(false),
            (true, true) => Ok(true),
            (true, false) => Err(Error::Planted),
        }
    }
}

/// Why the boot does not go on with the command lines it was given.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The kernel's command line is not the image's own.
    #[error(
        "the kernel was started with a command line that is not the image's own -- {0} -- and \
         would run without what the image's line sets, its hardening among it: whatever started \
         this image handed it a line of its own, which systemd's stub takes in place of the \
         image's where Secure Boot is off"
    )]
    Departed(Departure),
    /// A value of ours that is there and wrong, named with what it should
    /// have looked like.
    #[error(
        "{UPPER_SIZE}={value}: {why}, where a share of memory such as 80% or a size such as \
         4GiB, 512MiB or 8GB is meant"
    )]
    Unsized {
        /// The value as written.
        value: String,
        /// What is wrong with it.
        why: Unsized,
    },
    /// A test's parts in the initramfs of an image whose own line is no
    /// test image's ([`Options::laid`]).
    #[error(
        "the initramfs holds a test's parts at {test_layer}, and the image's own command line is \
         no test image's: whatever started this image handed its kernel an archive the image does \
         not carry, before the image's own -- a boot entry's initrd -- and nothing of it is laid \
         over the root",
        test_layer = atomos_image_names::TEST_LAYER
    )]
    Planted,
}

/// How the kernel's command line differs from the image's own, at the first
/// parameter where they part -- each parameter said as the kernel reads it,
/// what is not printable ASCII escaped, as firmware hands over bytes that
/// mean nothing as text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Departure {
    /// None of the image's parameters is on the kernel's line: another line
    /// took its place, given here, cut short where it is long.
    Replaced(String),
    /// Where the image's line has the first, the kernel's has the second.
    Changed(String, String),
    /// The kernel's line ends before the image's parameter.
    Shortened(String),
    /// The kernel's line adds the parameter after the image's own.
    Extended(String),
}

impl std::fmt::Display for Departure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Replaced(given) => {
                write!(
                    formatter,
                    "it holds none of the image's parameters: \"{given}\""
                )
            }
            Self::Changed(image, given) => {
                write!(formatter, "where the image's says {image}, it says {given}")
            }
            Self::Shortened(image) => write!(formatter, "it ends before the image's {image}"),
            Self::Extended(given) => write!(formatter, "it adds {given} after the image's own"),
        }
    }
}

/// Why a value is no size of the upper layer.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unsized {
    /// A share that is no whole number.
    #[error("not a whole percentage between 1 and 100")]
    Fraction,
    /// A share outside 1 to 100.
    #[error("a share outside 1 to 100")]
    Share,
    /// A size that is no written size, as the one reader of a size a
    /// person writes reads it: a bare `4G` among it, which could be 4 GiB
    /// or 4 GB.
    #[error(transparent)]
    Unwritten(atomos_quantity_notation::size::Error),
    /// Nothing.
    #[error("a size of zero, which is a system that cannot write anything")]
    Zero,
}

/// The options of the image's own command line, `image`, once the kernel's,
/// `effective`, is held to it.
///
/// The kernel's line holds the image's parameters, in its order, and nothing
/// else -- but, as its last, atomos Setup's [`SETUP_PARAMETER`], which the UKI's Setup profile adds to the
/// image's line in a section of its own that the stub measures (roadmap
/// M8.24, decision 0260) -- a target that opens no vault, where the image's
/// key opens nothing anyway: under Secure Boot the line comes only from
/// that profile, which measures another PCR 11, and without it a line from
/// the load options is measured into PCR 12, which every seal holds at
/// noughts. Compared as the
/// kernel reads each, so that quotes it takes off differ in nothing. The
/// options are the image's line's alone.
///
/// Unknown parameters of the image's line are ignored, because the line is
/// not only ours: the kernel's own parameters are on it.
///
/// # Errors
///
/// [`Error::Departed`], saying where the kernel's line parts from the
/// image's; and [`Error::Unsized`], naming the parameter and what it should
/// have looked like, for a value that is there and wrong. Silently falling
/// back to the default would mean a machine that boots with a setting nobody
/// chose.
pub fn read(image: &str, effective: &str) -> Result<Options, Error> {
    let setup = held_to(image, effective).map_err(Error::Departed)?;
    let mut options = Options {
        setup,
        test: atomos_image_names::fitted_for_a_test(image),
        ..Options::default()
    };
    for (name, value) in parameters(image.as_bytes()) {
        if name == UPPER_SIZE.as_bytes() {
            // Named with nothing after it is there and wrong, like any other
            // value that is not a size; one the kernel cut inside a
            // character holds the replacement character, which is no size
            // either.
            options.upper_size = parse_size(&String::from_utf8_lossy(value.unwrap_or_default()))?;
        }
    }
    Ok(options)
}

/// The kernel's line, `effective`, held to the image's, `image`: where they
/// part, said; and whether it is atomos Setup's, the image's and
/// [`SETUP_PARAMETER`] after it.
fn held_to(image: &str, effective: &str) -> Result<bool, Departure> {
    let mine: Vec<Parameter<'_>> = parameters(image.as_bytes()).collect();
    let mut given: Vec<Parameter<'_>> = parameters(effective.as_bytes()).collect();
    let setup = asks_for_setup(effective);
    if setup {
        given.pop();
    }
    let at = mine
        .iter()
        .zip(&given)
        .take_while(|(mine, given)| mine == given)
        .count();
    match (mine.get(at), given.get(at)) {
        (None, None) => Ok(setup),
        (Some(_), Some(_)) if !given.iter().any(|found| mine.contains(found)) => {
            Err(Departure::Replaced(printable(effective.trim())))
        }
        (Some(mine), Some(given)) => Err(Departure::Changed(written(*mine), written(*given))),
        (Some(mine), None) => Err(Departure::Shortened(written(*mine))),
        (None, Some(given)) => Err(Departure::Extended(written(*given))),
    }
}

/// A parameter as the kernel reads it: its name, and its value where it has
/// one. Bytes, not text: the kernel splits the line at a byte UTF-8 puts
/// inside characters ([`kernel_space`]).
type Parameter<'a> = (&'a [u8], Option<&'a [u8]>);

/// `parameter` as it is written, for a person: a byte that is no UTF-8
/// shown as the replacement character, and escaped and cut short as
/// [`printable`] does.
fn written((name, value): Parameter<'_>) -> String {
    let name = String::from_utf8_lossy(name);
    printable(&value.map_or_else(
        || name.clone().into_owned(),
        |value| format!("{name}={}", String::from_utf8_lossy(value)),
    ))
}

/// How many characters of a line a message shows at most.
const SHOWN: usize = 96;

/// `text` for a console: what is not printable ASCII escaped as Rust writes
/// a character (`\u{ac4e}`), cut short after [`SHOWN`] characters with an
/// ellipsis of three dots.
fn printable(text: &str) -> String {
    let mut out = String::new();
    for character in text.chars() {
        if out.len() >= SHOWN {
            out.push_str("...");
            break;
        }
        if character == ' ' || character.is_ascii_graphic() {
            out.push(character);
        } else {
            out.extend(character.escape_unicode());
        }
    }
    out
}

/// The command line as text, whatever bytes a boot loader put in it.
///
/// Not refused for a byte that is not UTF-8: in somebody else's parameter it
/// would make the whole line unreadable, and with it the boot -- and
/// atomos Setup's parameter beside it. Ours are ASCII, and a value of ours with such a
/// byte in it is refused by [`read`], as any other wrong value is.
#[must_use]
pub fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// The command line as the kernel reads it, parameter by parameter: a name,
/// and the value after its first `=` when there is one.
///
/// `/proc/cmdline` is the text as it was given, quotes and all, and the kernel
/// splits it its own way (`next_arg` in `lib/cmdline.c`): at a byte of its
/// [`kernel_space`] that is not inside double quotes, with the quotes around
/// a value -- or around the whole parameter -- taken off. Split at every
/// space instead, a quoted value with atomos Setup's parameter in it would
/// have been a start of Setup, and `atomos.upper_size="4GiB"` not a size.
fn parameters(cmdline: &[u8]) -> impl Iterator<Item = Parameter<'_>> {
    let mut rest = cmdline;
    std::iter::from_fn(move || {
        let start = rest.iter().position(|byte| !kernel_space(*byte))?;
        rest = &rest[start..];
        let quoted = rest.first() == Some(&b'"');
        let start = usize::from(quoted);
        let mut in_quote = quoted;
        let length = rest[start..]
            .iter()
            .position(|byte| {
                if kernel_space(*byte) && !in_quote {
                    return true;
                }
                if *byte == b'"' {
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

/// Whether the kernel's `isspace` (`lib/ctype.c`) holds for `byte`, the
/// bytes it splits its line and a module's parameters at: ASCII's white
/// space, the vertical tab among them, which Rust's own idea of whitespace
/// leaves out, and Latin-1's no-break space 0xA0 -- a byte UTF-8 puts inside
/// characters, `\u{a0}` and `\u{e0}` among them, where the kernel splits
/// all the same.
fn kernel_space(byte: u8) -> bool {
    matches!(byte, b'\t'..=b'\r' | b' ' | 0xa0)
}

/// One parameter, its quotes taken off the way the kernel takes them off: the
/// one opening a value with the one closing the parameter, and otherwise the
/// one closing a parameter that opened with one -- never both.
fn as_the_kernel_reads(token: &[u8], quoted: bool) -> Parameter<'_> {
    let closed = token.ends_with(b"\"");
    // The kernel takes the first `=` after the name's first byte for the
    // value's start: `=x` is a name, and `=x=y` the name `=x` with `y`.
    let Some(equals) = token
        .iter()
        .skip(1)
        .position(|byte| *byte == b'=')
        .map(|at| at + 1)
    else {
        let name = if quoted && closed {
            &token[..token.len() - 1]
        } else {
            token
        };
        return (name, None);
    };
    let (name, value) = (&token[..equals], &token[equals + 1..]);
    let value = match value.strip_prefix(b"\"") {
        Some(inside) => inside.strip_suffix(b"\"").unwrap_or(inside),
        None if quoted && closed => &value[..value.len() - 1],
        None => value,
    };
    (name, Some(value))
}

/// Whether the kernel puts a line of its log of this `priority` on the
/// console itself: where the priority's number is below the console's level,
/// the first number `/proc/sys/kernel/printk` holds -- a level past debug's
/// shows every priority. Unread, it is taken as not -- a line said twice is
/// better than a line not said at all.
#[must_use]
pub fn echoed(priority: Priority, printk: &str) -> bool {
    printk
        .split_whitespace()
        .next()
        .and_then(|level| level.parse::<u8>().ok())
        .is_some_and(|level| Priority::of_level(level).is_none_or(|console| priority < console))
}

/// Whether the kernel's line `cmdline` ends in atomos Setup's
/// [`SETUP_PARAMETER`]: read on its own, for a boot that failed before
/// [`read`] could hold the line -- a start of Setup is no try of the version
/// even then (roadmap M8.32), and what it says next is Setup's
/// ([`NextStep`]).
#[must_use]
pub fn asks_for_setup(cmdline: &str) -> bool {
    parameters(cmdline.as_bytes()).last()
        == Some((
            SETUP_PARAMETER.0.as_bytes(),
            Some(SETUP_PARAMETER.1.as_bytes()),
        ))
}

/// The parameters the kernel's line `cmdline` gives the module in `file`
/// (its path in `modules.dep`), as `modprobe` hands them to the kernel when
/// it loads one: the kernel applies its line to the modules built into it
/// alone, and one loaded later learns of its parameters from the loader
/// only -- `usbcore.authorized_default=0`, which holds every new USB device
/// (decision 0310), held nothing while `usbcore` was a module loaded
/// without it. Each `<module>.<option>[=<value>]` of the line as the kernel
/// reads it (its `next_arg`), before a bare `--` (the rest is the init's),
/// the module named as `modprobe` names it, with `-` and `_` as one, written
/// `<option>[=<value>]`, spaced, a value with a byte the kernel's `isspace`
/// holds for (0xA0 among them) quoted, so that the kernel's reading of what
/// is written gives back exactly the line's options for the module. The
/// line as bytes, as the kernel splits it: at a byte UTF-8 puts inside a
/// character too. An option with a quote of its own in its name or its
/// value is left out, as is one whose name holds such a space -- which only
/// a parameter quoted whole can carry, and which the module would read as
/// two -- and a bare `--`: no writing of any of them reaches the module as
/// that option.
/// Empty, for a line with a NUL in it, which no kernel's line holds.
#[must_use]
pub fn module_parameters(cmdline: &[u8], file: &str) -> std::ffi::CString {
    if cmdline.contains(&0) {
        return std::ffi::CString::default();
    }
    let module = file
        .rsplit('/')
        .next()
        .and_then(|name| name.split('.').next())
        .unwrap_or_default()
        .replace('-', "_");
    let named = |owner: &[u8]| {
        owner.len() == module.len()
            && owner.iter().zip(module.bytes()).all(|(given, own)| {
                if *given == b'-' {
                    own == b'_'
                } else {
                    *given == own
                }
            })
    };
    let quote = |bytes: &[u8]| bytes.contains(&b'"');
    let mut given = Vec::new();
    for (name, value) in parameters(cmdline).take_while(|parameter| *parameter != (b"--", None)) {
        let Some(dot) = name.iter().position(|byte| *byte == b'.') else {
            continue;
        };
        let (owner, option) = (&name[..dot], &name[dot + 1..]);
        if !named(owner)
            || option.is_empty()
            || quote(option)
            || option.iter().any(|byte| kernel_space(*byte))
            || value.is_some_and(quote)
            || (option, value) == (b"--", None)
        {
            continue;
        }
        if !given.is_empty() {
            given.push(b' ');
        }
        given.extend_from_slice(option);
        if let Some(value) = value {
            let spaced = value.iter().any(|byte| kernel_space(*byte));
            given.push(b'=');
            if spaced {
                given.push(b'"');
            }
            given.extend_from_slice(value);
            if spaced {
                given.push(b'"');
            }
        }
    }
    std::ffi::CString::new(given).unwrap_or_default()
}

/// `80%`, or a size as a person writes it, read by the one reader of such a
/// size: a whole number and its unit written out, `4GiB` or `4GB`.
fn parse_size(value: &str) -> Result<UpperSize, Error> {
    let refuse = |why| {
        Err(Error::Unsized {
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

    let bytes = match atomos_quantity_notation::size::read(value) {
        Ok(bytes) => bytes,
        Err(error) => return refuse(Unsized::Unwritten(error)),
    };
    if bytes == 0 {
        return refuse(Unsized::Zero);
    }
    Ok(UpperSize::Bytes(bytes))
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

/// Every file `atomos-init` reads from the initramfs, by the names its
/// readers read them by (REQ-BOOT-255): the image's own command line,
/// which the kernel's is held to ([`read`]), and every
/// [`atomos_kernel_modules::ModuleTable`] of
/// [`MODULE_DIRECTORY`] -- `modules.dep`, `modules.softdep` and
/// `modules.alias`, which the tree it loads by is read from, and
/// `modules.builtin` and `modules.builtin.alias`, which the search for the
/// system's disk decides a USB interface by (decision 0310). The image's own
/// archive lays each, so that nothing an archive handed the kernel before
/// it placed there stands. Not among them: a test's parts, laid only under
/// a test image's line ([`Options::laid`]), and the image's signed PCR
/// policy, which systemd's stub lays after the image's archive
/// (`crate::policy`).
#[must_use]
pub fn read_in_the_initramfs() -> Vec<String> {
    std::iter::once(atomos_image_names::COMMAND_LINE.to_owned())
        .chain(
            atomos_kernel_modules::ModuleTable::ALL
                .map(|table| format!("{MODULE_DIRECTORY}/{}", table.word())),
        )
        .collect()
}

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
/// ([`crate::sealing::allowed`]).
pub const SEALING_ALLOWED: &str = "sealing-allowed";

/// What `atomos-init` is asked, as a program of the started system, once
/// `systemd-creds` sealed the SSH host key made at this start: the sealing
/// proven, its record and the new key put on the ESP where none is, the
/// installation's mark and the public half taken away, in one process
/// ([`crate::sealing::keep`]).
pub const KEEP_THE_SEALED_HOST_KEY: &str = "keep-the-sealed-host-key";

/// What `atomos-init` is asked, as a program of the started system, once
/// the unit that opens the sealed SSH host key PID 1 handed on stopped:
/// whether the key is in place, and where it is not, said in the journal
/// that this start offers no SSH, and the next step
/// ([`crate::sealing::Opening`]).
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

/// Whether `atomos-init` runs as a program of the started system rather
/// than as the machine's first process, being the `first` process of its
/// PID namespace and given `arguments`: as any other process, and as the
/// first given one of [`AS_A_PROGRAM`] alone -- the unit that runs it does
/// so in a PID namespace of its own, whose first process it is. The kernel
/// hands the machine's init only words of the image's own line it does not
/// know itself (decision 0102), which never hold those.
#[must_use]
pub fn as_a_program(first: bool, arguments: &[std::ffi::OsString]) -> bool {
    let known = |word: &std::ffi::OsString| AS_A_PROGRAM.iter().any(|known| word == known);
    !first || matches!(arguments, [word] if known(word))
}

/// Where every image carries `atomos-init` in its root, for emergency and
/// rescue mode ([`crate::emergency`]) and for the words of
/// [`AS_A_PROGRAM`] its units run it with: the initramfs it starts from
/// lies out of reach once the root is entered.
pub const IN_THE_ROOT: &str = "/usr/lib/atomos/atomos-init";

/// The unit that runs [`IN_THE_ROOT`] [`CONSOLES_ONTO_THE_SCREEN`], as
/// root, where a failure of a machine with a screen starts it.
pub const CONSOLES_UNIT: &str = "atomos-consoles.service";

/// The candidates for the real init, in the order they are tried.
///
/// A list rather than one path because the name differs between distributions
/// and the image is not always ours to shape.
pub const INIT_CANDIDATES: &[&str] = &[
    "/sbin/init",
    "/lib/systemd/systemd",
    "/usr/lib/systemd/systemd",
];

/// What follows a boot that cannot start its system, as the one sentence
/// on the screen says it ([`cannot_start`]). The boot image carries no shell
/// (D-20261224-1352, Q-094 as amended): a version on trial that does not
/// start gives way to the version before with nobody typing, by
/// systemd-boot's boot counting (decision 0067), and past that a person
/// starts the version before or its atomos Setup, the UKI's second profile
/// (decision 0260), from the boot menu, or the installation medium where
/// neither starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NextStep {
    /// The version is on trial and a version on the ESP has a try left: the
    /// machine starts again by itself, a try counted off each time, until
    /// systemd-boot starts the version before -- when, and what a person
    /// may do to have it sooner, as the place that says it knows them.
    VersionBefore(Again),
    /// No version starts by itself any more: the person chooses the version
    /// before or its atomos Setup in the boot menu, which systemd-boot shows
    /// where a key is held as it starts -- the version before's, as this
    /// version's Setup shares its root, so what stops this version before
    /// its root stops its Setup too -- and the installation medium where
    /// neither starts.
    Menu,
    /// atomos Setup itself could not start: what stopped it stops this
    /// version's system too, which it shares its root with, so the steps
    /// of [`NextStep::Menu`].
    Medium,
    /// What started the machine handed the kernel a line of its own, and
    /// no version on trial falls back by itself: the person starts atomos
    /// by the entry its installer wrote, which hands it none, and turns
    /// Secure Boot on, under which no such line is taken (decision 0102).
    /// The cause is the start, not the version.
    Entry,
    /// What started the machine handed the kernel an archive of its own
    /// beside the image's, and no version on trial falls back by itself:
    /// the person starts atomos by the entry its installer wrote, which
    /// hands it nothing but the image. The cause is the start, not the
    /// version.
    EntryAlone,
}

/// What a boot that cannot start its system was stopped by: the version,
/// or how the machine was started ([`Error::cause`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cause {
    /// The version: what its image is or holds.
    Version,
    /// A command line of the start's own, not the image's (decision 0102).
    Line,
    /// An archive of the start's own beside the image's
    /// ([`Error::Planted`]).
    Archive,
}

impl NextStep {
    /// The step after a boot that failed, as atomos Setup's start (`setup`,
    /// [`asks_for_setup`]) or as a version on trial (`trial`, when the
    /// machine starts again), by its `cause` ([`Error::cause`]): the
    /// version, or how the machine was started. A version on trial falls
    /// back by itself whatever the cause: the machine does, nobody typing.
    /// Setup's start is never a try of the version (roadmap M8.32), so it
    /// is never on trial. [`NextStep::Menu`] is where the boot count starts
    /// nothing.
    #[must_use]
    pub fn after(setup: bool, trial: Option<Again>, cause: Cause) -> Self {
        match (setup, trial, cause) {
            (false, Some(again), _) => Self::VersionBefore(again),
            (_, _, Cause::Line) => Self::Entry,
            (_, _, Cause::Archive) => Self::EntryAlone,
            (true, _, Cause::Version) => Self::Medium,
            (false, None, Cause::Version) => Self::Menu,
        }
    }
}

/// When a version on trial that cannot start starts the machine again, as
/// the place that says it knows it -- never a time it does not keep -- and
/// what a person may do to have it sooner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Again {
    /// When, in words that follow "the machine starts again": `in a
    /// minute`, `within 15 minutes`, `when Enter is pressed`.
    pub when: String,
    /// What a person may do to have it sooner, a clause of its own; none
    /// where nothing does.
    pub sooner: Option<String>,
}

/// How long PID 1 says why a version on trial cannot start before it starts
/// the machine again.
pub const RESTART_AFTER: std::time::Duration = std::time::Duration::from_secs(60);

impl Again {
    /// The step, as a clause: that the machine starts again by itself
    /// first, then what a person may do to have it sooner.
    #[must_use]
    pub fn said(&self) -> String {
        let sooner = self
            .sooner
            .as_ref()
            .map_or_default(|sooner| format!("; {sooner}"));
        format!(
            "the machine starts again {} and, once this version's tries are used up, starts the \
             version before{sooner}",
            self.when
        )
    }

    /// PID 1's: it starts the machine again itself, [`RESTART_AFTER`] after
    /// it said why, and nothing a person does makes it sooner -- the
    /// initramfs reads no key.
    #[must_use]
    pub fn of_pid_1() -> Self {
        Self {
            when: format!("in {}", minutes(RESTART_AFTER)),
            sooner: None,
        }
    }
}

/// `duration` in whole minutes, as a sentence says it, a part of a minute
/// counted as one: `a minute`, `15 minutes`.
#[must_use]
pub fn minutes(duration: std::time::Duration) -> String {
    match duration.as_secs().div_ceil(60) {
        0 | 1 => "a minute".to_owned(),
        many => format!("{many} minutes"),
    }
}

impl Error {
    /// What caused it: a line that departs from the image's, or an archive
    /// beside the image's, is the start's, mended by the start; a value of
    /// the image's own line that is wrong is the version's.
    #[must_use]
    pub fn cause(&self) -> Cause {
        match self {
            Self::Departed(_) => Cause::Line,
            Self::Planted => Cause::Archive,
            Self::Unsized { .. } => Cause::Version,
        }
    }
}

/// What `atomos-init` says, after its name, once it laid a test's parts
/// over the root ([`Options::laid`]), before how many: the mark a harness
/// tells by that they were ([`atomos_image_names::TEST_LAYER_LAID`]).
pub const TEST_LAID: &str = atomos_image_names::TEST_LAYER_LAID;

/// How the sentence of a boot that cannot start its system begins
/// ([`cannot_start`]) where nothing starts by itself again
/// ([`NextStep::Menu`], [`NextStep::Entry`]).
pub const ATOMOS_CANNOT_START: &str = "atomos cannot start";

/// How it begins where the version on trial gives way to the one before by
/// itself ([`NextStep::VersionBefore`]).
pub const VERSION_CANNOT_START: &str = "This version of atomos cannot start";

/// How it begins where atomos Setup itself could not start
/// ([`NextStep::Medium`]).
pub const SETUP_CANNOT_START: &str = "atomos Setup cannot start";

/// The one plain sentence a boot that cannot start its system leaves on the
/// screen: what it was `doing`, the cause in the kernel's or the image's own
/// words (`because`), and the `next` step -- for the person in front of the
/// machine, who has no journal to read and, by design, no shell.
#[must_use]
pub fn cannot_start(doing: &str, because: &str, next: &NextStep) -> String {
    const MENU: &str = "choose the version before or its atomos Setup in the boot menu, which \
                        holding the space bar shows as the machine starts; if neither starts, \
                        start the machine from an atomos installation medium";
    let (what, then) = match next {
        NextStep::VersionBefore(again) => (VERSION_CANNOT_START, again.said()),
        NextStep::Menu => (ATOMOS_CANNOT_START, MENU.to_owned()),
        NextStep::Medium => (SETUP_CANNOT_START, MENU.to_owned()),
        NextStep::Entry => (
            ATOMOS_CANNOT_START,
            "start it by the boot entry its installer wrote, which hands it no line of its own, \
             and turn Secure Boot on"
                .to_owned(),
        ),
        NextStep::EntryAlone => (
            ATOMOS_CANNOT_START,
            "start it by the boot entry its installer wrote, which hands it nothing but the image"
                .to_owned(),
        ),
    };
    format!("{what}: {doing} failed ({because}); {then}.")
}

#[cfg(test)]
mod tests {
    use atomos_quantity_notation::size;

    use super::{
        DEFAULT_UPPER_SHARE, Departure, Error, Options, SETUP_PARAMETER, Unsized, UpperSize,
        asks_for_setup, read,
    };

    /// Verifies: REQ-PERIPHERAL-21, decision 0310 ("the switch"). Technique:
    /// equivalence partitioning of the line's words. Oracle: kmod's reading
    /// of the kernel's line (`modprobe`'s module options from `/proc/cmdline`),
    /// split where the kernel's `next_arg` splits.
    #[test]
    fn a_module_is_given_the_parameters_the_kernel_s_line_names_for_it_alone() {
        let given =
            |cmdline: &[u8], file: &str| super::module_parameters(cmdline, file).into_bytes();
        let usbcore = "kernel/drivers/usb/core/usbcore.ko.xz";
        let line = b"quiet usbcore.authorized_default=0 usbhid.mousepoll=4 usbcore.autosuspend \
                    usbcore=1 usbcore.=2 lockdown=integrity";
        assert_eq!(given(line, usbcore), b"authorized_default=0 autosuspend");
        assert_eq!(
            given(line, "kernel/drivers/hid/usbhid/usbhid.ko"),
            b"mousepoll=4"
        );
        assert_eq!(given(line, "kernel/drivers/usb/storage/uas.ko.zst"), b"");
        // modprobe names a module with `-` and `_` as one.
        assert_eq!(
            given(
                b"snd-hda-intel.power_save=0",
                "kernel/sound/snd_hda_intel.ko"
            ),
            b"power_save=0"
        );
        assert_eq!(
            given(b"snd_hda_intel.model=auto", "snd-hda-intel.ko.xz"),
            b"model=auto"
        );
        // A value with a space keeps its quotes; what follows a bare `--`
        // is the init's.
        assert_eq!(
            given(
                b"usbcore.quirks=\"a b\" -- usbcore.authorized_default=1",
                usbcore
            ),
            b"quirks=\"a b\""
        );
        // A value with a tab is quoted too, the kernel splitting at it as
        // at a space; one with a quote of its own is left out, in its value
        // or in its name, and so is a bare `--` of the module's, at which
        // the kernel would stop reading the module's parameters.
        assert_eq!(
            given(
                b"usbcore.quirks=\"a\tb\" usbcore.y=1 usbcore.x=\"a\"b\" usbcore.a\"b=1 \
                  usbcore.-- usbcore.z",
                usbcore
            ),
            b"quirks=\"a\tb\" y=1 z"
        );
        // The kernel's `isspace` holds for 0xA0, which UTF-8 puts inside
        // `\u{e0}` (C3 A0) and `\u{a0}` (C2 A0): the line is split there, as
        // the kernel splits it, and a quoted value holding it stays one
        // value, quoted.
        assert_eq!(
            given("usbcore.q=x\u{e0}usbcore.r=1".as_bytes(), usbcore),
            b"q=x\xc3 r=1"
        );
        assert_eq!(
            given("usbcore.q=1\u{a0}usbcore.r=2".as_bytes(), usbcore),
            b"q=1\xc2 r=2"
        );
        assert_eq!(given(b"usbcore.q=1\xa0usbcore.r=2", usbcore), b"q=1 r=2");
        assert_eq!(
            given("usbcore.q=\"x\u{e0}b\"".as_bytes(), usbcore),
            "q=\"x\u{e0}b\"".as_bytes()
        );
        // A name with a space in it, which only a parameter quoted whole
        // carries, is the kernel's one parameter and would be the module's
        // two: left out.
        assert_eq!(
            given(b"\"usbcore.x authorized_default=1\" usbcore.y", usbcore),
            b"y"
        );
        // A NUL in the line gives nothing at all, wherever it is.
        assert_eq!(given(b"usbcore.authorized_default=0\0", usbcore), b"");
        assert_eq!(given(b"usbcore.a \0", usbcore), b"");
    }

    #[test]
    fn it_runs_as_a_program_by_its_word_or_as_any_process_but_the_first() {
        use std::ffi::OsString;
        let word = || OsString::from(super::CONSOLES_ONTO_THE_SCREEN);
        // The first process boots, whatever else the kernel handed it.
        assert!(!super::as_a_program(true, &[]));
        assert!(!super::as_a_program(true, &[OsString::from("splash")]));
        assert!(!super::as_a_program(true, &[word(), word()]));
        // Given one of its words alone, the first process of a unit's own
        // PID namespace is the program.
        assert!(super::as_a_program(true, &[word()]));
        for word in super::AS_A_PROGRAM {
            assert!(super::as_a_program(true, &[OsString::from(word)]), "{word}");
        }
        assert!(!super::as_a_program(
            true,
            &[word(), OsString::from(super::HOLD_THE_CONSOLE)]
        ));
        // Any other process is, whatever it is given: it refuses a wrong
        // line rather than boot.
        assert!(super::as_a_program(false, &[]));
        assert!(super::as_a_program(false, &[word()]));
    }

    /// The options of `line`, as an image's own line that the kernel was
    /// given as it is.
    fn own(line: &str) -> Result<Options, Error> {
        read(line, line)
    }

    /// Where the kernel's line `effective` parts from the image's, `image`.
    fn departure(image: &str, effective: &str) -> Departure {
        match read(image, effective) {
            Err(Error::Departed(departure)) => departure,
            other => panic!("{effective:?} held to {image:?} gave {other:?}"),
        }
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn every_size_the_one_reader_takes_the_kernel_line_takes_as_the_same_bytes(
            count in 0_u64..1 << 44,
            unit in proptest::sample::select(&["B", "kB", "MB", "GB", "KiB", "MiB", "GiB", "TiB"][..]),
        ) {
            let written = format!("{count}{unit}");
            let line = own(&format!("quiet atomos.upper_size={written} ro"));
            match atomos_quantity_notation::size::read(&written) {
                Ok(0) => proptest::prop_assert!(line.is_err(), "{written}"),
                Ok(bytes) => proptest::prop_assert_eq!(
                    line.ok().map(|options| options.upper_size),
                    Some(UpperSize::Bytes(bytes))
                ),
                Err(_) => proptest::prop_assert!(line.is_err(), "{written}"),
            }
        }

        #[test]
        fn any_command_line_is_read_without_a_panic(cmdline in "\\PC*") {
            // Whatever the bootloader was given: quotes left open, an `=`
            // first, a lone quote, anything. A refusal is an answer; a panic
            // in PID 1 is a machine that does not boot.
            let _ = read(&cmdline, &cmdline);
            let _ = read("quiet atomos.upper_size=4GiB", &cmdline);
            let _ = asks_for_setup(&cmdline);
        }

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
            let read: Vec<super::Parameter<'_>> = super::parameters(cmdline.as_bytes()).collect();
            let expected: Vec<super::Parameter<'_>> = words
                .iter()
                .map(|word| match word.split_once('=') {
                    Some((name, value)) => (name.as_bytes(), Some(value.as_bytes())),
                    None => (word.as_bytes(), None),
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
            let read: Vec<super::Parameter<'_>> = super::parameters(cmdline.as_bytes()).collect();
            proptest::prop_assert_eq!(
                read,
                vec![
                    (&b"ro"[..], None),
                    (name.as_bytes(), Some(value.as_bytes())),
                    (&b"quiet"[..], None),
                ]
            );
        }

        /// Verifies: REQ-PERIPHERAL-21, decision 0310 ("the switch").
        /// Technique: property-based, over lines of words: each maybe
        /// opened by a quote, of the module, another or none, an option and
        /// maybe a value of the bytes that matter to the kernel's split
        /// (quotes, `=`, `.`, `-`, its spaces 0xA0 among them, and a UTF-8
        /// lead byte), spaced by the kernel's spaces. Oracle: the kernel's
        /// reading ([`super::parameters`], `next_arg`) of what the module is
        /// given is exactly the line's options for the module, those no
        /// writing carries left out.
        #[test]
        fn the_kernel_reads_back_exactly_the_line_s_options_for_the_module(
            words in proptest::collection::vec(
                (
                    proptest::bool::ANY,
                    proptest::sample::select(&["usbcore.", "usbhid.", "", "usb-core."][..]),
                    proptest::collection::vec(
                        proptest::sample::select(&b"ab-_.=\" \t\x0b\xa0\xc3"[..]),
                        0..8,
                    ),
                    proptest::sample::select(vec![&b" "[..], &b"\t"[..], &b"\xa0"[..], &b"\x0b"[..]]),
                ),
                0..8,
            ),
        ) {
            let line: Vec<u8> = words
                .iter()
                .flat_map(|(quoted, owner, rest, space)| {
                    let opened: &[u8] = if *quoted { b"\"" } else { b"" };
                    [opened, owner.as_bytes(), rest.as_slice(), *space].concat()
                })
                .collect();
            let given = super::module_parameters(&line, "kernel/usbcore.ko").into_bytes();
            let read: Vec<super::Parameter<'_>> = super::parameters(&given).collect();
            let expected: Vec<super::Parameter<'_>> = super::parameters(&line)
                .take_while(|parameter| *parameter != (&b"--"[..], None))
                .filter_map(|(name, value)| {
                    let option = name.strip_prefix(&b"usbcore."[..])?;
                    let quoted = option.contains(&b'"')
                        || value.is_some_and(|value| value.contains(&b'"'));
                    let spaced = option.iter().any(|byte| super::kernel_space(*byte));
                    (!option.is_empty() && !quoted && !spaced && (option, value) != (&b"--"[..], None))
                        .then_some((option, value))
                })
                .collect();
            proptest::prop_assert_eq!(read, expected, "{:?}", String::from_utf8_lossy(&line));
        }
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn an_image_s_line_holds_against_itself_however_it_is_spaced(
            words in proptest::collection::vec("[a-z._]{1,8}(=[a-z0-9%]{0,6})?", 0..8),
        ) {
            let image = words.join(" ");
            proptest::prop_assert!(read(&image, &image).is_ok(), "{image}");
            proptest::prop_assert_eq!(read(&image, &words.join("\t")), read(&image, &image));
        }

        #[test]
        fn any_image_s_line_holds_as_atomos_setup_s_with_its_target_last(
            words in proptest::collection::vec("[a-z._]{1,8}(=[a-z0-9%]{0,6})?", 0..8),
        ) {
            let image = words.join(" ");
            let setup = format!("{image} {}={}", SETUP_PARAMETER.0, SETUP_PARAMETER.1);
            // The same options, and the start said to be Setup's.
            proptest::prop_assert_eq!(
                read(&image, &setup),
                read(&image, &image).map(|options| Options { setup: true, ..options })
            );
            let followed = format!("{setup} quiet");
            proptest::prop_assert!(asks_for_setup(&setup));
            proptest::prop_assert!(!asks_for_setup(&image));
            proptest::prop_assert!(!asks_for_setup(&followed));
        }

        #[test]
        fn a_parameter_added_taken_away_or_changed_is_a_departure(
            words in proptest::collection::vec("[a-z._]{1,8}=[a-z0-9]{1,6}", 1..8),
            at in 0_usize..8,
        ) {
            let image = words.join(" ");
            let at = at % words.len();
            let mut changed = words.clone();
            changed[at].push('x');
            let mut shortened = words.clone();
            shortened.remove(at);
            let mut extended = words.clone();
            extended.insert(at, "init=/bin/sh".to_owned());
            for effective in [changed, shortened, extended] {
                let effective = effective.join(" ");
                proptest::prop_assert!(
                    matches!(read(&image, &effective), Err(Error::Departed(_))),
                    "{effective} held to {image}"
                );
            }
        }
    }

    /// The command line the kernel was given on the test laptop (QA,
    /// 2026-12-17): the 24 bytes of vendor data an HP firmware's entry for
    /// a disk hands what it starts, taken by systemd's stub for a command
    /// line where Secure Boot is off and converted by the kernel's EFI stub
    /// from UTF-16 -- the GUID `8108ac4e-9f11-4d59-850e-e21a522c59b2` that
    /// AMI's boot manager tags its own entries with, and its tail; the two
    /// units between them were not recorded.
    fn firmware_s_vendor_data() -> String {
        [
            0xac4e, 0x8108, 0x9f11, 0x4d59, 0x0e85, 0x1ae2, 0x2c52, 0xb259, 0x5349, 0x4850,
        ]
        .into_iter()
        .filter_map(char::from_u32)
        .collect()
    }

    /// What a build writes on the command line, in part.
    const IMAGE: &str = "atomos.upper_size=50% lockdown=integrity module.sig_enforce=1 \
                         init_on_free=1 roothash=00 systemd.gpt_auto=0";

    #[test]
    fn a_line_firmware_put_in_the_image_s_place_is_refused_and_shown() {
        let given = firmware_s_vendor_data();
        let error = read(IMAGE, &format!("{given}\n")).expect_err("not the image's");
        assert_eq!(
            error,
            Error::Departed(Departure::Replaced(
                "\\u{ac4e}\\u{8108}\\u{9f11}\\u{4d59}\\u{e85}\\u{1ae2}\\u{2c52}\\u{b259}\\u{5349}\\u{4850}"
                    .to_owned()
            ))
        );
        let said = error.to_string();
        for needle in [
            "not the image's own -- it holds none of the image's parameters: \"\\u{ac4e}",
            "its hardening among it",
            "where Secure Boot is off",
        ] {
            assert!(said.contains(needle), "{needle:?} in {said}");
        }
        // Mended by how the machine is started, whatever the version.
        assert_eq!(error.cause(), super::Cause::Line);
    }

    #[test]
    fn where_the_kernel_s_line_parts_from_the_image_s_is_said() {
        assert_eq!(
            departure(IMAGE, &IMAGE.replace("lockdown=integrity", "lockdown=none")),
            Departure::Changed("lockdown=integrity".to_owned(), "lockdown=none".to_owned())
        );
        // A word of the image's taken back after it: the kernel takes the
        // later value, so it is refused as any word added is.
        assert_eq!(
            departure(IMAGE, &format!("{IMAGE} init_on_free=0")),
            Departure::Extended("init_on_free=0".to_owned())
        );
        assert_eq!(
            departure(IMAGE, &format!("{IMAGE} \"init=/bin/sh\"")),
            Departure::Extended("init=/bin/sh".to_owned())
        );
        assert_eq!(
            departure(IMAGE, IMAGE.trim_end_matches(" systemd.gpt_auto=0")),
            Departure::Shortened("systemd.gpt_auto=0".to_owned())
        );
        assert_eq!(
            departure(IMAGE, ""),
            Departure::Shortened("atomos.upper_size=50%".to_owned())
        );
        // Of one parameter the image has, the rest another's: changed where
        // they part, as nothing of the image's is replaced whole.
        assert_eq!(
            departure(IMAGE, "quiet lockdown=integrity"),
            Departure::Changed("atomos.upper_size=50%".to_owned(), "quiet".to_owned())
        );
        // An image whose line is empty holds nothing but an empty one.
        assert_eq!(
            departure("", "quiet"),
            Departure::Extended("quiet".to_owned())
        );
        assert!(
            departure(IMAGE, "lockdown=integrity")
                .to_string()
                .starts_with("where the image's says atomos.upper_size=50%, it says")
        );
        assert_eq!(
            departure(IMAGE, "").to_string(),
            "it ends before the image's atomos.upper_size=50%"
        );
        assert_eq!(
            departure("", "quiet").to_string(),
            "it adds quiet after the image's own"
        );
    }

    #[test]
    fn the_lines_are_compared_as_the_kernel_reads_them() {
        // Quotes the kernel takes off, and white space of any width, differ
        // in nothing; a parameter's place does.
        let image = "a=1 note=\"b c\" ro";
        assert!(read(image, "a=1\t\"note=b c\"  ro\n").is_ok());
        assert_eq!(
            departure(image, "note=\"b c\" a=1 ro"),
            Departure::Changed("a=1".to_owned(), "note=b c".to_owned())
        );
    }

    #[test]
    fn atomos_setup_s_profile_ends_the_image_s_line_with_its_target_and_nothing_else() {
        // The UKI's Setup profile: the image's line and the one parameter
        // after it, as its `.cmdline` holds them (roadmap M8.24).
        let setup = format!("{IMAGE} systemd.unit=atomos-setup.target");
        assert_eq!(
            read(IMAGE, &setup),
            Ok(Options {
                setup: true,
                ..Options::default()
            })
        );
        // The system's start is none.
        assert!(read(IMAGE, IMAGE).is_ok_and(|options| !options.setup));
        // Anywhere but last, another target, the parameter twice, or a word
        // after it: no profile of the image's says so.
        assert_eq!(
            departure(IMAGE, &format!("systemd.unit=atomos-setup.target {IMAGE}")),
            Departure::Changed(
                "atomos.upper_size=50%".to_owned(),
                "systemd.unit=atomos-setup.target".to_owned()
            )
        );
        assert_eq!(
            departure(IMAGE, &format!("{IMAGE} systemd.unit=rescue.target")),
            Departure::Extended("systemd.unit=rescue.target".to_owned())
        );
        assert_eq!(
            departure(IMAGE, &format!("{setup} systemd.unit=atomos-setup.target")),
            Departure::Extended("systemd.unit=atomos-setup.target".to_owned())
        );
        assert_eq!(
            departure(IMAGE, &format!("{setup} init=/bin/sh")),
            Departure::Extended("systemd.unit=atomos-setup.target".to_owned())
        );
        // Nor does it stand in for a parameter of the image's it replaced.
        assert_eq!(
            departure(IMAGE, &setup.replace(" systemd.gpt_auto=0", "")),
            Departure::Shortened("systemd.gpt_auto=0".to_owned())
        );
    }

    #[test]
    fn a_long_line_is_cut_short_where_it_is_shown() {
        let given = "x".repeat(200);
        let Departure::Replaced(shown) = departure(IMAGE, &given) else {
            panic!("replaced");
        };
        assert_eq!(shown, format!("{}...", "x".repeat(96)));
        // An escape is never cut in half: the line is cut between characters.
        let given: String = std::iter::repeat_n('\u{ac4e}', 20).collect();
        let Departure::Replaced(shown) = departure(IMAGE, &given) else {
            panic!("replaced");
        };
        assert_eq!(shown, format!("{}...", "\\u{ac4e}".repeat(12)));
    }

    #[test]
    fn a_quoted_value_is_read_the_way_the_kernel_reads_it() {
        // `/proc/cmdline` keeps the quotes the kernel took off; a value
        // written in them is the same value.
        for cmdline in [
            "quiet atomos.upper_size=\"4GiB\" ro",
            "quiet \"atomos.upper_size=4GiB\" ro",
        ] {
            assert_eq!(
                own(cmdline).unwrap().upper_size,
                UpperSize::Bytes(4 * 1024 * 1024 * 1024),
                "{cmdline}"
            );
        }
        let setup = format!("\"{}={}\"", SETUP_PARAMETER.0, SETUP_PARAMETER.1);
        assert!(asks_for_setup(&setup));
        // A word without a value, in quotes, is the same word.
        assert!(read("quiet ro", "\"quiet\" ro").is_ok());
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
            let read: Vec<super::Parameter<'_>> = super::parameters(cmdline.as_bytes()).collect();
            assert_eq!(
                read,
                [(&b"ro"[..], None), (&b"root"[..], Some(&b"x"[..]))],
                "{gap:?}"
            );
        }
    }

    #[test]
    fn a_word_inside_another_parameters_quotes_is_not_a_parameter() {
        // One parameter, whose value happens to end in Setup's: split at
        // every space, it was a start of Setup.
        let cmdline = "quiet note=\"ends in systemd.unit=atomos-setup.target\"";
        assert!(!asks_for_setup(cmdline));
        assert!(asks_for_setup(
            "note=\"a b\"\tsystemd.unit=atomos-setup.target"
        ));
        // And one the kernel splits at a vertical tab, which Rust's ASCII
        // white space does not include.
        assert!(asks_for_setup("ro\x0bsystemd.unit=atomos-setup.target"));
        // And at the byte 0xA0 its `isspace` holds for, which UTF-8 puts
        // inside the no-break space and inside `\u{e0}`.
        assert!(asks_for_setup("ro\u{a0}systemd.unit=atomos-setup.target"));
        assert!(asks_for_setup(
            "note=\u{e0}systemd.unit=atomos-setup.target"
        ));
        // An `=` that opens a parameter opens no value: the kernel reads
        // it as part of the name.
        assert_eq!(
            super::parameters(b"=atomos.upper_size \"=x\" =a=b").collect::<Vec<_>>(),
            [
                (&b"=atomos.upper_size"[..], None),
                (&b"=x"[..], None),
                (&b"=a"[..], Some(&b"b"[..]))
            ]
        );
    }

    #[test]
    fn the_size_named_with_nothing_after_it_is_refused() {
        let error = own("quiet atomos.upper_size ro").unwrap_err();
        assert!(
            error.to_string().contains("no whole number"),
            "{}",
            atomos_error::said(&error)
        );
    }

    #[test]
    fn a_command_line_with_nothing_of_ours_on_it_gives_the_defaults() {
        // The usual case: the kernel's parameters and the operator's, and
        // nothing addressed to us.
        let options = own("ro quiet console=ttyS0 root=UUID=1234").unwrap();
        assert_eq!(
            options,
            Options {
                upper_size: UpperSize::Percent(DEFAULT_UPPER_SHARE),
                setup: false,
                test: false,
            }
        );
    }

    #[test]
    fn a_share_and_a_size_are_both_understood() {
        for (written, expected) in [
            ("80%", UpperSize::Percent(80)),
            ("1%", UpperSize::Percent(1)),
            ("100%", UpperSize::Percent(100)),
            ("4GiB", UpperSize::Bytes(4 * 1024 * 1024 * 1024)),
            ("4GB", UpperSize::Bytes(4_000_000_000)),
            ("512MiB", UpperSize::Bytes(512 * 1024 * 1024)),
            ("1024KiB", UpperSize::Bytes(1024 * 1024)),
            ("65536B", UpperSize::Bytes(65536)),
        ] {
            let options = own(&format!("quiet atomos.upper_size={written} ro")).unwrap();
            assert_eq!(options.upper_size, expected, "for {written}");
        }
    }

    /// Verifies: REQ-BOOT-35. Technique: partition -- each bare letter of a
    /// unit, either case: the breaker of a kernel line read by letters.
    #[test]
    fn a_bare_unit_letter_is_refused_naming_both_sizes_it_could_be() {
        // `4G` was 4 GiB here once and is 4 GB to a disk's seller: the
        // kernel's line takes neither, and the boot stops saying both.
        for (written, both) in [
            ("4G", "4GiB and 4GB"),
            ("4g", "4GiB and 4GB"),
            ("512M", "512MiB and 512MB"),
            ("1024K", "1024KiB and 1024kB"),
            ("4KB", "4KiB and 4kB"),
        ] {
            let error = own(&format!("quiet atomos.upper_size={written} ro"))
                .expect_err("a bare letter is no unit");
            assert!(
                matches!(
                    error,
                    Error::Unsized {
                        why: Unsized::Unwritten(size::Error::BareLetter { .. }),
                        ..
                    }
                ),
                "{written}: {}",
                atomos_error::said(&error)
            );
            assert!(
                error.to_string().contains(both),
                "{written}: {}",
                atomos_error::said(&error)
            );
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
            ("lots", "no whole number"),
            ("0B", "size of zero"),
            ("0GiB", "size of zero"),
            ("65536", "no unit follows the number"),
            ("4gib", "written in its own case: 4GiB"),
            ("99999999999999999999GiB", "more bytes than"),
            ("16EiB", "more bytes than"),
        ] {
            let error = own(&format!("atomos.upper_size={written}"))
                .expect_err("a value that cannot mean anything");
            assert!(
                error.to_string().contains(expected),
                "for {written} expected {expected:?}, got: {}",
                atomos_error::said(&error)
            );
            assert!(
                error.to_string().contains("such as 80%"),
                "the message must show what a good value looks like: {}",
                atomos_error::said(&error)
            );
        }
    }

    #[test]
    fn a_byte_that_is_not_utf_8_is_somebody_else_s_problem() {
        // A boot loader's Latin-1 in its own parameter leaves ours readable.
        let cmdline = super::text(b"quiet label=caf\xe9 atomos.upper_size=2GiB");
        let options = own(&cmdline).expect("ours are all there");
        assert_eq!(options.upper_size, UpperSize::Bytes(2 << 30));
        // In ours it is a wrong value, said as one; and Setup's start
        // appended after it is still seen, as a boot that failed sees it.
        assert!(own(&super::text(b"atomos.upper_size=2\xe9GiB")).is_err());
        assert!(asks_for_setup(&super::text(
            b"atomos.upper_size=2\xe9GiB systemd.unit=atomos-setup.target"
        )));
    }

    #[test]
    fn a_failed_boot_s_next_step_is_the_version_before_then_setup_then_a_medium() {
        // Requirement: D-20261224-1352 and decision 0067 -- a version that
        // does not start gives way to the version before by the boot count,
        // then comes Setup; a cause of the start is mended by the start,
        // each by its own (REQ-BOOT-254 for an archive of the start's).
        // Technique: decision table over its three inputs, every
        // combination. Oracle: the owner's order of steps.
        use super::{Again, Cause, NextStep};
        assert_eq!(
            NextStep::after(false, Some(Again::of_pid_1()), Cause::Version),
            NextStep::VersionBefore(Again::of_pid_1())
        );
        assert_eq!(NextStep::after(false, None, Cause::Version), NextStep::Menu);
        // Setup's start is never a try of the version (M8.32).
        assert_eq!(
            NextStep::after(true, Some(Again::of_pid_1()), Cause::Version),
            NextStep::Medium
        );
        assert_eq!(
            NextStep::after(true, None, Cause::Version),
            NextStep::Medium
        );
        // A cause of the start: mended by the start, but where the version
        // on trial falls back by itself, which the machine does whatever
        // the cause.
        for (cause, step) in [
            (Cause::Line, NextStep::Entry),
            (Cause::Archive, NextStep::EntryAlone),
        ] {
            assert_eq!(
                NextStep::after(false, Some(Again::of_pid_1()), cause),
                NextStep::VersionBefore(Again::of_pid_1())
            );
            assert_eq!(NextStep::after(false, None, cause), step);
            assert_eq!(NextStep::after(true, Some(Again::of_pid_1()), cause), step);
            assert_eq!(NextStep::after(true, None, cause), step);
        }
    }

    /// Verifies: REQ-BOOT-255. Technique: exhaustive -- every table of the
    /// kernel's modules a reader of `atomos-init`'s names, by a match the
    /// compiler holds whole, so that a table added is a variant here first.
    /// Oracle: `depmod`'s files (`man 5 modules.dep`, the kernel's
    /// `scripts/depmod.sh`): each table is the file `depmod` names it, every
    /// one is in [`atomos_kernel_modules::ModuleTable::ALL`] once, and every one is a file
    /// `atomos-init` reads from the initramfs, which the image's own archive
    /// is held to lay.
    #[test]
    fn every_module_table_a_reader_names_is_one_the_initramfs_is_held_to() {
        use atomos_kernel_modules::ModuleTable;

        use super::{MODULE_DIRECTORY, read_in_the_initramfs};
        let place = |table: ModuleTable| match table {
            ModuleTable::Dependencies => (0, "modules.dep"),
            ModuleTable::SoftDependencies => (1, "modules.softdep"),
            ModuleTable::Aliases => (2, "modules.alias"),
            ModuleTable::Builtin => (3, "modules.builtin"),
            ModuleTable::BuiltinAliases => (4, "modules.builtin.alias"),
        };
        let read = read_in_the_initramfs();
        assert_eq!(read.len(), 1 + ModuleTable::ALL.len(), "{read:?}");
        assert_eq!(
            read.first().map(String::as_str),
            Some(atomos_image_names::COMMAND_LINE)
        );
        for (at, table) in ModuleTable::ALL.into_iter().enumerate() {
            let (place, file) = place(table);
            assert_eq!(place, at, "{table:?}");
            assert_eq!(table.word(), file);
            assert!(
                read.contains(&format!("{MODULE_DIRECTORY}/{file}")),
                "{table:?}: {read:?}"
            );
        }
    }

    /// Verifies: REQ-BOOT-254. Technique: decision table -- an initramfs
    /// with a test's parts or without, under a test image's line, a
    /// product image's, atomos Setup's of a product image (its kernel's line
    /// ending in Setup's target, held to the image's own), atomos Setup's of
    /// a test image, and a line with the test's words not at its end.
    /// Oracle: decision 0062 and Q-184 -- only a test image, told by its
    /// signed line, lays a test's parts; anywhere else they are an archive
    /// of the start's, and the boot stops with the start as its cause.
    #[test]
    fn a_test_s_parts_are_laid_only_under_a_test_image_s_line() {
        use atomos_image_names::{HARNESS_CONSOLE, TEST_LINE_END};

        use super::Cause;
        let end = TEST_LINE_END.join(" ");
        let test = format!("{IMAGE} {HARNESS_CONSOLE} console=tty0 {end}");
        let setup = |line: &str| format!("{line} systemd.unit=atomos-setup.target");
        let midway = format!("{end} {HARNESS_CONSOLE} {IMAGE}");
        for (image, effective, tested) in [
            (test.clone(), test.clone(), true),
            (test.clone(), setup(&test), true),
            (IMAGE.to_owned(), IMAGE.to_owned(), false),
            (IMAGE.to_owned(), setup(IMAGE), false),
            (midway.clone(), midway.clone(), false),
        ] {
            let options = read(&image, &effective).expect("the image's own line");
            assert_eq!(options.test, tested, "{effective}");
            // Nothing found, nothing laid, whatever the line.
            assert_eq!(options.laid(false), Ok(false), "{effective}");
            match options.laid(true) {
                Ok(laid) => assert!(laid && tested, "{effective}"),
                Err(error) => {
                    assert!(!tested, "{effective}");
                    assert_eq!(error, Error::Planted);
                    assert_eq!(error.cause(), Cause::Archive);
                    let said = atomos_error::said(&error);
                    assert!(
                        said.starts_with(
                            "the initramfs holds a test's parts at /atomos/test, and the \
                             image's own command line is no test image's"
                        ),
                        "{said}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_time_is_said_in_whole_minutes_and_pid_1_s_is_the_minute_it_waits() {
        // Technique: boundary -- nothing, a part of a minute, one, one and a
        // second, fifteen. Oracle: arithmetic, a part counted as a whole.
        use std::time::Duration;

        use super::{Again, RESTART_AFTER, minutes};
        for (seconds, said) in [
            (0, "a minute"),
            (1, "a minute"),
            (60, "a minute"),
            (61, "2 minutes"),
            (900, "15 minutes"),
        ] {
            assert_eq!(minutes(Duration::from_secs(seconds)), said, "{seconds}");
        }
        assert_eq!(RESTART_AFTER.as_secs(), 60);
        assert_eq!(
            Again::of_pid_1(),
            Again {
                when: "in a minute".to_owned(),
                sooner: None
            }
        );
    }

    #[test]
    fn a_failed_boot_says_one_sentence_with_its_cause_and_its_next_step() {
        // Requirement: D-20261224-1352 -- one plain sentence with the cause
        // and the next step. Technique: partition by step. Oracle: the
        // owner's words, each step's one instruction.
        use super::{Again, NextStep, cannot_start};
        let said = |next: &NextStep| {
            cannot_start("mounting the root filesystem", "Input/output error", next)
        };
        // A place whose machine starts again by itself within a time of its
        // own, and sooner by a person's act: the act said after, as what
        // the person may do.
        let enter = Again {
            when: "within 15 minutes".to_owned(),
            sooner: Some("pressing Enter starts it again sooner".to_owned()),
        };
        assert_eq!(
            said(&NextStep::VersionBefore(enter.clone())),
            "This version of atomos cannot start: mounting the root filesystem failed \
             (Input/output error); the machine starts again within 15 minutes and, once this \
             version's tries are used up, starts the version before; pressing Enter starts it \
             again sooner."
        );
        let menu = "choose the version before or its atomos Setup in the boot menu, which \
                    holding the space bar shows as the machine starts; if neither starts, start \
                    the machine from an atomos installation medium.";
        assert_eq!(
            said(&NextStep::VersionBefore(Again::of_pid_1())),
            "This version of atomos cannot start: mounting the root filesystem failed \
             (Input/output error); the machine starts again in a minute and, once this \
             version's tries are used up, starts the version before."
        );
        assert_eq!(
            said(&NextStep::Menu),
            format!(
                "atomos cannot start: mounting the root filesystem failed (Input/output error); \
                 {menu}"
            )
        );
        // Setup's own start names the version before first, the medium
        // last.
        assert_eq!(
            said(&NextStep::Medium),
            format!(
                "atomos Setup cannot start: mounting the root filesystem failed (Input/output \
                 error); {menu}"
            )
        );
        assert_eq!(
            said(&NextStep::Entry),
            "atomos cannot start: mounting the root filesystem failed (Input/output error); \
             start it by the boot entry its installer wrote, which hands it no line of its own, \
             and turn Secure Boot on."
        );
        assert_eq!(
            said(&NextStep::EntryAlone),
            "atomos cannot start: mounting the root filesystem failed (Input/output error); \
             start it by the boot entry its installer wrote, which hands it nothing but the \
             image."
        );
        // One sentence: one full stop, at its end, and one line -- also
        // around the causes of atomos's own words, each with the step it
        // takes.
        let departed = read(IMAGE, "quiet splash").expect_err("not the image's");
        let no_size = own("atomos.upper_size=0B").expect_err("no size");
        let planted = own(IMAGE)
            .and_then(|options| options.laid(true))
            .expect_err("a test's parts under a product's line");
        let sentences = [
            NextStep::VersionBefore(Again::of_pid_1()),
            NextStep::VersionBefore(enter.clone()),
            NextStep::Menu,
            NextStep::Medium,
        ]
        .iter()
        .map(said)
        .chain([departed, no_size, planted].into_iter().map(|error| {
            cannot_start(
                "holding the kernel's command line to the image's own",
                &error.to_string(),
                &NextStep::after(false, None, error.cause()),
            )
        }))
        .collect::<Vec<_>>();
        for sentence in sentences {
            assert_eq!(sentence.matches(". ").count(), 0, "{sentence}");
            assert!(
                sentence.ends_with('.') && !sentence.contains('\n'),
                "{sentence}"
            );
        }
    }

    #[test]
    fn a_later_value_wins_over_an_earlier_one() {
        // Which is how the kernel treats its own parameters, and how anyone
        // appending to a command line expects it to work.
        let options = own("atomos.upper_size=50% atomos.upper_size=2GiB").unwrap();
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
        use super::{Priority, echoed};
        // Debug, as a reader has it: made by atomos-journal alone.
        let debug = || Priority::of_level(7).expect("syslog's debug");
        // Debian's kernel as it comes: the console at 7, everything but
        // debugging said there.
        assert!(echoed(Priority::Info, "7\t4\t1\t7\n"));
        assert!(echoed(Priority::Critical, "7\t4\t1\t7\n"));
        assert!(!echoed(debug(), "7\t4\t1\t7\n"));
        // `quiet`: the console at 4, what was done is not said there by the
        // kernel, and atomos-init says it itself; a machine stopping is.
        assert!(!echoed(Priority::Info, "4\t4\t1\t7\n"));
        assert!(echoed(Priority::Critical, "4\t4\t1\t7\n"));
        // `ignore_loglevel`'s console, past debug's level: every priority.
        assert!(echoed(debug(), "8\t4\t1\t7\n"));
        // The console at 0: nothing is said there by the kernel.
        assert!(!echoed(Priority::Emergency, "0\t4\t1\t7\n"));
        // Nothing read: said by atomos-init, rather than not at all.
        assert!(!echoed(Priority::Critical, ""));
        assert!(!echoed(Priority::Critical, "garbage"));
    }
}
