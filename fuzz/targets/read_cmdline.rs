// SPDX-License-Identifier: Apache-2.0

//! The kernel command line, read by PID 1 at every boot and held to the
//! image's own (§7: every parser boundary; Q-102, decision 0102). Whatever
//! the bootloader, the firmware or the person at it wrote there, the reading
//! ends in options or in a message -- never in a panic, which in PID 1 is a
//! machine that stops before it can say why.
//!
//! Checksums: none.

/// One run: the input split at its first nought into the image's line and
/// the kernel's -- where it has none, the same line both -- held to each
/// other and read, and atomos Setup's start on its own, which is read even
/// when another parameter is wrong; and the sentence a boot that cannot
/// start says of it; whether a test's parts are laid, found or not; and the
/// kernel's line's parameters for a module, which the kernel must read back
/// from what PID 1 hands it as exactly the line's options for that module
/// (decision 0310: the line is one the firmware can write, decision 0102).
fn exercise(data: &[u8]) {
    let (image, effective) = match data.iter().position(|byte| *byte == 0) {
        Some(at) => (&data[..at], &data[at + 1..]),
        None => (data, data),
    };
    let (image, effective) = (
        atomos_init::boot::text(image),
        atomos_init::boot::text(effective),
    );
    match atomos_init::boot::read(&image, &effective) {
        Ok(options) => {
            let _ = options.upper_size.mount_option();
            let _ = options.laid(true);
            let _ = options.laid(false);
        }
        Err(error) => {
            let _ = atomos_init::boot::cannot_start(
                "holding the kernel's command line to the image's own",
                &error.to_string(),
                &atomos_init::boot::NextStep::Menu,
            );
        }
    }
    let _ = atomos_init::boot::asks_for_setup(&effective);
    handed_to_a_module(
        data.get(
            data.iter()
                .position(|byte| *byte == 0)
                .map_or(0, |at| at + 1)..,
        )
        .unwrap_or_default(),
    );
}

/// The module whose parameters are read off the line.
const MODULE: &[u8] = b"usbcore";

/// `line`'s parameters for [`MODULE`], as PID 1 hands them to the kernel:
/// read back by the kernel's own reading ([`kernel_reads`]), exactly the
/// line's options for the module, as that reading finds them -- but those
/// no writing carries as that option (a quote in the name or the value, a
/// space in the name, a bare `--`); nothing at all for a line with a NUL, which no kernel line
/// holds.
fn handed_to_a_module(line: &[u8]) {
    let given = atomos_init::boot::module_parameters(line, "kernel/drivers/usb/core/usbcore.ko.xz")
        .into_bytes();
    if line.contains(&0) {
        assert!(given.is_empty(), "a line with a NUL gave {given:?}");
        return;
    }
    let expected: Vec<Parameter<'_>> = kernel_reads(line)
        .into_iter()
        .filter_map(|(name, value)| {
            let option = name.strip_prefix(MODULE)?.strip_prefix(b".")?;
            let quoted = |bytes: &[u8]| bytes.contains(&b'"');
            let carried = !option.is_empty()
                && !quoted(option)
                && !option.iter().any(|byte| kernel_space(*byte))
                && !value.is_some_and(quoted)
                && (option, value) != (&b"--"[..], None);
            carried.then_some((option, value))
        })
        .collect();
    assert_eq!(
        kernel_reads(&given),
        expected,
        "the line {:?} handed the module {:?}",
        String::from_utf8_lossy(line),
        String::from_utf8_lossy(&given)
    );
}

/// A parameter as the kernel reads it: its name, and its value where it has
/// one.
type Parameter<'a> = (&'a [u8], Option<&'a [u8]>);

/// The kernel's `isspace` (`lib/ctype.c`, its table's `_S` entries), written
/// out here from the kernel's source, apart from atomos-init's own.
fn kernel_space(byte: u8) -> bool {
    matches!(byte, 0x09..=0x0d | 0x20 | 0xa0)
}

/// What the kernel's `parse_args` (`kernel/params.c`) reads off `args`, up to
/// a bare `--`: its `next_arg` (`lib/cmdline.c`) transcribed step for step,
/// as the oracle atomos-init's own reading is held to.
fn kernel_reads(args: &[u8]) -> Vec<Parameter<'_>> {
    let mut read = Vec::new();
    let mut rest = args;
    loop {
        // skip_spaces
        while let [first, after @ ..] = rest {
            if !kernel_space(*first) {
                break;
            }
            rest = after;
        }
        if rest.is_empty() {
            return read;
        }
        let quoted = rest[0] == b'"';
        let args = if quoted { &rest[1..] } else { rest };
        let mut in_quote = quoted;
        let mut equals = 0;
        let mut i = 0;
        while i < args.len() {
            if kernel_space(args[i]) && !in_quote {
                break;
            }
            if equals == 0 && args[i] == b'=' {
                equals = i;
            }
            if args[i] == b'"' {
                in_quote = !in_quote;
            }
            i += 1;
        }
        // Where the kernel writes the token's closing NUL.
        let mut end = i;
        let mut value = None;
        if equals != 0 {
            let mut start = equals + 1;
            if start < i && args[start] == b'"' {
                start += 1;
                if args[i - 1] == b'"' {
                    end = i - 1;
                }
            }
            value = Some(start);
        }
        if quoted && end == i && i > 0 && args[i - 1] == b'"' {
            end = i - 1;
        }
        let name = &args[..if equals == 0 { end } else { equals }];
        let value = value.map(|start| args.get(start..end).unwrap_or_default());
        if value.is_none() && name == b"--" {
            return read;
        }
        read.push((name, value));
        rest = args.get(i + 1..).unwrap_or_default();
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
