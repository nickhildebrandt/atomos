// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/count.rs`; its items documented and its
//! tests added.
//!
//! The `count` builtin: prints the number of its arguments plus the
//! newlines on its standard input (`doc_src/cmds/count.rst`).

use super::prelude::*;

/// How many bytes are read at once: since they are only counted, it can
/// be large.
const COUNT_CHUNK_SIZE: usize = 512 * 256;

/// Runs `count`: prints the number of its arguments plus the newlines it
/// reads from standard input, as `wc -l` counts them; it takes no option.
///
/// # Errors
///
/// 1 where the count is 0.
pub fn count(_parser: &mut Parser, streams: &mut IoStreams, argv: &mut [&wstr]) -> BuiltinResult {
    // Always add the size of argv (minus 0, which is "count").
    // That means if you call `something | count a b c`, you'll get the count of something _plus 3_.
    let mut numargs = argv.len() - 1;

    // The arguments of the reader: none, and no index into them.
    let mut zero = 0;

    // Count the newlines coming in via stdin like `wc -l`.
    // This means excluding lines that don't end in a newline!
    numargs += Arguments::new(&[] as _, &mut zero, streams, COUNT_CHUNK_SIZE)
        .filter(|input_value| input_value.want_newline)
        .count();

    streams.out.appendln(&numargs.to_wstring());

    if numargs == 0 {
        return Err(STATUS_CMD_ERROR);
    }
    Ok(SUCCESS)
}

#[cfg(test)]
mod tests {
    use crate::builtins::tests::ran;

    /// Verifies: REQ-SHELL-153. Technique: boundary. Oracle: specification.
    #[test]
    fn count_prints_its_argument_count_and_fails_only_for_none() {
        let ran = ran("count; echo $status; count a; echo $status; count a b c -h --help");
        assert_eq!(ran.output, "0\n1\n1\n0\n5\n");
    }

    /// Verifies: REQ-SHELL-153. Technique: partition. Oracle: specification.
    #[test]
    fn newlines_on_standard_input_are_counted_with_the_arguments() {
        let ran = ran(
            "printf '%s\\n' foo bar | count baz; echo -n foo | count; echo $status; \
             printf 'a\\nb' | count",
        );
        assert_eq!(ran.output, "3\n0\n1\n1\n");
    }

    /// Verifies: REQ-SHELL-153. Technique: boundary. Oracle: specification.
    #[test]
    fn input_longer_than_one_read_is_counted_whole() {
        let ran = ran("string repeat -N -n 70000 x\\n | count");
        assert_eq!(ran.output, "70000\n");
    }
}
