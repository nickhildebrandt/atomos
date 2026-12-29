// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
use super::prelude::*;

pub fn r#false(
    _parser: &mut Parser,
    _streams: &mut IoStreams,
    _argv: &mut [&wstr],
) -> BuiltinResult {
    Err(STATUS_CMD_ERROR)
}
