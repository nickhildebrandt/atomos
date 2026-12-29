// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
use super::string;
use crate::{
    builtins::BuiltinResultExt as _,
    io::{IoChain, IoStreams, OutputStream, StringOutputStream},
    prelude::*,
    tests::prelude::*,
};

#[macro_export]
macro_rules! validate {
    ( [$($argv:expr),*], $expected_rc:expr, $expected_out:expr ) => {
        {
            use atomos_aosh_common::escape;
            use $crate::prelude::*;
            use $crate::builtins::string::test_helpers::string_test;
            let (actual_out, actual_rc) = string_test(vec![$(L!($argv)),*]);
            assert_eq!(escape(L!($expected_out)), escape(&actual_out));
            assert_eq!($expected_rc, actual_rc);
        }
    };
}

pub fn string_test(mut args: Vec<&wstr>) -> (WString, libc::c_int) {
    let parser = &mut TestParser::new();
    let mut outs = OutputStream::String(StringOutputStream::new());
    let mut errs = OutputStream::Null;
    let io_chain = IoChain::new();
    let mut streams = IoStreams::new(&mut outs, &mut errs, &io_chain);
    streams.stdin_is_directly_redirected = false; // read from argv instead of stdin

    let rc = string(parser, &mut streams, args.as_mut_slice());

    (outs.contents().to_owned(), rc.builtin_status_code())
}
