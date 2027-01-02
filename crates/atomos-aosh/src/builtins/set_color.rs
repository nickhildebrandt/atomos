// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
// Implementation of the set_color builtin.

use super::prelude::*;
use crate::{
    builtins::Error,
    error_format,
    screen::{is_dumb, only_grayscale},
    terminal::Outputter,
    text_face::{self, PrintColorsArgs, TextFace, TextStyling, parse_text_face_and_options},
};
use atomos_aosh_color::Color;
use atomos_aosh_widestring::bytes2wcstring;

fn print_colors(
    streams: &mut IoStreams,
    args: &[&wstr],
    style: TextStyling,
    bg: Option<Color>,
    underline_color: Option<Color>,
) {
    let outp = &mut Outputter::new_buffering();

    let write_color = |outp: &mut Outputter, color_name| {
        if streams.out_is_terminal() {
            let fg = Color::from_wstr(color_name).unwrap_or(Color::None);
            outp.set_text_face(TextFace::new(
                fg,
                bg.unwrap_or(Color::None),
                underline_color.unwrap_or(Color::None),
                style,
            ));
        }
        outp.write_wstr(color_name);
        if streams.out_is_terminal() {
            outp.reset_text_face();
        }
    };

    if !args.is_empty() {
        for color_name in args {
            write_color(outp, color_name);
            outp.writech('\n');
        }
    } else {
        for main_color in atomos_aosh_color::NAMED_COLORS
            .iter()
            .filter(|color| !color.alias)
        {
            let main_out = &mut Outputter::new_buffering();

            write_color(main_out, main_color.name);
            let mut str = bytes2wcstring(main_out.contents());

            let aliases = atomos_aosh_color::NAMED_COLORS
                .iter()
                .filter(|color| color.alias && color.idx == main_color.idx);
            for alias in aliases {
                let str_out = &mut Outputter::new_buffering();
                write_color(str_out, alias.name);
                str = sprintf!("%s or %s", str, bytes2wcstring(str_out.contents()));
            }
            outp.write_wstr(&str);
            outp.writech('\n');
        }

        write_color(outp, L!("normal"));
        outp.writech('\n');
    }

    let contents = outp.contents();
    streams.out.append(&bytes2wcstring(contents));
}

/// set_color builtin.
pub fn set_color(
    parser: &mut Parser,
    streams: &mut IoStreams,
    argv: &mut [&wstr],
) -> BuiltinResult {
    // Variables used for parsing the argument list.
    let argc = argv.len();

    // Some code passes variables to set_color that don't exist, like $fish_user_whatever. As a
    // hack, quietly return failure.
    if argc <= 1 {
        return Err(STATUS_CMD_ERROR);
    }

    use text_face::ParseError::*;
    use text_face::ParsedArgs::*;
    let specified_face = match parse_text_face_and_options(argv, /*is_builtin=*/ true) {
        Ok(SetFace(face)) => face,
        Ok(PrintColors(PrintColorsArgs {
            fg_args,
            bg,
            underline_color,
            style,
        })) => {
            print_colors(streams, fg_args, style, bg, underline_color);
            return Ok(SUCCESS);
        }
        Ok(PrintHelp) => {
            builtin_print_help(parser, streams, argv[0]);
            return Ok(SUCCESS);
        }
        Err(err) => {
            let error = match err {
                MissingOptArg => {
                    // Either "--background" or "--underline-color" are missing an argument.
                    // Don't print an error, for consistency with "set_color".
                    // In future we change both to actually print an error.
                    return Err(STATUS_INVALID_ARGS);
                }
                UnexpectedOptArg(option_index) => {
                    error_format!(Error::UNEXP_OPT_ARG, argv[option_index]).full_trailer(parser)
                }
                InvalidOptArg(name, value) => {
                    error_format!("%s: invalid option argument: %s", name, value)
                }
                UnknownColor(arg) => {
                    error_format!("Unknown color '%s'", arg)
                }
                UnknownUnderlineStyle(arg) => {
                    error_format!("invalid underline style: %s", arg)
                }
                UnknownOption(unknown_option_index) => {
                    error_format!(Error::UNKNOWN_OPT, argv[unknown_option_index])
                        .full_trailer(parser)
                }
                InvalidFgArgCombination => {
                    error_format!(
                        "%s: option cannot be used with a non-option argument",
                        "--foreground"
                    )
                }
                InvalidFgPrintColorCombination => {
                    error_format!(Error::COMBO_EXCLUSIVE, "--foreground", "--print-colors",)
                }
            };
            error.cmd(argv[0]).finish(streams);
            return Err(STATUS_INVALID_ARGS);
        }
    };

    let mut outp = Outputter::new_buffering_no_assume_normal();

    // Note that for historical reasons "set_color normal" reset all colors/attributes. So does
    // "set_color reset" (undocumented).
    outp.set_text_face_no_magic(
        TextFace::new(
            specified_face.fg.unwrap_or(Color::None),
            specified_face.bg.unwrap_or(Color::None),
            specified_face.underline_color.unwrap_or(Color::None),
            specified_face.style,
        ),
        specified_face.reset,
    );

    if specified_face.fg.is_some() && outp.contents().is_empty() {
        assert!(is_dumb() || only_grayscale());
        // We need to do *something* or the lack of any output messes up
        // when the cartesian product here would make "foo" disappear:
        //  $ echo (set_color foo)bar
        outp.reset_text_face();
    }

    // Output the collected string.
    let contents = outp.contents();
    streams.out.append(&bytes2wcstring(contents));

    Ok(SUCCESS)
}
