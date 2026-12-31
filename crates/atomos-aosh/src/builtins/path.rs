// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/path.rs`; its names by atomos's rules,
//! its option reading and filter checks split by concern, the effective user
//! and group read through atomos-syscall in place of nix, its items documented
//! and tests added.
//!
//! The `path` builtin: its subcommands take paths as text (`basename`,
//! `dirname`, `extension`, `change-extension`, `normalize`, `sort`) or look
//! them up in the file system (`filter`, `is`, `mtime`, `resolve`), reading
//! them from the arguments or from standard input. A module of its own, as
//! every builtin is: the builtins' table names its entry, [`path`].

use std::borrow::Cow;
use std::fs::Metadata;
use std::os::unix::prelude::{FileTypeExt as _, MetadataExt as _};
use std::time::SystemTime;

use atomos_aosh_util::wcsfilecmp_glob;
use atomos_aosh_wcstringutil::split_string_tok;
use atomos_syscall::process::{Gid, Uid, getegid, geteuid};
use libc::{PATH_MAX, S_ISGID, S_ISUID};
use nix::unistd::AccessFlags;

use super::prelude::*;
use crate::builtins::Error;
use crate::env::Environment as _;
use crate::path::path_apply_working_directory;
use crate::wutil::{
    file_id_for_path, lwstat, normalise_path, waccess, wbasename, wdirname, wrealpath, wstat,
};
use crate::{error_format, error_text};

/// How many bytes are read at once: a path's longest, so that at least one
/// path is read whole and a NUL among the first bytes tells NUL-separated
/// input.
const PATH_CHUNK_SIZE: usize = PATH_MAX.unsigned_abs() as usize;

/// The paths a subcommand is given: its arguments after `optind`, or its
/// standard input split by NUL where `null_in` asks it, by NUL or newline as
/// the first bytes tell otherwise.
fn arguments<'iter, 'args>(
    args: &'iter [&'args wstr],
    optind: &'iter mut usize,
    streams: &mut IoStreams,
    null_in: bool,
) -> Arguments<'args, 'iter> {
    let split = if null_in {
        SplitBehaviour::Null
    } else {
        SplitBehaviour::InferNull
    };
    Arguments::new(args, optind, streams, PATH_CHUNK_SIZE).with_split_behaviour(split)
}

/// The kinds of file `--type` (and `-d`, `-f`, `-l`) asks for: a path
/// passes where it is any of them.
#[derive(Debug, Clone, Copy, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each kind is asked or not by a switch of its own, and a path passes where it is \
              any one of those asked: a set of independent answers"
)]
struct Kinds {
    /// A block device.
    block: bool,
    /// A directory.
    directory: bool,
    /// A regular file.
    file: bool,
    /// A symbolic link.
    link: bool,
    /// A character device.
    character: bool,
    /// A named pipe.
    fifo: bool,
    /// A socket.
    socket: bool,
}

impl Kinds {
    /// Asks for the kind `name` names, as `--type` spells it; false where it
    /// names none.
    fn ask(&mut self, name: &wstr) -> bool {
        *match name {
            kind if kind == "file" => &mut self.file,
            kind if kind == "dir" => &mut self.directory,
            kind if kind == "block" => &mut self.block,
            kind if kind == "char" => &mut self.character,
            kind if kind == "fifo" => &mut self.fifo,
            kind if kind == "socket" => &mut self.socket,
            kind if kind == "link" => &mut self.link,
            _ => return false,
        } = true;
        true
    }
}

/// The permissions `--perm` (and `-r`, `-w`, `-x`) asks for: a path passes
/// where it has all of them.
#[derive(Debug, Clone, Copy, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each permission is asked or not by a switch of its own, and a path passes where \
              it has all of those asked: a set of independent answers"
)]
struct Permissions {
    /// Readable by this user.
    read: bool,
    /// Writable by this user.
    write: bool,
    /// Executable by this user.
    execute: bool,
    /// The set-user-ID bit.
    set_user: bool,
    /// The set-group-ID bit.
    set_group: bool,
    /// Owned by this user (the effective user).
    user: bool,
    /// Of this user's group (the effective group).
    group: bool,
}

impl Permissions {
    /// Asks for the permission `name` names, as `--perm` spells it; false
    /// where it names none.
    fn ask(&mut self, name: &wstr) -> bool {
        *match name {
            permission if permission == "read" => &mut self.read,
            permission if permission == "write" => &mut self.write,
            permission if permission == "exec" => &mut self.execute,
            permission if permission == "suid" => &mut self.set_user,
            permission if permission == "sgid" => &mut self.set_group,
            permission if permission == "user" => &mut self.user,
            permission if permission == "group" => &mut self.group,
            _ => return false,
        } = true;
        true
    }

    /// Whether any permission is asked that `access(2)` does not answer.
    fn needs_metadata(self) -> bool {
        self.set_user || self.set_group || self.user || self.group
    }
}

/// What a subcommand accepts (the `..._valid` switches, set by the
/// subcommand before the options are read) and what its options asked.
#[derive(Debug, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each switch of the command line is given or not on its own, and each subcommand \
              accepts its own of them: independent answers, not a state"
)]
struct Options<'args> {
    /// `-z`: standard input is split by NUL alone.
    null_in: bool,
    /// `-Z`: each path is written followed by a NUL.
    null_out: bool,
    /// `-q`: nothing is written, the status alone answers.
    quiet: bool,

    /// Whether `-v` is accepted.
    invert_valid: bool,
    /// `-v`: the filter's answer inverted.
    invert: bool,

    /// Whether `-R` is accepted.
    relative_valid: bool,
    /// `-R`: times since the modification, not since the epoch.
    relative: bool,

    /// Whether `-r` means `--reverse`.
    reverse_valid: bool,
    /// `-r`: the order reversed.
    reverse: bool,

    /// Whether `-u` is accepted.
    unique_valid: bool,
    /// `-u`: only the first path of each key.
    unique: bool,

    /// `--key`: the part of a path sorted by.
    key: Option<&'args wstr>,

    /// Whether `-t`, `-d`, `-f` and `-l` are accepted.
    types_valid: bool,
    /// The kinds asked.
    types: Option<Kinds>,

    /// Whether `-p`, `-r`, `-w` and `-x` are accepted.
    perms_valid: bool,
    /// The permissions asked.
    perms: Option<Permissions>,

    /// The subcommand's one operand before its paths (`change-extension`'s
    /// extension).
    operand: Option<&'args wstr>,

    /// Whether `-E` is accepted.
    no_extension_valid: bool,
    /// `-E`: the extension removed from a base name.
    no_extension: bool,

    /// Whether `--all` is accepted.
    all_valid: bool,
    /// `--all`: the status says whether every path passes.
    all: bool,
}

/// Writes `path` as an answer: followed by a newline, or by a NUL under
/// `-Z`; nothing under `-q`.
fn path_out(streams: &mut IoStreams, opts: &Options<'_>, path: impl AsRef<wstr>) {
    let path = path.as_ref();
    if opts.quiet {
        return;
    }
    if opts.null_out {
        let mut output = WString::with_capacity(path.len() + 1);
        output.push_utfstr(path);
        output.push('\0');
        streams.out.append(&output);
    } else {
        streams
            .out
            .append_with_separation(path, SeparationType::Explicitly, true);
    }
}

/// The short options the subcommand `opts` describes accepts.
fn construct_short_opts(opts: &Options) -> WString {
    // All commands accept -z, -Z and -q
    let mut short_opts = WString::from("zZq");
    if opts.perms_valid {
        short_opts += L!("p:");
        short_opts += L!("rwx");
    }

    if opts.types_valid {
        short_opts += L!("t:");
        short_opts += L!("fld");
    }

    if opts.invert_valid {
        short_opts.push('v');
    }
    if opts.relative_valid {
        short_opts.push('R');
    }
    if opts.reverse_valid {
        short_opts.push('r');
    }
    if opts.unique_valid {
        short_opts.push('u');
    }
    if opts.no_extension_valid {
        short_opts.push('E');
    }
    short_opts
}

/// The character `--all` is read as.
const ALL_OPTION: char = '\x02';

/// Note that several long flags share the same short flag. That is okay. The caller is expected
/// to indicate that a max of one of the long flags sharing a short flag is valid.
/// Remember: adjust the completions in share/completions/ when options change
const LONG_OPTIONS: [WOption<'static>; 12] = [
    wopt(L!("quiet"), NoArgument, 'q'),
    wopt(L!("null-in"), NoArgument, 'z'),
    wopt(L!("null-out"), NoArgument, 'Z'),
    wopt(L!("perm"), RequiredArgument, 'p'),
    wopt(L!("type"), RequiredArgument, 't'),
    wopt(L!("invert"), NoArgument, 'v'),
    wopt(L!("relative"), NoArgument, 'R'),
    wopt(L!("reverse"), NoArgument, 'r'),
    wopt(L!("unique"), NoArgument, 'u'),
    wopt(L!("key"), RequiredArgument, NON_OPTION_CHAR),
    wopt(L!("no-extension"), NoArgument, 'E'),
    wopt(L!("all"), NoArgument, ALL_OPTION),
];

/// What reading one option did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Read<'args> {
    /// The option was taken into the options.
    Taken,
    /// The option is none of this subcommand's, or came without the
    /// argument it requires.
    Unknown,
    /// A kind `--type` names that is none of the kinds.
    UnknownKind(&'args wstr),
    /// A permission `--perm` names that is none of the permissions.
    UnknownPermission(&'args wstr),
}

/// Takes the option `option`, with its argument `value`, into `opts`, where
/// the subcommand accepts it.
fn read_option<'args>(
    opts: &mut Options<'args>,
    option: char,
    value: Option<&'args wstr>,
) -> Read<'args> {
    match (option, value) {
        ('q', _) => opts.quiet = true,
        ('z', _) => opts.null_in = true,
        ('Z', _) => opts.null_out = true,
        ('v', _) if opts.invert_valid => opts.invert = true,
        ('t', Some(names)) if opts.types_valid => {
            let kinds = opts.types.get_or_insert_default();
            for name in split_string_tok(names, L!(","), None) {
                if !kinds.ask(name) {
                    return Read::UnknownKind(name);
                }
            }
        }
        ('p', Some(names)) if opts.perms_valid => {
            let permissions = opts.perms.get_or_insert_default();
            for name in split_string_tok(names, L!(","), None) {
                if !permissions.ask(name) {
                    return Read::UnknownPermission(name);
                }
            }
        }
        ('r', _) if opts.reverse_valid => opts.reverse = true,
        ('r', _) if opts.perms_valid => opts.perms.get_or_insert_default().read = true,
        ('w', _) if opts.perms_valid => opts.perms.get_or_insert_default().write = true,
        ('x', _) if opts.perms_valid => opts.perms.get_or_insert_default().execute = true,
        ('f', _) if opts.types_valid => opts.types.get_or_insert_default().file = true,
        ('l', _) if opts.types_valid => opts.types.get_or_insert_default().link = true,
        ('d', _) if opts.types_valid => opts.types.get_or_insert_default().directory = true,
        ('u', _) if opts.unique_valid => opts.unique = true,
        ('R', _) if opts.relative_valid => opts.relative = true,
        ('E', _) if opts.no_extension_valid => opts.no_extension = true,
        (NON_OPTION_CHAR, Some(key)) => opts.key = Some(key),
        (ALL_OPTION, _) if opts.all_valid => opts.all = true,
        _ => return Read::Unknown,
    }
    Read::Taken
}

/// Reads the options of the subcommand `args[0]` into `opts` and leaves
/// `optind` at its first path; where `takes_operand`, the argument after
/// the options is the subcommand's operand. A refusal is said on standard
/// error and answered with its status.
fn parse_opts<'args>(
    opts: &mut Options<'args>,
    optind: &mut usize,
    takes_operand: bool,
    args: &mut [&'args wstr],
    parser: &mut Parser,
    streams: &mut IoStreams,
) -> BuiltinResult {
    let cmd = L!("path");
    let subcmd = args[0];
    let mut args_read = Vec::with_capacity(args.len());
    args_read.extend_from_slice(args);

    let short_opts = construct_short_opts(opts);

    let mut w = WGetopter::new(&short_opts, &LONG_OPTIONS, args);
    while let Some(c) = w.next_opt() {
        let read = match c {
            ':' => {
                builtin_missing_argument(
                    parser,
                    streams,
                    cmd,
                    Some(subcmd),
                    args_read[w.wopt_index - 1],
                    false,
                );
                return Err(STATUS_INVALID_ARGS);
            }
            ';' => {
                error_format!(Error::UNEXP_OPT_ARG, args_read[w.wopt_index - 1])
                    .subcmd(cmd, subcmd)
                    .finish(streams);
                return Err(STATUS_INVALID_ARGS);
            }
            c => read_option(opts, c, w.woptarg),
        };
        match read {
            Read::Taken => {}
            Read::Unknown => {
                error_format!(Error::UNKNOWN_OPT, args_read[w.wopt_index - 1])
                    .subcmd(cmd, subcmd)
                    .full_trailer(parser)
                    .finish(streams);
                return Err(STATUS_INVALID_ARGS);
            }
            Read::UnknownKind(name) => {
                error_format!("Invalid type '%s'", name)
                    .subcmd(cmd, subcmd)
                    .finish(streams);
                return Err(STATUS_INVALID_ARGS);
            }
            Read::UnknownPermission(name) => {
                error_format!("Invalid permission '%s'", name)
                    .subcmd(cmd, subcmd)
                    .finish(streams);
                return Err(STATUS_INVALID_ARGS);
            }
        }
    }

    *optind = w.wopt_index;

    if takes_operand {
        opts.operand = args.get(*optind).copied();
        if opts.operand.is_none() {
            error_text!(Error::MISSING_ARG)
                .subcmd(cmd, subcmd)
                .finish(streams);
            return Err(STATUS_INVALID_ARGS);
        }
        *optind += 1;
    }

    // At this point we should not have optional args and be reading args from stdin.
    if streams.stdin_is_directly_redirected && args.len() > *optind {
        error_text!(Error::TOO_MANY_ARGUMENTS)
            .subcmd(cmd, subcmd)
            .finish(streams);
        return Err(STATUS_INVALID_ARGS);
    }

    Ok(SUCCESS)
}

/// A subcommand that writes `func` of each path: status 0 where any path
/// changed. `custom_opts` says what the subcommand accepts.
fn path_transform(
    parser: &mut Parser,
    streams: &mut IoStreams,
    args: &mut [&wstr],
    func: impl Fn(&wstr) -> WString,
    custom_opts: impl Fn(&mut Options),
) -> BuiltinResult {
    let mut opts = Options::default();
    custom_opts(&mut opts);
    let mut optind = 0;

    parse_opts(&mut opts, &mut optind, false, args, parser, streams)?;

    let mut n_transformed = 0;
    for InputValue { arg, .. } in arguments(args, &mut optind, streams, opts.null_in) {
        // Empty paths make no sense, but e.g. wbasename returns true for them.
        if arg.is_empty() {
            continue;
        }
        let mut transformed = func(&arg);
        if let Some(index) = find_extension(&transformed).filter(|_| opts.no_extension) {
            transformed.truncate(index);
        }
        if transformed != arg {
            n_transformed += 1;
            // Return okay if path wasn't already in this form
            if opts.quiet {
                return Ok(SUCCESS);
            }
        }
        path_out(streams, &opts, transformed);
    }

    if n_transformed > 0 {
        Ok(SUCCESS)
    } else {
        Err(STATUS_CMD_ERROR)
    }
}

/// `path basename`.
fn path_basename(
    parser: &mut Parser,
    streams: &mut IoStreams,
    args: &mut [&wstr],
) -> BuiltinResult {
    path_transform(
        parser,
        streams,
        args,
        |path| wbasename(path).to_owned(),
        |opts| {
            opts.no_extension_valid = true;
        },
    )
}

/// `path dirname`.
fn path_dirname(parser: &mut Parser, streams: &mut IoStreams, args: &mut [&wstr]) -> BuiltinResult {
    path_transform(
        parser,
        streams,
        args,
        |path| wdirname(path).to_owned(),
        |_| {},
    )
}

/// `path` normalised as `path normalize` writes it: `./` before a path
/// that would begin with `-`, so that it is read as no option.
fn normalise_for_output(path: &wstr) -> WString {
    let mut normalised = normalise_path(path, false);
    if normalised.char_at(0) == '-' {
        normalised = "./".chars().chain(normalised.chars()).collect();
    }
    normalised
}

/// `path normalize`.
fn path_normalise(
    parser: &mut Parser,
    streams: &mut IoStreams,
    args: &mut [&wstr],
) -> BuiltinResult {
    path_transform(parser, streams, args, normalise_for_output, |_| {})
}

/// The whole seconds from the epoch to `time`, negative before it, held to
/// the bounds of an `i64`.
fn seconds_since_epoch(time: SystemTime) -> i64 {
    match time.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(since) => i64::try_from(since.as_secs()).unwrap_or(i64::MAX),
        Err(before) => {
            i64::try_from(before.duration().as_secs()).map_or(i64::MIN, |seconds| -seconds)
        }
    }
}

/// `path mtime`.
fn path_mtime(parser: &mut Parser, streams: &mut IoStreams, args: &mut [&wstr]) -> BuiltinResult {
    let mut opts = Options {
        relative_valid: true,
        ..Default::default()
    };
    let mut optind = 0;

    parse_opts(&mut opts, &mut optind, false, args, parser, streams)?;

    let mut n_transformed = 0;

    let now = seconds_since_epoch(SystemTime::now());

    for InputValue { arg, .. } in arguments(args, &mut optind, streams, opts.null_in) {
        if let Ok(id) = file_id_for_path(&arg) {
            if opts.quiet {
                return Ok(SUCCESS);
            }
            n_transformed += 1;
            if opts.relative {
                // The modification time can be later than now, so this can be negative.
                path_out(
                    streams,
                    &opts,
                    now.saturating_sub(id.mod_seconds).to_wstring(),
                );
            } else {
                path_out(streams, &opts, id.mod_seconds.to_wstring());
            }
        }
    }

    if n_transformed > 0 {
        Ok(SUCCESS)
    } else {
        Err(STATUS_CMD_ERROR)
    }
}

/// Where `path`'s extension begins, its `.` included: none where its last
/// component has no `.` but at its start, or is `.` or `..`.
fn find_extension(path: &wstr) -> Option<usize> {
    // The extension belongs to the basename,
    // if there is a "." before the last component it doesn't matter.
    // e.g. ~/.config/fish/conf.d/foo
    // does not have an extension! The ".d" here is not a file extension for "foo".
    // And "~/.config" doesn't have an extension either - the ".config" is the filename.
    let filename = wbasename(path);

    // "." and ".." aren't really *files* and therefore don't have an extension.
    if filename == "." || filename == ".." {
        return None;
    }

    // If we don't have a "." or the "." is the first in the filename,
    // we do not have an extension
    let pos = filename.chars().rposition(|c| c == '.');
    match pos {
        None | Some(0) => None,
        // Convert pos back to what it would be in the original path.
        Some(pos) => Some(pos + path.len() - filename.len()),
    }
}

/// `path extension`.
fn path_extension(
    parser: &mut Parser,
    streams: &mut IoStreams,
    args: &mut [&wstr],
) -> BuiltinResult {
    let mut opts = Options::default();
    let mut optind = 0;

    parse_opts(&mut opts, &mut optind, false, args, parser, streams)?;

    let mut n_transformed = 0;
    for InputValue { arg, .. } in arguments(args, &mut optind, streams, opts.null_in) {
        let Some(pos) = find_extension(&arg) else {
            // If there is no extension the extension is empty.
            // This is unambiguous because we include the ".".
            path_out(streams, &opts, L!(""));
            continue;
        };

        let extension = arg.slice_from(pos);
        if opts.quiet {
            return Ok(SUCCESS);
        }
        path_out(streams, &opts, extension);
        n_transformed += 1;
    }

    if n_transformed > 0 {
        Ok(SUCCESS)
    } else {
        Err(STATUS_CMD_ERROR)
    }
}

/// `path change-extension`.
fn path_change_extension(
    parser: &mut Parser,
    streams: &mut IoStreams,
    args: &mut [&wstr],
) -> BuiltinResult {
    let mut opts = Options::default();
    let mut optind = 0;

    parse_opts(&mut opts, &mut optind, true, args, parser, streams)?;

    let mut n_transformed = 0usize;
    for InputValue { arg, .. } in arguments(args, &mut optind, streams, opts.null_in) {
        let mut changed = arg.into_owned();
        if let Some(pos) = find_extension(&changed) {
            changed.truncate(pos);
        }

        // Only add on the extension "." if we have something.
        // That way specifying an empty extension strips it.
        if let Some(replacement) = opts.operand.filter(|replacement| !replacement.is_empty()) {
            if replacement.char_at(0) != '.' {
                changed.push('.');
            }
            changed.push_utfstr(replacement);
        }
        path_out(streams, &opts, changed);

        n_transformed += 1;
    }

    if n_transformed > 0 {
        Ok(SUCCESS)
    } else {
        Err(STATUS_CMD_ERROR)
    }
}

/// `path` resolved as far as it exists, the rest after it normalised: none
/// where no part of it resolves (an empty path).
fn resolve_existing_part(path: Cow<'_, wstr>, working_directory: &wstr) -> Option<WString> {
    // The path doesn't exist, isn't readable or a symlink loop.
    // We go up until we find something that works.
    let mut next = path;
    // First add $PWD if we're relative
    if !next.is_empty() && next.char_at(0) != '/' {
        next = Cow::Owned(path_apply_working_directory(&next, working_directory));
    }
    let mut next: &wstr = &next;
    let mut rest = wbasename(next).to_owned();
    while !next.is_empty() && next != "/" {
        next = wdirname(next);
        if let Ok(mut real) = wrealpath(next) {
            real.push('/');
            real.push_utfstr(&rest);
            return Some(normalise_path(&real, false));
        }
        rest = (wbasename(next).to_owned() + L!("/")) + rest.as_utfstr();
    }
    None
}

/// `path resolve`.
fn path_resolve(parser: &mut Parser, streams: &mut IoStreams, args: &mut [&wstr]) -> BuiltinResult {
    let mut opts = Options::default();
    let mut optind = 0;

    parse_opts(&mut opts, &mut optind, false, args, parser, streams)?;

    let working_directory = parser.vars().get_pwd_slash();
    let mut n_transformed = 0usize;
    for InputValue { arg, .. } in arguments(args, &mut optind, streams, opts.null_in) {
        let real = match wrealpath(&arg) {
            Ok(real) => real,
            Err(_) => match resolve_existing_part(arg, &working_directory) {
                Some(real) => real,
                None => continue,
            },
        };

        // Normalise the path so "../" components are eliminated even after
        // nonexistent or non-directory components.
        // Otherwise `path resolve foo/../` will be `$PWD/foo/../` if foo is a file.
        let real = normalise_path(&real, false);

        // Return 0 if we found a realpath.
        if opts.quiet {
            return Ok(SUCCESS);
        }
        path_out(streams, &opts, real);
        n_transformed += 1;
    }

    if n_transformed > 0 {
        Ok(SUCCESS)
    } else {
        Err(STATUS_CMD_ERROR)
    }
}

/// `path sort`.
fn path_sort(parser: &mut Parser, streams: &mut IoStreams, args: &mut [&wstr]) -> BuiltinResult {
    let mut opts = Options {
        reverse_valid: true,
        unique_valid: true,
        ..Default::default()
    };
    let mut optind = 0;

    parse_opts(&mut opts, &mut optind, false, args, parser, streams)?;

    let keyfunc: fn(&wstr) -> &wstr = match &opts.key {
        Some(key) if key == "basename" => wbasename,
        Some(key) if key == "dirname" => wdirname,
        Some(key) if key == "path" => {
            // Act as if --key hadn't been given.
            opts.key = None;
            wbasename
        }
        None => wbasename,
        Some(key) => {
            error_format!("Invalid sort key '%s'", key)
                .subcmd(L!("path"), args[0])
                .finish(streams);
            return Err(STATUS_INVALID_ARGS);
        }
    };

    let mut list: Vec<_> = arguments(args, &mut optind, streams, opts.null_in)
        .map(|input_value| input_value.arg)
        .collect();

    let ordered = |order: std::cmp::Ordering| {
        if opts.reverse { order.reverse() } else { order }
    };
    if opts.key.is_some() {
        // sort_by is stable
        list.sort_by(|a, b| ordered(wcsfilecmp_glob(keyfunc(a), keyfunc(b))));

        if opts.unique {
            // we are sorted, dedup will remove all duplicates
            list.dedup_by(|a, b| keyfunc(a) == keyfunc(b));
        }
    } else {
        // Without --key, we just sort by the entire path,
        // so we have no need to transform and such.
        list.sort_by(|a, b| ordered(wcsfilecmp_glob(a, b)));

        if opts.unique {
            // we are sorted, dedup will remove all duplicates
            list.dedup();
        }
    }

    for entry in list {
        path_out(streams, &opts, &entry);
    }

    Ok(SUCCESS)
}

/// Whether `path` is of a kind `kinds` asks: its target's kind, or a link
/// where links are asked; its target's metadata, where it has one, for the
/// checks after.
fn is_kind(kinds: Kinds, path: &wstr) -> Option<Metadata> {
    let link = kinds.link && lwstat(path).as_ref().is_ok_and(Metadata::is_symlink);
    let metadata = wstat(path).ok()?;
    let kind = metadata.file_type();
    let asked = link
        || (kinds.file && kind.is_file())
        || (kinds.directory && kind.is_dir())
        || (kinds.block && kind.is_block_device())
        || (kinds.character && kind.is_char_device())
        || (kinds.fifo && kind.is_fifo())
        || (kinds.socket && kind.is_socket());
    asked.then_some(metadata)
}

/// Whether `path` has every permission `permissions` asks, for the
/// effective user `uid` and group `gid`; `metadata` is its target's, where
/// the kind's check read it already.
fn has_permissions(
    permissions: Permissions,
    path: &wstr,
    metadata: Option<Metadata>,
    uid: Option<Uid>,
    gid: Option<Gid>,
) -> bool {
    let mut amode = AccessFlags::empty();
    if permissions.read {
        amode.insert(AccessFlags::R_OK);
    }
    if permissions.write {
        amode.insert(AccessFlags::W_OK);
    }
    if permissions.execute {
        amode.insert(AccessFlags::X_OK);
    }
    // Skip this if we don't have a mode to check - the stat can do existence too.
    // It's tempting to check metadata here if we have it,
    // e.g. see if any read-bit is set for READ.
    // That won't work for root.
    if !amode.is_empty() && waccess(path, amode).is_err() {
        return false;
    }
    if !permissions.needs_metadata() {
        return true;
    }
    let Some(metadata) = metadata.or_else(|| wstat(path).ok()) else {
        return false;
    };
    let mode = metadata.mode();
    !((permissions.set_user && mode & S_ISUID == 0)
        || (permissions.set_group && mode & S_ISGID == 0)
        || (permissions.user && uid.map(Uid::as_raw) != Some(metadata.uid()))
        || (permissions.group && gid.map(Gid::as_raw) != Some(metadata.gid())))
}

/// Whether `path` passes the kinds and permissions `opts` asks.
fn filter_path(opts: &Options, path: &wstr, uid: Option<Uid>, gid: Option<Gid>) -> bool {
    // We keep the metadata around for other checks if we have it.
    let mut metadata = None;
    if let Some(kinds) = opts.types {
        let Some(read) = is_kind(kinds, path) else {
            return false;
        };
        metadata = Some(read);
    }
    opts.perms
        .is_none_or(|permissions| has_permissions(permissions, path, metadata, uid, gid))
}

/// `path filter`, and `path is` where `is_is`.
fn path_filter_maybe_is(
    parser: &mut Parser,
    streams: &mut IoStreams,
    args: &mut [&wstr],
    is_is: bool,
) -> BuiltinResult {
    let mut opts = Options {
        types_valid: true,
        perms_valid: true,
        invert_valid: true,
        all_valid: true,
        ..Default::default()
    };
    let mut optind = 0;

    parse_opts(&mut opts, &mut optind, false, args, parser, streams)?;

    // If we have been invoked as "path is", which is "path filter -q".
    if is_is {
        opts.quiet = true;
    }

    let mut n_transformed = 0;
    let unfiltered = opts.perms.is_none() && opts.types.is_none();

    // If we're looking for the owner/group, get our euid/egid here once.
    let asked = opts.perms.unwrap_or_default();
    let uid = asked.user.then(geteuid);
    let gid = asked.group.then(getegid);

    // Collect arguments into a Vec so we can use .len()
    let arguments_vec: Vec<_> = arguments(args, &mut optind, streams, opts.null_in).collect();

    for InputValue { arg, .. } in arguments_vec.iter().filter(|&InputValue { arg, .. }| {
        unfiltered || (filter_path(&opts, arg, uid, gid) != opts.invert)
    }) {
        // If we don't have filters, check if it exists.
        if unfiltered && waccess(arg, AccessFlags::F_OK).is_ok() == opts.invert {
            // For --all, fail early if any path does not match the filter.
            if opts.all {
                return Err(STATUS_CMD_ERROR);
            }
            continue;
        }

        n_transformed += 1;

        if opts.all {
            // For --all, do not output paths, just check all must match.
            continue;
        }
        // We *know* this is a filename,
        // and so if it starts with a `-` we *know* it is relative
        // to $PWD. So we can add `./`.
        if arg.starts_with('-') {
            let out = WString::from("./") + arg.as_ref();
            path_out(streams, &opts, out);
        } else {
            path_out(streams, &opts, arg);
        }
        if opts.quiet {
            return Ok(SUCCESS);
        }
    }

    if opts.all && n_transformed != arguments_vec.len() {
        // We have a filter and some paths didn't match.
        return Err(STATUS_CMD_ERROR);
    }
    if n_transformed > 0 {
        Ok(SUCCESS)
    } else {
        Err(STATUS_CMD_ERROR)
    }
}

/// `path filter`.
fn path_filter(parser: &mut Parser, streams: &mut IoStreams, args: &mut [&wstr]) -> BuiltinResult {
    path_filter_maybe_is(parser, streams, args, false)
}

/// `path is`.
fn path_is(parser: &mut Parser, streams: &mut IoStreams, args: &mut [&wstr]) -> BuiltinResult {
    path_filter_maybe_is(parser, streams, args, true)
}

/// The `path` builtin, for handling paths: `args[1]` names the subcommand,
/// the rest are its options and paths.
///
/// # Errors
///
/// The status of a refusal -- a missing or unknown subcommand, an option
/// the subcommand does not take -- said on standard error, or 1 where no
/// path passed or changed as the subcommand's documentation says.
pub fn path(parser: &mut Parser, streams: &mut IoStreams, args: &mut [&wstr]) -> BuiltinResult {
    let Some(&cmd) = args.first() else {
        return Err(STATUS_INVALID_ARGS);
    };
    let count = args.len();
    if count <= 1 {
        error_text!(Error::MISSING_SUBCMD)
            .cmd(cmd)
            .full_trailer(parser)
            .finish(streams);
        return Err(STATUS_INVALID_ARGS);
    }

    if args[1] == "-h" || args[1] == "--help" {
        builtin_print_help(parser, streams, cmd);
        return Ok(SUCCESS);
    }

    let subcmd_name = args[1];

    let subcmd: BuiltinCmd = match subcmd_name.to_string().as_str() {
        "basename" => path_basename,
        "change-extension" => path_change_extension,
        "dirname" => path_dirname,
        "extension" => path_extension,
        "filter" => path_filter,
        "is" => path_is,
        "mtime" => path_mtime,
        "normalize" => path_normalise,
        "resolve" => path_resolve,
        "sort" => path_sort,
        _ => {
            error_text!(Error::INVALID_SUBCMD)
                .subcmd(cmd, subcmd_name)
                .full_trailer(parser)
                .finish(streams);
            return Err(STATUS_INVALID_ARGS);
        }
    };

    if count >= 3 && (args[2] == "-h" || args[2] == "--help") {
        // Unlike string, we don't have separate docs (yet)
        builtin_print_help(parser, streams, cmd);
        return Ok(SUCCESS);
    }
    let args = &mut args[1..];
    subcmd(parser, streams, args)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{PermissionsExt as _, symlink};
    use std::os::unix::net::UnixListener;
    use std::time::{Duration, SystemTime};

    use atomos_syscall::fs::{CurrentDirectory, FileType, Mode, mknodat};
    use atomos_syscall::process::{getegid, geteuid};
    use rand::rngs::SmallRng;
    use rand::{Rng as _, RngExt as _};

    use super::{find_extension, normalise_for_output, path, seconds_since_epoch};
    use crate::builtins::shared::tests::{Answer, run, script};
    use crate::builtins::{STATUS_CMD_ERROR, STATUS_INVALID_ARGS};
    use crate::prelude::*;
    use crate::tests::prelude::*;

    /// `path` run with `arguments`, its name before them.
    fn path_run(arguments: &[&str]) -> Answer {
        let mut argv = vec!["path"];
        argv.extend_from_slice(arguments);
        run(path, &argv)
    }

    /// The first line `answer` wrote to standard error.
    fn first_error_line(answer: &Answer) -> &str {
        answer.error.lines().next().unwrap_or_default()
    }

    /// A directory of the test's own, and the text of the place `name` in it.
    struct Place {
        /// The directory, removed when the test ends.
        directory: atomos_aosh_tempfile::TempDir,
    }

    /// The working directory every test starts in and a test that moves
    /// goes back to (`test_init`'s): a fixed place, since `$PWD` may name
    /// a directory another test has since removed.
    fn test_directory() -> String {
        std::path::Path::new(crate::common::BUILD_DIR)
            .join("fish-test")
            .display()
            .to_string()
    }

    impl Place {
        fn new() -> Self {
            Self {
                directory: atomos_aosh_tempfile::new_dir().expect("a test's directory is made"),
            }
        }

        fn of(&self, name: &str) -> String {
            self.directory.path().join(name).display().to_string()
        }

        fn file(&self, name: &str, mode: u32) -> String {
            let place = self.of(name);
            fs::write(&place, "contents").expect("a file is written");
            fs::set_permissions(&place, fs::Permissions::from_mode(mode))
                .expect("a file's mode is set");
            place
        }

        fn real(&self) -> String {
            fs::canonicalize(self.directory.path())
                .expect("the test's directory resolves")
                .display()
                .to_string()
        }
    }

    /// The lines `paths` written one each.
    fn lines(paths: &[&str]) -> String {
        paths.iter().fold(String::new(), |mut text, path| {
            text.push_str(path);
            text.push('\n');
            text
        })
    }

    /// Verifies: REQ-SHELL-150. Technique: partition. Oracle: specification.
    /// The expected values are `doc_src/cmds/path.rst`'s "basename" examples.
    #[test]
    fn basename_writes_the_last_component_of_each_path() {
        let answer = path_run(&["basename", "./foo.mp4", "../banana", "/usr/bin/"]);
        assert_eq!(answer.output, lines(&["foo.mp4", "banana", "bin"]));
        assert_eq!(answer.status, 0);
        let empty_skipped = path_run(&["basename", "", "a/b"]);
        assert_eq!(empty_skipped.output, lines(&["b"]));
        let only_slashes = path_run(&["basename", "/"]);
        assert_eq!(
            (only_slashes.output.as_str(), only_slashes.status),
            ("/\n", STATUS_CMD_ERROR)
        );
    }

    /// Verifies: REQ-SHELL-150. Technique: partition. Oracle: specification.
    /// The expected values are `doc_src/cmds/path.rst`'s: -E removes the last extension.
    #[test]
    fn basename_without_extension_removes_only_the_last_extension() {
        let answer = path_run(&[
            "basename",
            "-E",
            "foo.txt",
            "/usr/local/foo.bar",
            "/foo.tar.gz",
            ".config",
        ]);
        assert_eq!(answer.output, lines(&["foo", "foo", "foo.tar", ".config"]));
        assert_eq!(answer.status, 0);
    }

    /// Verifies: REQ-SHELL-165. Technique: partition. Oracle: specification.
    /// The expected values are `doc_src/cmds/path.rst`'s "dirname" examples.
    #[test]
    fn dirname_writes_the_part_before_the_last_component() {
        let answer = path_run(&["dirname", "./foo.mp4", "../banana", "/usr/bin/"]);
        assert_eq!(answer.output, lines(&[".", "..", "/usr"]));
        assert_eq!(answer.status, 0);
    }

    /// Verifies: REQ-SHELL-166. Technique: partition, boundary. Oracle: specification.
    /// The expected values are `doc_src/cmds/path.rst`'s "extension" section.
    #[test]
    fn extension_writes_the_last_extension_or_an_empty_line() {
        let found = path_run(&[
            "extension",
            "./foo.mp4",
            "/foo.txt",
            "~/.config.d",
            "~/.config.",
        ]);
        assert_eq!(found.output, lines(&[".mp4", ".txt", ".d", "."]));
        assert_eq!(found.status, 0);
        for none in [
            "/",
            "/.",
            "/.foo",
            "/foo",
            "/foo.txt/bar",
            ".",
            "..",
            "../banana",
            "~/.config",
        ] {
            let answer = path_run(&["extension", none]);
            assert_eq!(
                (answer.output.as_str(), answer.status),
                ("\n", STATUS_CMD_ERROR),
                "{none}"
            );
        }
        let quiet = path_run(&["extension", "-q", "/foo", "/foo.txt"]);
        assert_eq!((quiet.output.as_str(), quiet.status), ("", 0));
        let quiet_none = path_run(&["extension", "-q", "/foo"]);
        assert_eq!(
            (quiet_none.output.as_str(), quiet_none.status),
            ("", STATUS_CMD_ERROR)
        );
    }

    /// Verifies: REQ-SHELL-166. Technique: boundary. Oracle: specification.
    /// The positions are `doc_src/cmds/path.rst`'s: the extension starts at the last "." of the last component.
    #[test]
    fn an_extension_begins_at_the_last_dot_of_the_last_component() {
        let cases = [
            (L!("foo.wmv"), Some(3)),
            (L!("verylongfilename.wmv"), Some("verylongfilename".len())),
            (L!("foo"), None),
            (L!(".foo"), None),
            (L!("./foo.wmv"), Some(5)),
        ];
        for (path, position) in cases {
            assert_eq!(find_extension(path), position, "{path}");
        }
    }

    /// Verifies: REQ-SHELL-167. Technique: partition. Oracle: specification.
    /// The expected values are `doc_src/cmds/path.rst`'s "change-extension" examples.
    #[test]
    fn change_extension_replaces_or_removes_the_extension() {
        let replaced = path_run(&["change-extension", "mp4", "./foo.wmv", "bar"]);
        assert_eq!(replaced.output, lines(&["./foo.mp4", "bar.mp4"]));
        let dotted = path_run(&["change-extension", ".mp4", "./foo.wmv"]);
        assert_eq!(dotted.output, lines(&["./foo.mp4"]));
        let removed = path_run(&[
            "change-extension",
            "",
            "../banana",
            "~/.config",
            "~/.config.d",
            "~/.config.",
        ]);
        assert_eq!(
            removed.output,
            lines(&["../banana", "~/.config", "~/.config", "~/.config"])
        );
        assert_eq!(removed.status, 0);
        let nothing = path_run(&["change-extension", "mp4"]);
        assert_eq!(
            (nothing.output.as_str(), nothing.status),
            ("", STATUS_CMD_ERROR)
        );
    }

    /// Verifies: REQ-SHELL-167. Technique: partition. Oracle: specification.
    /// `doc_src/cmds/path.rst`: the extension is change-extension's required argument.
    #[test]
    fn change_extension_without_its_extension_is_refused() {
        let answer = path_run(&["change-extension"]);
        assert_eq!(
            first_error_line(&answer),
            "path change-extension: missing argument"
        );
        assert_eq!(answer.status, STATUS_INVALID_ARGS);
    }

    /// Verifies: REQ-SHELL-166, REQ-SHELL-167. Technique: property. Oracle: relation.
    /// `doc_src/cmds/path.rst`: change-extension '' and extension of a path reconstruct it.
    #[test]
    fn the_stripped_path_and_its_extension_reconstruct_the_path() {
        property(
            "the_stripped_path_and_its_extension_reconstruct_the_path",
            draw_path,
            |drawn| {
                let stripped = path_run(&["change-extension", "--", "", drawn]);
                let extension = path_run(&["extension", "--", drawn]);
                let whole = format!(
                    "{}{}",
                    stripped.output.trim_end_matches('\n'),
                    extension.output.trim_end_matches('\n')
                );
                (whole == *drawn)
                    .then_some(())
                    .ok_or(format!("reassembled as {whole:?}"))
            },
        );
    }

    /// A path of up to five components drawn from names with and without
    /// dots, `.`, `..` and empty ones, absolute or relative.
    fn draw_path(random: &mut SmallRng) -> String {
        const PARTS: [&str; 8] = ["a", "b.c", ".d", "e.", "..", ".", "", "-f.g"];
        let count = random.random_range(1..=5);
        let parts: Vec<&str> = (0..count)
            .map(|_| PARTS[random.random_range(0..PARTS.len())])
            .collect();
        let joined = parts.join("/");
        let path = if random.next_u32() % 2 == 0 {
            format!("/{joined}")
        } else {
            joined
        };
        if path.is_empty() {
            "a".to_owned()
        } else {
            path
        }
    }

    /// Verifies: REQ-SHELL-168. Technique: partition. Oracle: specification.
    /// The expected values are `doc_src/cmds/path.rst`'s "normalize" examples and `tests/checks/path.fish`'s.
    #[test]
    fn normalising_squashes_slashes_and_collapses_dot_components() {
        let answer = path_run(&[
            "normalize",
            "/usr/bin//../../etc/fish",
            "/bin//bash",
            "./my/subdirs/../sub2",
        ]);
        assert_eq!(answer.output, lines(&["/etc/fish", "/bin/bash", "my/sub2"]));
        assert_eq!(answer.status, 0);
        let dashed = path_run(&["normalize", "--", "-/foo", "-foo/foo", "../-foo"]);
        assert_eq!(dashed.output, lines(&["./-/foo", "./-foo/foo", "../-foo"]));
        let canonical = path_run(&["normalize", "-q", "a/b"]);
        assert_eq!(
            (canonical.output.as_str(), canonical.status),
            ("", STATUS_CMD_ERROR)
        );
        let quiet = path_run(&["normalize", "-q", "a//b"]);
        assert_eq!((quiet.output.as_str(), quiet.status), ("", 0));
    }

    /// Verifies: REQ-SHELL-168. Technique: property. Oracle: invariant.
    /// `doc_src/cmds/path.rst`: a normalised path is in canonical form, so normalising it again changes nothing.
    #[test]
    fn normalising_a_normalised_path_changes_nothing() {
        property(
            "normalising_a_normalised_path_changes_nothing",
            draw_path,
            |drawn| {
                let once = normalise_for_output(&WString::from_str(drawn));
                let twice = normalise_for_output(&once);
                (once == twice)
                    .then_some(())
                    .ok_or(format!("{once} became {twice}"))
            },
        );
    }

    /// Verifies: REQ-SHELL-150, REQ-SHELL-165. Technique: property. Oracle: relation.
    /// `doc_src/cmds/path.rst`: the dirname is the part that is not the basename.
    #[test]
    fn the_dirname_and_the_basename_reassemble_a_normalised_path() {
        property(
            "the_dirname_and_the_basename_reassemble_a_normalised_path",
            draw_path,
            |drawn| {
                let normalised = normalise_for_output(&WString::from_str(drawn)).to_string();
                if matches!(normalised.as_str(), "/" | "." | "") {
                    return Ok(());
                }
                let directory = path_run(&["dirname", "--", &normalised])
                    .output
                    .trim_end_matches('\n')
                    .to_owned();
                let base = path_run(&["basename", "--", &normalised])
                    .output
                    .trim_end_matches('\n')
                    .to_owned();
                let whole = match directory.as_str() {
                    "/" => format!("/{base}"),
                    "." if !normalised.starts_with("./") => base,
                    _ => format!("{directory}/{base}"),
                };
                (whole == normalised)
                    .then_some(())
                    .ok_or(format!("{normalised} reassembled as {whole}"))
            },
        );
    }

    /// Verifies: REQ-SHELL-169. Technique: partition. Oracle: specification.
    /// `doc_src/cmds/path.rst`'s "resolve": links resolved, ".." cancels even files, the nonexistent rest normalised.
    #[test]
    fn resolve_follows_links_and_normalises_what_does_not_exist() {
        let place = Place::new();
        place.file("target", 0o600);
        symlink(place.of("target"), place.of("link")).expect("a link is made");
        let real = place.real();
        let linked = path_run(&["resolve", &format!("{}//link", place.of(""))]);
        assert_eq!(linked.output, lines(&[&format!("{real}/target")]));
        assert_eq!(linked.status, 0);
        let cancelled = path_run(&["resolve", &format!("{}/link/../", place.of(""))]);
        assert_eq!(cancelled.output, lines(&[&real]));
        let missing = path_run(&["resolve", &format!("{}/none//deeper/../pie", place.of(""))]);
        assert_eq!(missing.output, lines(&[&format!("{real}/none/pie")]));
        let absent_root = path_run(&["resolve", "/banana//terracota/terracota/booooo/../pie"]);
        assert_eq!(
            absent_root.output,
            lines(&["/banana/terracota/terracota/pie"])
        );
    }

    /// Verifies: REQ-SHELL-169. Technique: partition. Oracle: specification.
    /// `doc_src/cmds/path.rst`: a relative path is resolved from the working directory; an empty one resolves to nothing.
    #[test]
    fn resolve_makes_a_relative_path_absolute_and_skips_an_empty_one() {
        let place = Place::new();
        let answer = script(
            &format!(
                "cd {}; path resolve foo/bar; cd {}",
                place.of(""),
                test_directory()
            ),
            None,
        );
        assert_eq!(
            answer.output,
            lines(&[&format!("{}/foo/bar", place.real())]),
            "{}",
            answer.error
        );
        let empty = path_run(&["resolve", ""]);
        assert_eq!(
            (empty.output.as_str(), empty.status),
            ("", STATUS_CMD_ERROR)
        );
        let quiet = path_run(&["resolve", "-q", "/"]);
        assert_eq!((quiet.output.as_str(), quiet.status), ("", 0));
    }

    /// Verifies: REQ-SHELL-170. Technique: partition, boundary. Oracle: specification.
    /// `doc_src/cmds/path.rst`'s "mtime": seconds since the epoch, or since the start of the command under -R.
    #[test]
    fn mtime_writes_seconds_since_the_epoch_or_since_now() {
        let place = Place::new();
        let file = place.file("old", 0o600);
        let day = SystemTime::UNIX_EPOCH + Duration::from_hours(24);
        fs::File::options()
            .write(true)
            .open(&file)
            .expect("the file opens")
            .set_modified(day)
            .expect("its time is set");
        let absolute = path_run(&["mtime", &file]);
        assert_eq!((absolute.output.as_str(), absolute.status), ("86400\n", 0));
        let before = seconds_since_epoch(SystemTime::now());
        let relative = path_run(&["mtime", "-R", &file]);
        let after = seconds_since_epoch(SystemTime::now());
        let seconds: i64 = relative
            .output
            .trim_end()
            .parse()
            .expect("a number of seconds");
        assert!(
            (before - 86_400..=after - 86_400).contains(&seconds),
            "{seconds}"
        );
        let future = place.file("future", 0o600);
        let later = SystemTime::now() + Duration::from_secs(1_000_000);
        fs::File::options()
            .write(true)
            .open(&future)
            .expect("the file opens")
            .set_modified(later)
            .expect("its time is set");
        let ahead: i64 = path_run(&["mtime", "-R", &future])
            .output
            .trim_end()
            .parse()
            .expect("a number of seconds");
        assert!(ahead < -999_000, "{ahead}");
        let missing = path_run(&["mtime", &place.of("none")]);
        assert_eq!(
            (missing.output.as_str(), missing.status),
            ("", STATUS_CMD_ERROR)
        );
        let quiet = path_run(&["mtime", "-q", &file]);
        assert_eq!((quiet.output.as_str(), quiet.status), ("", 0));
    }

    /// Verifies: REQ-SHELL-170. Technique: boundary. Oracle: specification.
    /// `doc_src/cmds/path.rst`: seconds since the beginning of 1970, so a time before it is negative.
    #[test]
    fn seconds_since_the_epoch_are_negative_before_it() {
        assert_eq!(
            seconds_since_epoch(SystemTime::UNIX_EPOCH + Duration::from_secs(7)),
            7
        );
        assert_eq!(seconds_since_epoch(SystemTime::UNIX_EPOCH), 0);
        assert_eq!(
            seconds_since_epoch(SystemTime::UNIX_EPOCH - Duration::from_secs(5)),
            -5
        );
    }

    /// Verifies: REQ-SHELL-171. Technique: partition. Oracle: specification.
    /// `doc_src/cmds/path.rst`'s "filter": -t (and -d, -f, -l) passes a path of any kind asked; links count as their target.
    #[test]
    fn filter_by_kind_passes_paths_of_any_kind_asked() {
        let place = Place::new();
        let file = place.file("file", 0o600);
        let directory = place.of("directory");
        fs::create_dir(&directory).expect("a directory is made");
        let link = place.of("link");
        symlink(&file, &link).expect("a link is made");
        let dangling = place.of("dangling");
        symlink(place.of("none"), &dangling).expect("a link is made");
        let fifo = place.of("fifo");
        mknodat(
            CurrentDirectory,
            fifo.as_str(),
            FileType::Fifo,
            Mode::RUSR | Mode::WUSR,
            0,
        )
        .expect("a named pipe is made");
        let socket = place.of("socket");
        let _listener = UnixListener::bind(&socket).expect("a socket is made");
        let all = [
            file.as_str(),
            directory.as_str(),
            link.as_str(),
            dangling.as_str(),
            fifo.as_str(),
            socket.as_str(),
            "/dev/null",
        ];
        let filtered = |options: &[&str]| {
            let mut argv = vec!["filter"];
            argv.extend_from_slice(options);
            argv.extend_from_slice(&all);
            path_run(&argv)
        };
        assert_eq!(filtered(&["--type", "file"]).output, lines(&[&file, &link]));
        assert_eq!(filtered(&["-f"]).output, lines(&[&file, &link]));
        assert_eq!(filtered(&["-d"]).output, lines(&[&directory]));
        assert_eq!(
            filtered(&["-t", "dir,file"]).output,
            lines(&[&file, &directory, &link])
        );
        assert_eq!(filtered(&["-l"]).output, lines(&[&link]));
        assert_eq!(filtered(&["--type", "link"]).output, lines(&[&link]));
        assert_eq!(filtered(&["-t", "fifo"]).output, lines(&[&fifo]));
        assert_eq!(filtered(&["-t", "socket"]).output, lines(&[&socket]));
        assert_eq!(filtered(&["-t", "char"]).output, lines(&["/dev/null"]));
        let block = filtered(&["-t", "block"]);
        assert_eq!(
            (block.output.as_str(), block.status),
            ("", STATUS_CMD_ERROR)
        );
        let refused = path_run(&["filter", "-t", "invalid_type"]);
        assert_eq!(
            first_error_line(&refused),
            "path filter: Invalid type 'invalid_type'"
        );
        assert_eq!(refused.status, STATUS_INVALID_ARGS);
    }

    /// Verifies: REQ-SHELL-172. Technique: decision-table. Oracle: specification.
    /// `doc_src/cmds/path.rst`'s "filter": -p (and -r, -w, -x) passes a path with all permissions asked.
    #[test]
    fn filter_by_permission_passes_paths_with_all_permissions_asked() {
        let place = Place::new();
        let read = place.file("read", 0o400);
        let write = place.file("write", 0o200);
        let execute = place.file("exec", 0o100);
        let write_execute = place.file("writeexec", 0o300);
        let every = place.file("all", 0o700);
        let none = place.file("none", 0o000);
        let all = [
            read.as_str(),
            write.as_str(),
            execute.as_str(),
            write_execute.as_str(),
            every.as_str(),
            none.as_str(),
        ];
        let filtered = |options: &[&str]| {
            let mut argv = vec!["filter"];
            argv.extend_from_slice(options);
            argv.extend_from_slice(&all);
            path_run(&argv).output
        };
        assert_eq!(filtered(&["--perm", "read"]), lines(&[&read, &every]));
        assert_eq!(filtered(&["-r"]), lines(&[&read, &every]));
        assert_eq!(filtered(&["-w"]), lines(&[&write, &write_execute, &every]));
        assert_eq!(
            filtered(&["-x"]),
            lines(&[&execute, &write_execute, &every])
        );
        assert_eq!(
            filtered(&["--perm", "write,exec"]),
            lines(&[&write_execute, &every])
        );
        assert_eq!(filtered(&["-p", "read,write,exec"]), lines(&[&every]));
        let refused = path_run(&["filter", "-p", "999"]);
        assert_eq!(
            first_error_line(&refused),
            "path filter: Invalid permission '999'"
        );
        assert_eq!(refused.status, STATUS_INVALID_ARGS);
    }

    /// Verifies: REQ-SHELL-172. Technique: decision-table. Oracle: specification.
    /// `doc_src/cmds/path.rst`'s "filter": suid, sgid, user (the path's owner) and group (the path's group).
    #[test]
    fn filter_by_owner_and_set_id_bits_reads_the_path_s_metadata() {
        let place = Place::new();
        let set_user = place.file("setuid", 0o4700);
        let set_group = place.file("setgid", 0o2700);
        let plain = place.file("plain", 0o700);
        let missing = place.of("none");
        let all = [
            set_user.as_str(),
            set_group.as_str(),
            plain.as_str(),
            missing.as_str(),
        ];
        let filtered = |options: &[&str]| {
            let mut argv = vec!["filter"];
            argv.extend_from_slice(options);
            argv.extend_from_slice(&all);
            path_run(&argv).output
        };
        assert_eq!(filtered(&["-p", "suid"]), lines(&[&set_user]));
        assert_eq!(filtered(&["-p", "sgid"]), lines(&[&set_group]));
        assert_eq!(filtered(&["-f", "-p", "suid"]), lines(&[&set_user]));
        assert_eq!(
            filtered(&["-p", "user,group"]),
            lines(&[&set_user, &set_group, &plain])
        );
        let foreign = path_run(&["filter", "-p", "user", "/"]);
        let ours = geteuid().is_root();
        assert_eq!(foreign.output.is_empty(), !ours, "/ is root's");
        let foreign_group = path_run(&["filter", "-p", "group", "/"]);
        let root_group = getegid().as_raw() == 0;
        assert_eq!(
            foreign_group.output.is_empty(),
            !root_group,
            "/ is root's group's"
        );
    }

    /// Verifies: REQ-SHELL-173. Technique: decision-table. Oracle: specification.
    /// The expected values are `doc_src/cmds/path.rst`'s "filter" and "is" sections and `tests/checks/path.fish`'s.
    #[test]
    fn filter_passes_existing_paths_and_inverts_and_asks_all_as_told() {
        let place = Place::new();
        let directory = place.real();
        let file = place.file("file", 0o600);
        let missing = place.of("argagagji");
        let other = place.of("argagagji2");
        let filtered = |options: &[&str]| {
            let mut argv = vec!["filter"];
            argv.extend_from_slice(options);
            path_run(&argv)
        };
        assert_eq!(
            filtered(&[&directory, &missing]).output,
            lines(&[&directory])
        );
        assert_eq!(
            filtered(&["--invert", &directory, &missing]).output,
            lines(&[&missing])
        );
        assert_eq!(
            filtered(&["-vf", &directory, &missing]).output,
            lines(&[&directory, &missing])
        );
        assert_eq!(filtered(&["--all", &directory, &file]).status, 0);
        assert_eq!(filtered(&["--all", &directory, &file]).output, "");
        assert_eq!(
            filtered(&["--all", &directory, &missing]).status,
            STATUS_CMD_ERROR
        );
        assert_eq!(
            filtered(&["--all", "--invert", &directory, &file]).status,
            STATUS_CMD_ERROR
        );
        assert_eq!(filtered(&["--all", "--invert", &missing, &other]).status, 0);
        assert_eq!(
            filtered(&["--all", "-f", &directory, &file]).status,
            STATUS_CMD_ERROR
        );
        assert_eq!(filtered(&["--all", "-f", &file]).status, 0);
        assert_eq!(filtered(&[&missing]).status, STATUS_CMD_ERROR);
        let quiet = filtered(&["-q", &directory, &file]);
        assert_eq!((quiet.output.as_str(), quiet.status), ("", 0));
        let is = path_run(&["is", &directory, &missing]);
        assert_eq!((is.output.as_str(), is.status), ("", 0));
        let is_not = path_run(&["is", &missing]);
        assert_eq!(
            (is_not.output.as_str(), is_not.status),
            ("", STATUS_CMD_ERROR)
        );
    }

    /// Verifies: REQ-SHELL-173. Technique: partition. Oracle: specification.
    /// `doc_src/cmds/path.rst`: a path starting with "-" is written with "./" before it.
    #[test]
    fn filter_writes_a_dash_path_with_dot_slash_before_it() {
        let place = Place::new();
        place.file("-foo", 0o600);
        let answer = script(
            &format!(
                "cd {}; path filter -f -- -foo; cd {}",
                place.of(""),
                test_directory()
            ),
            None,
        );
        assert_eq!(answer.output, lines(&["./-foo"]));
    }

    /// Verifies: REQ-SHELL-174. Technique: partition. Oracle: specification.
    /// The expected values are `doc_src/cmds/path.rst`'s "sort" examples and `tests/checks/path.fish`'s.
    #[test]
    fn sort_orders_as_globs_do_by_the_key_asked() {
        assert_eq!(
            path_run(&["sort", "10-foo", "2-bar"]).output,
            lines(&["2-bar", "10-foo"])
        );
        assert_eq!(
            path_run(&["sort", "--reverse", "10-foo", "2-bar"]).output,
            lines(&["10-foo", "2-bar"])
        );
        let names = [
            "def/456", "def/123", "def/789", "def/abc", "def/def", "def/0", "abc/456", "abc/123",
            "abc/789", "abc/abc", "abc/def", "abc/0",
        ];
        let mut by_base = vec!["sort", "--key=basename"];
        by_base.extend_from_slice(&names);
        let based = path_run(&by_base).output;
        let mut by_directory = vec!["sort", "--key=dirname", "-r"];
        by_directory.extend(based.lines());
        assert_eq!(
            path_run(&by_directory).output,
            lines(&[
                "def/0", "def/123", "def/456", "def/789", "def/abc", "def/def", "abc/0", "abc/123",
                "abc/456", "abc/789", "abc/abc", "abc/def"
            ])
        );
        let unique = path_run(&[
            "sort",
            "--unique",
            "--key=basename",
            "def/456",
            "def/123",
            "abc/456",
            "abc/123",
            "def/abc",
            "abc/foo",
        ]);
        assert_eq!(
            unique.output,
            lines(&["def/123", "def/456", "def/abc", "abc/foo"])
        );
        let whole = path_run(&["sort", "-u", "--key=path", "b/a", "a/b", "b/a"]);
        assert_eq!(whole.output, lines(&["a/b", "b/a"]));
        assert_eq!(
            path_run(&["sort", "-u", "b", "a", "b"]).output,
            lines(&["a", "b"])
        );
        assert_eq!(path_run(&["sort"]).status, 0);
        let refused = path_run(&["sort", "--key=invalid-key"]);
        assert_eq!(
            first_error_line(&refused),
            "path sort: Invalid sort key 'invalid-key'"
        );
        assert_eq!(refused.status, STATUS_INVALID_ARGS);
    }

    /// Verifies: REQ-SHELL-175. Technique: partition. Oracle: specification.
    /// `doc_src/cmds/path.rst`: paths are read from standard input one a line, or split by NUL.
    #[test]
    fn paths_come_from_standard_input_by_line_or_by_nul() {
        let place = Place::new();
        let by_line = place.of("lines");
        fs::write(&by_line, "a/b\nc/d\n").expect("the input is written");
        let by_nul = place.of("nuls");
        fs::write(&by_nul, "a/b\nx\0c/d\0").expect("the input is written");
        let answer = script(&format!("path basename < {by_line}"), None);
        assert_eq!(answer.output, lines(&["b", "d"]));
        let inferred = script(&format!("path dirname < {by_nul}"), None);
        assert_eq!(inferred.output, lines(&["a", "c"]));
        let asked = script(&format!("path basename -z < {by_nul}"), None);
        assert_eq!(asked.output, lines(&["b\nx", "d"]));
        let both = script(&format!("path basename other.file < {by_line}"), None);
        assert_eq!(first_error_line(&both), "path basename: too many arguments");
        assert_eq!(both.status, STATUS_INVALID_ARGS);
    }

    /// Verifies: REQ-SHELL-175. Technique: partition. Oracle: specification.
    /// `doc_src/cmds/path.rst`: -Z writes each path followed by a NUL.
    #[test]
    fn null_out_ends_each_path_with_a_nul() {
        let answer = path_run(&["basename", "--null-out", "bar", "baz"]);
        assert_eq!(answer.output, "bar\0baz\0");
        assert_eq!(path_run(&["basename", "-Z", "a/b"]).output, "b\0");
    }

    /// Verifies: REQ-SHELL-175. Technique: syntax. Oracle: specification.
    /// The messages are `tests/checks/path.fish`'s; `doc_src/cmds/path.rst`'s synopsis names the options each subcommand takes.
    #[test]
    fn options_a_subcommand_does_not_take_are_refused() {
        let quiet = path_run(&["basename", "--quiet=foo"]);
        assert_eq!(
            first_error_line(&quiet),
            "path basename: --quiet=foo: option does not take an argument"
        );
        assert_eq!(quiet.status, STATUS_INVALID_ARGS);
        for (subcommand, option) in [
            ("basename", "--unknown-option"),
            ("sort", "--relative"),
            ("basename", "--all"),
            ("basename", "-r"),
            ("mtime", "-E"),
            ("extension", "-v"),
            ("resolve", "-u"),
            ("change-extension", "-R"),
            ("dirname", "-E"),
        ] {
            let answer = path_run(&[subcommand, option]);
            assert_eq!(
                first_error_line(&answer),
                format!("path {subcommand}: {option}: unknown option")
            );
            assert!(
                answer
                    .error
                    .contains("(Type 'path --help' for related documentation)"),
                "{}",
                answer.error
            );
            assert_eq!(answer.status, STATUS_INVALID_ARGS);
        }
        let missing = path_run(&["filter", "-t"]);
        assert_eq!(
            first_error_line(&missing),
            "path filter: -t: option requires an argument"
        );
        assert_eq!(missing.status, STATUS_INVALID_ARGS);
        let keyed = path_run(&["basename", "--key=x", "a/b"]);
        assert_eq!((keyed.output.as_str(), keyed.status), ("b\n", 0));
    }

    /// Verifies: REQ-SHELL-175. Technique: partition. Oracle: specification.
    /// The messages are `tests/checks/path.fish`'s: a missing or an unknown subcommand is refused.
    #[test]
    fn a_missing_or_unknown_subcommand_is_refused() {
        let missing = path_run(&[]);
        assert_eq!(first_error_line(&missing), "path: missing subcommand");
        assert_eq!(missing.status, STATUS_INVALID_ARGS);
        let unknown = path_run(&["invalid-subcmd"]);
        assert_eq!(
            first_error_line(&unknown),
            "path invalid-subcmd: invalid subcommand"
        );
        assert_eq!(unknown.status, STATUS_INVALID_ARGS);
        let nameless = run(path, &[]);
        assert_eq!(
            (nameless.output.as_str(), nameless.status),
            ("", STATUS_INVALID_ARGS)
        );
    }

    /// Verifies: REQ-SHELL-175. Technique: partition. Oracle: specification.
    /// `doc_src/cmds/path.rst`: -h and --help print its page, before or after the subcommand.
    #[test]
    fn help_is_asked_before_or_after_the_subcommand() {
        for argv in [
            &["-h"][..],
            &["--help"],
            &["basename", "-h"],
            &["sort", "--help"],
        ] {
            let answer = path_run(argv);
            assert_eq!(
                (answer.output.as_str(), answer.status),
                (crate::builtins::page("path").text, 0),
                "{argv:?}"
            );
        }
    }
}
