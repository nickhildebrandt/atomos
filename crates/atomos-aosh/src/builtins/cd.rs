// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/cd.rs`; split by concern without
//! `expect` or `panic!`, the message catalogue's look-up cut, its names by
//! atomos's rules and its tests added.
//!
//! The `cd` builtin: changes the current directory to the one named, found
//! along `CDPATH`, or to `$HOME` (`doc_src/cmds/cd.rst`).

use std::sync::Arc;

use atomos_aosh_widestring::str2wcstring;
use nix::{errno::Errno, unistd::fchdir};

use super::prelude::*;
use crate::{
    env::{EnvMode, Environment as _},
    error_format, error_text,
    fds::{BEST_O_SEARCH, wopen_dir},
    parser::ParserEnvSetMode,
    path::path_apply_cdpath,
    wutil::{normalise_path, wreadlink, wrealpath},
};

/// Whether a path given to `cd` names a place relative to the current
/// directory itself (`.`, `..`, or below either).
fn is_relative_cd_path(path: &wstr) -> bool {
    path == "." || path == ".." || path.starts_with("./") || path.starts_with("../")
}

/// Changes to `dir`, by opening it and `fchdir` to the descriptor, which the
/// parser keeps; then sets `PWD`, with symbolic links resolved where
/// `deref_symlink` is set.
fn try_chdir(parser: &mut Parser, dir: &wstr, deref_symlink: bool) -> Result<(), Errno> {
    let normalised = normalise_path(dir, true);
    // atomos-syscall's error number, as nix names it until `fchdir` leaves nix (00-shellcalls2).
    let fd = wopen_dir(&normalised, BEST_O_SEARCH)
        .map_err(|error| Errno::from_raw(error.raw_os_error()))?;
    fchdir(&fd)?;

    // Stash the fd for the cwd in the parser so it stays open.
    parser.libdata_mut().cwd_fd = Some(Arc::new(fd));

    let mut new_pwd = normalised;
    if deref_symlink && let Ok(real_dir) = wrealpath(&new_pwd) {
        new_pwd = real_dir;
    }

    parser.set_var_and_fire(
        L!("PWD"),
        ParserEnvSetMode::new(EnvMode::GLOBAL_EXPORTED),
        vec![new_pwd],
    );
    Ok(())
}

/// Why none of the candidate directories could be changed to: the most
/// telling failure, and the broken symbolic link met where the failure is
/// one.
struct Unreached {
    error: Errno,
    /// The link and what it points to.
    broken_symlink: Option<(WString, WString)>,
}

/// Changes to the first of `dirs` that can be changed to. A directory that
/// does not exist, or is no directory, passes to the next; any other failure
/// ends the search, as that directory is most likely the one meant. Where
/// none could be changed to, the most telling failure: no directory at all
/// (`ENOENT`) tells least.
fn try_cd_to_dirs(
    parser: &mut Parser,
    dirs: &[WString],
    deref_symlink: bool,
) -> Result<(), Unreached> {
    let mut best = Errno::ENOENT;
    // Where the failure is a broken symbolic link: the first one met, the
    // link and what it points to.
    let mut broken_symlink: Option<(WString, WString)> = None;

    for dir in dirs {
        let normalised = normalise_path(dir, true);
        let Err(error) = try_chdir(parser, &normalised, deref_symlink) else {
            return Ok(());
        };
        match error {
            Errno::ENOENT => {
                if broken_symlink.is_none() {
                    broken_symlink =
                        wreadlink(&normalised).map(|destination| (normalised, destination));
                }
            }
            Errno::ENOTDIR => best = error,
            _ => {
                best = error;
                break;
            }
        }
    }
    Err(Unreached {
        error: best,
        broken_symlink,
    })
}

// cd is highlighted specially in src/highlight/highlight.rs - new options also need to be added
// there
const SHORT_OPTIONS: &wstr = L!("hLP");
const LONG_OPTIONS: &[WOption] = &[
    wopt(L!("help"), ArgType::NoArgument, 'h'),
    wopt(L!("no-dereference"), ArgType::NoArgument, 'L'),
    wopt(L!("dereference"), ArgType::NoArgument, 'P'),
];

/// `path` with a slash at its end.
fn with_slash(mut path: WString) -> WString {
    if !path.ends_with('/') {
        path.push('/');
    }
    path
}

/// Says why `cd` to `directory_named` failed, with the stack trace where the Shell
/// is not interactive.
fn report(
    parser: &Parser,
    streams: &mut IoStreams,
    cmd: &wstr,
    directory_named: &wstr,
    unreached: &Unreached,
) {
    let error = unreached.error;
    let mut refusal = if error == Errno::ENOTDIR {
        error_format!("'%s' is not a directory", directory_named)
    } else if let Some((symlink, symlink_dest)) = &unreached.broken_symlink {
        error_format!(
            "'%s' is a broken symbolic link to '%s'",
            symlink,
            symlink_dest
        )
    } else if error == Errno::ELOOP {
        error_format!("Too many levels of symbolic links: '%s'", directory_named)
    } else if error == Errno::ENOENT {
        error_format!("The directory '%s' does not exist", directory_named)
    } else if error == Errno::EACCES || error == Errno::EPERM {
        error_format!("Permission denied: '%s'", directory_named)
    } else {
        Error::new(str2wcstring(error.to_string()))
            .cmd(L!("cd"))
            .finish(streams);
        error_format!(
            "Unknown error trying to locate directory '%s'",
            directory_named
        )
    };
    if !parser.is_interactive() {
        refusal = refusal.stacktrace(parser);
    }
    refusal.cmd(cmd).finish(streams);
}

/// Runs `cd`: changes the current directory to the one its argument names,
/// relative to the current one or to one of `CDPATH`, or to `$HOME`.
///
/// # Errors
///
/// `STATUS_INVALID_ARGS` for an unknown option or more than one argument;
/// `STATUS_CMD_ERROR` where there is no home, the name is empty, or no
/// candidate directory could be changed to.
pub fn cd(parser: &mut Parser, streams: &mut IoStreams, args: &mut [&wstr]) -> BuiltinResult {
    let Some(&cmd) = args.first() else {
        // Called with no arguments at all, not even its own name.
        return Err(STATUS_INVALID_ARGS);
    };

    let mut deref_symlink = false;
    let mut w = WGetopter::new(SHORT_OPTIONS, LONG_OPTIONS, args);
    while let Some(opt) = w.next_opt() {
        match opt {
            'L' => deref_symlink = false,
            'P' => deref_symlink = true,
            'h' => {
                builtin_print_help(parser, streams, cmd);
                return Ok(SUCCESS);
            }
            ';' => {
                builtin_unexpected_argument(parser, streams, cmd, w.argv[w.wopt_index - 1], false);
                return Err(STATUS_INVALID_ARGS);
            }
            // No option takes an argument: every other answer of the reader
            // is an option `cd` does not know.
            _ => {
                builtin_unknown_option(parser, streams, cmd, w.argv[w.wopt_index - 1], false);
                return Err(STATUS_INVALID_ARGS);
            }
        }
    }

    let optind = w.wopt_index;
    let non_option_argc = w.argv.len() - optind;
    if non_option_argc > 1 {
        error_format!(Error::UNEXP_ARG_COUNT, 1, non_option_argc)
            .cmd(cmd)
            .finish(streams);
        return Err(STATUS_INVALID_ARGS);
    }

    let vars = parser.vars();
    let home;
    let directory_named: &wstr = if non_option_argc == 1 {
        args[optind]
    } else if let Some(value) = vars.get_unless_empty(L!("HOME")) {
        home = value.as_string();
        &home
    } else {
        error_text!("Could not find home directory")
            .cmd(cmd)
            .finish(streams);
        return Err(STATUS_CMD_ERROR);
    };

    // Stop `cd ""` from crashing
    if directory_named.is_empty() {
        let mut refusal =
            error_format!("Empty directory '%s' does not exist", directory_named).cmd(cmd);
        if !parser.is_interactive() {
            refusal = refusal.stacktrace(parser);
        }
        refusal.finish(streams);
        return Err(STATUS_CMD_ERROR);
    }

    // If given -P, deref PWD before applying any CDPATH.
    let mut pwd = vars.get_pwd_slash();
    if deref_symlink && let Ok(real_pwd) = wrealpath(&pwd) {
        pwd = with_slash(real_pwd);
    }

    // Walk over candidate directories, respecting CDPATH.
    let dirs = path_apply_cdpath(directory_named, &pwd, vars);
    let mut unreached = match try_cd_to_dirs(parser, &dirs, deref_symlink) {
        Ok(()) => return Ok(SUCCESS),
        Err(unreached) => unreached,
    };

    // cd failed, so try falling back to a "real" PWD as distinct from our virtual one.
    // If $PWD no longer exists (e.g. it was moved), retry against the kernel's
    // actual cwd via realpath("."). We only do this for arguments that explicitly refer to the
    // current directory; absolute paths and bare relative names are reported as
    // ordinary errors. zsh's `cd_try_chdir` has an equivalent fallback.
    if unreached.error == Errno::ENOENT
        && is_relative_cd_path(directory_named)
        && let Ok(real_pwd) = wrealpath(L!(".")).map(with_slash)
        && real_pwd != pwd
    {
        let dirs = path_apply_cdpath(directory_named, &real_pwd, parser.vars());
        // If the real PWD is different, then any new errors are likely to be better,
        // so overwrite the old error.
        unreached = match try_cd_to_dirs(parser, &dirs, deref_symlink) {
            Ok(()) => return Ok(SUCCESS),
            Err(unreached) => unreached,
        };
    }

    report(parser, streams, cmd, directory_named, &unreached);
    Err(STATUS_CMD_ERROR)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;
    use std::path::{Path, PathBuf};

    use atomos_syscall_process::temporary::TemporaryDirectory;

    use crate::builtins::tests::{Children, Ran, Shell};

    /// A directory of the test's own, its path resolved (the system's
    /// temporary directory may be reached through a link), with `sub/`,
    /// `file` and `base/x/` in it.
    fn place() -> (TemporaryDirectory, PathBuf) {
        let directory = crate::tests::prelude::scratch_directory();
        let root = directory.path().canonicalize().expect("its real path");
        std::fs::create_dir_all(root.join("sub")).expect("sub");
        std::fs::create_dir_all(root.join("base/x")).expect("base/x");
        std::fs::write(root.join("file"), "").expect("file");
        (directory, root)
    }

    /// Runs `script` in a Shell that starts in `root` and goes back to where
    /// the tests run after it.
    fn in_place(shell: &mut Shell, root: &Path, script: &str) -> Ran {
        let back = std::env::current_dir().expect("the current directory");
        let ran = shell.ran(&format!("builtin cd '{}'; {script}", root.display()));
        let returned = shell.ran(&format!("builtin cd '{}'", back.display()));
        assert_eq!(returned.status, 0, "{}", returned.errors);
        ran
    }

    mod changing {
        use super::{Children, Shell, in_place, place, symlink};

        /// Verifies: REQ-SHELL-212. Technique: partition. Oracle: specification.
        #[test]
        fn a_directory_absolute_or_relative_becomes_the_current_one_and_pwd() {
            let (_directory, root) = place();
            let root_text = root.display().to_string();
            let ran = in_place(
                &mut Shell::new(),
                &root,
                &format!(
                    "cd sub; echo $PWD; pwd; cd ..; echo $PWD; cd ./sub/../base; echo $PWD; \
                     cd '{root_text}/sub'; echo $PWD; builtin realpath ."
                ),
            );
            assert_eq!(
                ran.output,
                format!(
                    "{root_text}/sub\n{root_text}/sub\n{root_text}\n{root_text}/base\n\
                     {root_text}/sub\n{root_text}/sub\n"
                )
            );
            assert_eq!(ran.status, 0);
        }

        /// Verifies: REQ-SHELL-212. Technique: partition. Oracle: specification.
        #[test]
        fn without_an_argument_home_becomes_the_current_directory() {
            let (_directory, root) = place();
            let root_text = root.display().to_string();
            let ran = in_place(
                &mut Shell::new(),
                &root,
                &format!("set -lx HOME '{root_text}/base'; cd sub; cd; echo $PWD"),
            );
            assert_eq!(ran.output, format!("{root_text}/base\n"));
        }

        /// Verifies: REQ-SHELL-212. Technique: partition. Oracle: specification.
        #[test]
        fn a_bare_name_is_found_along_cdpath_before_the_current_directory() {
            let (_directory, root) = place();
            let root_text = root.display().to_string();
            std::fs::create_dir_all(root.join("x")).expect("x");
            std::fs::create_dir_all(root.join("files")).expect("files");
            std::fs::write(root.join("files/x"), "").expect("files/x");
            let ran = in_place(
                &mut Shell::new(),
                &root,
                &format!(
                    "set -lx CDPATH base; cd x; echo $PWD; cd '{root_text}'; \
                     set CDPATH '{root_text}/files'; cd x; echo $PWD"
                ),
            );
            assert_eq!(ran.output, format!("{root_text}/base/x\n{root_text}/x\n"));
        }

        /// Verifies: REQ-SHELL-212. Technique: decision-table. Oracle: specification.
        #[test]
        fn links_are_kept_by_default_and_resolved_with_dereference() {
            let (_directory, root) = place();
            let root_text = root.display().to_string();
            std::fs::create_dir_all(root.join("real/subdir")).expect("real/subdir");
            symlink(root.join("real"), root.join("link")).expect("link");
            let ran = in_place(
                &mut Shell::new(),
                &root,
                "cd link; echo $PWD; cd -P link 2>/dev/null; cd -P ../link; echo $PWD; \
                 cd ../link/subdir; cd -L ..; echo $PWD; cd subdir; cd -P ..; echo $PWD; \
                 cd --no-dereference ../link; echo $PWD; cd --dereference .; echo $PWD",
            );
            assert_eq!(
                ran.output,
                format!(
                    "{root_text}/link\n{root_text}/real\n{root_text}/link\n{root_text}/real\n\
                     {root_text}/link\n{root_text}/real\n"
                )
            );
        }

        /// Verifies: REQ-SHELL-212. Technique: boundary. Oracle: specification.
        #[test]
        fn the_root_directory_is_entered_with_dereference_as_it_is() {
            let (_directory, root) = place();
            let ran = in_place(&mut Shell::new(), &root, "cd /; cd -P .; echo $PWD");
            assert_eq!(ran.output, "/\n");
        }

        /// Verifies: REQ-SHELL-214. Technique: state-transition. Oracle: specification.
        #[test]
        fn a_moved_current_directory_is_left_relative_to_where_it_now_is() {
            let (_directory, root) = place();
            let root_text = root.display().to_string();
            // The move is made by another process (`mv`), whose end the
            // Shell's own handlers hear.
            let mut children = Children::new();
            let back = std::env::current_dir().expect("the current directory");
            let ran = children.shell.ran(&format!(
                "cd '{root_text}/sub'; command mv ../sub ../moved; cd ./none 2>/dev/null; \
                 echo $status; cd .; echo $PWD; cd ./; echo $PWD"
            ));
            let returned = children.shell.ran(&format!("cd '{}'", back.display()));
            assert_eq!(
                ran.output,
                format!("1\n{root_text}/moved\n{root_text}/moved\n")
            );
            assert_eq!(returned.status, 0);
            children.done();
        }
    }

    mod refusals {
        use std::os::unix::fs::PermissionsExt as _;

        use super::{Shell, in_place, place, symlink};

        /// Verifies: REQ-SHELL-213. Technique: partition. Oracle: specification.
        #[test]
        fn each_reason_a_directory_cannot_be_entered_is_said() {
            let (_directory, root) = place();
            let root_text = root.display().to_string();
            symlink(root.join("nowhere"), root.join("broken")).expect("broken");
            symlink(root.join("loop"), root.join("loop")).expect("loop");
            let long = "a".repeat(300);
            for (script, said) in [
                (
                    "cd none",
                    "cd: The directory 'none' does not exist\n".to_owned(),
                ),
                ("cd file", "cd: 'file' is not a directory\n".to_owned()),
                (
                    "cd broken",
                    format!(
                        "cd: '{root_text}/broken' is a broken symbolic link to '{root_text}/nowhere'\n"
                    ),
                ),
                (
                    "cd loop",
                    "cd: Too many levels of symbolic links: 'loop'\n".to_owned(),
                ),
                (
                    &format!("cd {long}") as &str,
                    format!(
                        "cd: ENAMETOOLONG: File name too long\ncd: Unknown error trying to locate directory '{long}'\n"
                    ),
                ),
            ] {
                let ran = in_place(
                    &mut Shell::new(),
                    &root,
                    &format!("{script}; echo $status; echo $PWD"),
                );
                assert_eq!(ran.output, format!("1\n{root_text}\n"), "{script}");
                assert!(ran.errors.starts_with(&said), "{script}: {}", ran.errors);
            }
        }

        /// Verifies: REQ-SHELL-213. Technique: partition. Oracle: specification.
        #[test]
        fn of_two_broken_links_along_cdpath_the_first_is_said() {
            let (_directory, root) = place();
            let root_text = root.display().to_string();
            for side in ["a", "b"] {
                std::fs::create_dir_all(root.join(side)).expect("a side");
                symlink(root.join("nowhere"), root.join(side).join("x")).expect("x");
            }
            let ran = in_place(
                &mut Shell::new(),
                &root,
                &format!("set -lx CDPATH '{root_text}/a' '{root_text}/b'; cd x; echo $status"),
            );
            assert_eq!(ran.output, "1\n");
            assert!(
                ran.errors.starts_with(&format!(
                    "cd: '{root_text}/a/x' is a broken symbolic link to '{root_text}/nowhere'\n"
                )),
                "{}",
                ran.errors
            );
        }

        /// Verifies: REQ-SHELL-213. Technique: partition. Oracle: specification.
        #[test]
        fn refusals_of_an_interactive_shell_carry_no_trace() {
            let (_directory, root) = place();
            let mut shell = Shell::new();
            let _interactive = shell
                .parser()
                .push_scope(|scope| scope.is_interactive = true);
            let ran = in_place(&mut shell, &root, "cd none; cd ''");
            assert_eq!(
                ran.errors,
                "cd: The directory 'none' does not exist\n\
                 cd: Empty directory '' does not exist\n"
            );
        }

        /// Verifies: REQ-SHELL-213. Technique: partition. Oracle: specification.
        #[test]
        fn a_directory_without_search_permission_is_refused_but_to_root() {
            let (_directory, root) = place();
            let closed = root.join("closed");
            std::fs::create_dir(&closed).expect("closed");
            std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000))
                .expect("mode");
            let ran = in_place(&mut Shell::new(), &root, "cd closed; echo $status");
            std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o700))
                .expect("mode");
            // Root passes by search permissions.
            let refused = !atomos_syscall::process::geteuid().is_root();
            assert_eq!(ran.output, if refused { "1\n" } else { "0\n" });
            assert_eq!(
                ran.errors.starts_with("cd: Permission denied: 'closed'\n"),
                refused,
                "{}",
                ran.errors
            );
        }

        /// Verifies: REQ-SHELL-213. Technique: partition. Oracle: specification.
        #[test]
        fn an_empty_name_no_home_or_two_names_are_refused() {
            let (_directory, root) = place();
            for (script, status, said) in [
                ("cd ''", 1, "cd: Empty directory '' does not exist\n"),
                ("set -l HOME; cd", 1, "cd: Could not find home directory\n"),
                (
                    "set -lx HOME ''; cd",
                    1,
                    "cd: Could not find home directory\n",
                ),
                ("cd sub base", 2, "cd: expected 1 arguments; got 2\n"),
            ] {
                let ran = in_place(&mut Shell::new(), &root, &format!("{script}; echo $status"));
                assert_eq!(ran.output, format!("{status}\n"), "{script}");
                assert!(ran.errors.starts_with(said), "{script}: {}", ran.errors);
            }
        }

        /// Verifies: REQ-SHELL-223, REQ-SHELL-425, REQ-SHELL-476.
        /// Technique: partition. Oracle: specification.
        /// `-h` prints the builtin's page, compiled in from `doc_src`.
        #[test]
        fn help_prints_the_page_and_unknown_options_are_refused() {
            let (_directory, root) = place();
            let ran = in_place(
                &mut Shell::new(),
                &root,
                "cd -h; echo $status; cd --bogus; echo $status; cd --help=x; echo $status",
            );
            assert_eq!(
                ran.output,
                format!("{}0\n2\n2\n", crate::builtins::page("cd").text)
            );
            assert!(
                ran.errors.starts_with("cd: --bogus: unknown option\n"),
                "{}",
                ran.errors
            );
            assert!(
                ran.errors
                    .contains("cd: --help=x: option does not take an argument\n")
            );
        }
    }

    /// Verifies: REQ-SHELL-425. Technique: boundary. Oracle: specification.
    #[test]
    fn a_call_without_even_its_own_name_is_refused_with_status_2() {
        let (output, errors, status) = crate::builtins::tests::at_a_terminal(
            &mut crate::builtins::tests::Shell::new(),
            super::cd,
            &[],
        );
        assert_eq!((output.as_str(), errors.as_str(), status), ("", "", 2));
    }
}
