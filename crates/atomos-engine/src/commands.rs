// SPDX-License-Identifier: Apache-2.0

//! The commands an image carries, laid (decision 0409 point 7): what the
//! configuration's apps recommend ([`atomos_config::commands::laid`]), each
//! held to the image's libraries first (decision 0039) and written where
//! its role puts it, beneath `/usr/libexec/atomos/commands`, which
//! `atomos <noun>` reaches; each name the ruled tree keeps for it
//! (CLI-174, R1 (a) and (c)) another name of that one file, a hard link in
//! `/usr/bin` -- a multi-call program dispatches on the name it was started
//! by, and one file holds every name, as the release built it once
//! (decision 0318) --; and for each such name its completion for the atomos
//! Shell, the image's one shell, in the `fish/vendor_completions.d` of
//! `/usr/share` its `config.fish` searches (CLI-129):
//! fish's script written by the one writer of completion scripts, which
//! asks the multi-call program entered by its own path for the name's
//! words through its hidden completion entry -- never the name itself,
//! which, a compatible program's, takes `__complete` as an operand. A
//! command reached as `atomos <noun>` alone lays no completion: the root
//! completes the noun and asks the noun's program for the words after it.
//! A name is laid only where nothing else is: a package's program of that
//! name is no file a command replaces silently.

use atomos_config::schema::Config;
use atomos_modulekit::rootfs::{self, Content, Entry, Rootfs};
use atomos_programs::Program;

use crate::build::Error;

/// What `config`'s image lays of the commands its apps bring and the
/// helpers they start ([`atomos_config::commands::laid`]) that its modules
/// do not run already, `run`, which lay their own.
pub(crate) fn carried(config: &Config, run: &[&'static Program]) -> Vec<&'static Program> {
    less(atomos_config::commands::laid(config), run)
}

/// `laid` less what is in `run`, in its order.
fn less(laid: Vec<&'static Program>, run: &[&'static Program]) -> Vec<&'static Program> {
    laid.into_iter()
        .filter(|program| !run.contains(program))
        .collect()
}

/// Each of `carried` -- the commands an image carries and the helpers they
/// start, less what its modules `run` -- laid into `rootfs` ([`written`])
/// of the bytes the build was `handed` under its name; a program handed
/// that neither is, the caller's mistake, said.
///
/// # Errors
///
/// [`Error::Program`] for a name handed that is neither carried nor run;
/// [`Error::Command`] for the first carried the build was handed no bytes
/// of; as [`written`] otherwise.
pub(crate) fn laid(
    rootfs: &mut Rootfs,
    (carried, run): (&[&'static Program], &[&'static Program]),
    handed: &crate::deliver::Programs,
) -> Result<(), Error> {
    if let Some(name) = handed.keys().find(|name| {
        !run.iter()
            .chain(carried)
            .any(|program| program.name == name.as_str())
    }) {
        return Err(Error::Program(name.clone(), false));
    }
    for program in carried {
        let binary = handed
            .get(program.name)
            .ok_or(Error::Command(program.name))?;
        written(rootfs, program, binary)?;
    }
    Ok(())
}

/// `program`, a command or a helper a command starts, of the bytes
/// `binary`, written into `rootfs` where the table places it, with its
/// mode ([`Program::mode`]); and of a command, each of its names and the
/// completion of each.
///
/// # Errors
///
/// [`Error::Deliver`] where the image cannot run it;
/// [`Error::ProgramLaid`] where one of its places is held by something
/// else -- a name, by anything but this program's own name ([`free`]).
pub(crate) fn written(
    rootfs: &mut Rootfs,
    program: &'static Program,
    binary: &[u8],
) -> Result<(), Error> {
    crate::deliver::loadable(rootfs, program.path, binary, program.name)?;
    let laid = |result: Result<(), rootfs::Error>| {
        result.map_err(|error| Error::ProgramLaid(program.name, Box::new(error)))
    };
    laid(rootfs.write(program.path, binary, program.mode()))?;
    let Some(command) = program.command else {
        return Ok(());
    };
    let file = program.path.trim_start_matches('/');
    for ((name, named), completion) in command
        .names
        .iter()
        .zip(command.named())
        .zip(command.completions())
    {
        let link = Content::HardLink(file.to_owned());
        laid(free(rootfs, &named, &link))?;
        laid(rootfs.put(
            &named,
            Entry {
                content: link,
                ..Entry::file(Vec::new(), program.mode())
            },
        ))?;
        // The completions' directory is every package's: a file of another
        // there is no completion a command replaces silently either.
        let script = completed(program, name).into_bytes();
        laid(free(rootfs, &completion, &Content::File(script.clone())))?;
        laid(rootfs.write(&completion, &script, 0o644))?;
    }
    Ok(())
}

/// Whether the place `named` -- a command's name, or the completion of
/// one -- is free for what a command lays there, `ours`: nothing there, or
/// `ours` itself, which a build before laid.
///
/// # Errors
///
/// [`rootfs::Error::Occupied`], saying what holds it.
fn free(rootfs: &Rootfs, named: &str, ours: &Content) -> Result<(), rootfs::Error> {
    let what = match rootfs
        .entries()
        .get(named.trim_start_matches('/'))
        .map(|entry| &entry.content)
    {
        None => return Ok(()),
        Some(there) if there == ours => return Ok(()),
        Some(Content::HardLink(_)) => "another program's name",
        Some(Content::File(_)) => "a file",
        Some(Content::Symlink(_)) => "a symbolic link",
        Some(Content::Directory) => "a directory",
    };
    Err(rootfs::Error::Occupied {
        path: named.to_owned(),
        what,
    })
}

/// The completion of `program`'s name `name` in the atomos Shell: fish's
/// script, which hands the words typed to the multi-call program entered by
/// its own path, `<path> __complete <name>` (CLI-129; atomos-arguments'
/// completion: a program with no free first word is asked so).
fn completed(program: &Program, name: &str) -> String {
    atomos_arguments::script(
        atomos_arguments::Shell::Fish,
        name,
        &format!(
            "{} {} {name}",
            program.path,
            atomos_arguments::COMPLETE.name
        ),
    )
}

#[cfg(test)]
mod tests {
    use atomos_modulekit::rootfs::{self, Content, Owner, Rootfs};
    use atomos_programs::{Area, Command, Program, Reach, Role};

    use super::{completed, free, laid, less, written};
    use crate::build::Error;

    /// A helper of the tests', which a command starts.
    const HELPER: Program = Program {
        name: "atomos-example-helper",
        package: "atomos-example-helper",
        role: Role::Helper,
        path: "/usr/libexec/atomos/atomos-example-helper",
        identifier: None,
        data: &[],
        desktop: false,
        set: None,
        needs: &[],
        recommends: &[],
        command: None,
        packages: &[],
        opens: &[],
        reach: Reach::Carried,
        preview: None,
        plane: false,
        profile: "release",
        undumpable: false,
        opens_beneath: false,
        session: None,
        acts: &[],
        changes: &[],
        holds_secrets: false,
    };

    /// A command of the tests', reached as `atomos open` and typed by two
    /// names of its own.
    const OPEN: Program = Program {
        name: "atomos-open",
        package: "atomos-open",
        role: Role::Command,
        path: "/usr/libexec/atomos/commands/atomos-open",
        needs: &[&HELPER],
        command: Some(Command {
            noun: Some(("open", Area::Files)),
            summary: "Open a file with its application",
            names: &["xdg-open", "open"],
        }),
        ..HELPER
    };

    /// A command of the tests' reached as `atomos pack` alone.
    const PACK: Program = Program {
        name: "atomos-pack",
        package: "atomos-pack",
        path: "/usr/libexec/atomos/commands/atomos-pack",
        needs: &[],
        command: Some(Command {
            noun: Some(("pack", Area::Files)),
            summary: "Pack files into an archive",
            names: &[],
        }),
        ..OPEN
    };

    /// Requirement: a command is laid beneath the commands' directory with
    /// its mode, each of its names another name of that one file in
    /// `/usr/bin`, with the atomos Shell's completion of each, and nothing
    /// else; a noun's command lays no completion; a helper is laid where
    /// its role puts it (decision 0409 point 7, CLI-174, CLI-129).
    /// Technique: equivalence classes -- a command with names, one without,
    /// a helper -- laid into an empty tree. Oracle: the table's places, the
    /// hard link's meaning (one file, two names) and the one writer of
    /// completion scripts.
    #[test]
    fn a_command_is_laid_with_each_name_it_answers_to_and_its_completion() {
        let binary = crate::desktop::tests::program();
        let mut rootfs = Rootfs::new();
        for program in [&HELPER, &OPEN, &PACK] {
            written(&mut rootfs, program, &binary).expect("laid");
        }
        let mut laid: Vec<&str> = rootfs
            .entries()
            .iter()
            .filter(|(_, entry)| !matches!(entry.content, Content::Directory))
            .map(|(path, _)| path.as_str())
            .collect();
        laid.sort_unstable();
        assert_eq!(
            laid,
            [
                "usr/bin/open",
                "usr/bin/xdg-open",
                "usr/libexec/atomos/atomos-example-helper",
                "usr/libexec/atomos/commands/atomos-open",
                "usr/libexec/atomos/commands/atomos-pack",
                "usr/share/fish/vendor_completions.d/open.fish",
                "usr/share/fish/vendor_completions.d/xdg-open.fish",
            ]
        );
        let entry = |path: &str| rootfs.entries().get(path).cloned().expect(path);
        for name in ["open", "xdg-open"] {
            let link = entry(&format!("usr/bin/{name}"));
            assert_eq!(
                link.content,
                Content::HardLink("usr/libexec/atomos/commands/atomos-open".to_owned())
            );
            assert_eq!((link.mode, link.owner), (0o755, Owner::ROOT));
            let completion = entry(&format!("usr/share/fish/vendor_completions.d/{name}.fish"));
            assert_eq!(
                completion.content,
                Content::File(completed(&OPEN, name).into_bytes())
            );
            assert_eq!(completion.mode, 0o644);
        }
        // The program is asked by its own path, the name an operand of its
        // completion entry: `xdg-open __complete` would hand a compatible
        // program `__complete` as a file.
        let script = completed(&OPEN, "xdg-open");
        assert!(
            script.contains("(/usr/libexec/atomos/commands/atomos-open __complete xdg-open -- "),
            "{script}"
        );
        assert!(script.contains("complete -c xdg-open -f -a"), "{script}");
        assert!(!script.contains("(xdg-open __complete"), "{script}");
        assert_eq!(
            rootfs.read(OPEN.path),
            Some(binary.as_slice()),
            "the one file every name names"
        );
        assert_eq!(entry(&PACK.path[1..]).mode, 0o755);
    }

    /// Requirement: the build lays each command it carries and each helper
    /// they start of the bytes it was handed under its name, leaves one a
    /// module runs to the module, and refuses one it was handed none of and
    /// one handed it neither carries nor runs, naming it. Technique:
    /// equivalence classes -- every program handed, one a module runs, one
    /// handed too many, one missing. Oracle: the handed bytes.
    #[test]
    fn the_build_lays_each_command_it_was_handed_and_names_one_it_was_not() {
        let binary = crate::desktop::tests::program();
        let handed: crate::deliver::Programs = [&HELPER, &PACK]
            .into_iter()
            .map(|program| (program.name.to_owned(), binary.clone()))
            .collect();
        let mut rootfs = Rootfs::new();
        laid(&mut rootfs, (&[&HELPER, &PACK], &[]), &handed).expect("laid");
        assert_eq!(rootfs.read(PACK.path), Some(binary.as_slice()));
        assert_eq!(rootfs.read(HELPER.path), Some(binary.as_slice()));
        // A program a module runs is the module's to lay, and handed for it.
        let mut run = Rootfs::new();
        laid(&mut run, (&[&HELPER], &[&PACK]), &handed).expect("laid");
        assert_eq!(run.read(PACK.path), None);
        assert_eq!(run.read(HELPER.path), Some(binary.as_slice()));
        assert_eq!(less(vec![&HELPER, &PACK], &[&PACK]), [&HELPER]);
        assert_eq!(less(vec![&HELPER, &PACK], &[]), [&HELPER, &PACK]);
        let refused = laid(&mut Rootfs::new(), (&[&HELPER], &[]), &handed).expect_err("unasked");
        assert!(
            matches!(&refused, Error::Program(name, false) if name == "atomos-pack"),
            "{refused:?}"
        );
        let refused = laid(&mut Rootfs::new(), (&[&HELPER, &OPEN, &PACK], &[]), &handed)
            .expect_err("unhanded");
        assert!(
            matches!(refused, Error::Command("atomos-open")),
            "{refused:?}"
        );
        assert_eq!(
            refused.to_string(),
            "the image carries atomos-open, which its apps' commands bring, and the build was \
             handed none"
        );
    }

    /// Requirement: a command the image cannot run, or whose place is held
    /// by something else, is refused at the build, never on the machine
    /// (decision 0039). Technique: one breaker each. Oracle: the build's
    /// errors.
    #[test]
    fn a_command_that_cannot_be_laid_is_refused_at_the_build() {
        let refused = written(&mut Rootfs::new(), &OPEN, b"no program").expect_err("no program");
        assert!(matches!(refused, Error::Deliver(_)), "{refused:?}");
        let mut held = Rootfs::new();
        held.write("/usr/bin/xdg-open/inside", b"a directory's file", 0o644)
            .expect("written");
        let refused = written(&mut held, &OPEN, &crate::desktop::tests::program())
            .expect_err("a directory where a name goes");
        assert!(
            matches!(refused, Error::ProgramLaid("atomos-open", _)),
            "{refused:?}"
        );
        // A package's program of the name is no file a command replaces.
        let mut packaged = Rootfs::new();
        packaged
            .write("/usr/bin/xdg-open", b"xdg-utils' script", 0o755)
            .expect("written");
        let refused = written(&mut packaged, &OPEN, &crate::desktop::tests::program())
            .expect_err("a package's file where a name goes");
        assert!(
            matches!(refused, Error::ProgramLaid("atomos-open", _)),
            "{refused:?}"
        );
        assert_eq!(
            packaged.read("/usr/bin/xdg-open"),
            Some(&b"xdg-utils' script"[..])
        );
    }

    /// Requirement: a command's name is laid only where nothing is, or
    /// where this program's own name is from a build before; anything else
    /// there is said (the rootfs replaces nothing silently). Technique:
    /// equivalence classes -- each kind of thing at the name. Oracle: the
    /// rootfs' own refusal of an occupied place.
    #[test]
    fn a_name_is_free_where_nothing_or_this_program_s_own_name_is() {
        let file = &Content::HardLink("usr/libexec/atomos/commands/atomos-open".to_owned());
        let mut rootfs = Rootfs::new();
        assert!(free(&rootfs, "/usr/bin/open", file).is_ok());
        written(&mut rootfs, &OPEN, &crate::desktop::tests::program()).expect("laid");
        assert!(free(&rootfs, "/usr/bin/open", file).is_ok(), "its own name");
        written(&mut rootfs, &OPEN, &crate::desktop::tests::program()).expect("laid again");
        rootfs
            .write("/usr/bin/file", b"a file", 0o755)
            .expect("written");
        rootfs.link("/usr/bin/link", "file").expect("linked");
        rootfs
            .write("/usr/bin/directory/inside", b"a file", 0o644)
            .expect("written");
        for (name, what) in [
            ("/usr/bin/open", "another program's name"),
            ("/usr/bin/file", "a file"),
            ("/usr/bin/link", "a symbolic link"),
            ("/usr/bin/directory", "a directory"),
        ] {
            let held = if name == "/usr/bin/open" {
                free(
                    &rootfs,
                    name,
                    &Content::HardLink("usr/libexec/atomos/commands/atomos-pack".to_owned()),
                )
            } else {
                free(&rootfs, name, file)
            };
            assert!(
                matches!(&held, Err(rootfs::Error::Occupied { path, what: said })
                    if path == name && *said == what),
                "{held:?}"
            );
        }
    }

    /// Requirement: a name's completion is laid only where nothing is, or
    /// where this command's own completion is from a build before: the
    /// completions' directory is every package's, and a file of another's
    /// there is said, never replaced (one owner a file). Technique: one
    /// breaker -- a package's completion of the name -- and the passer of a
    /// second laying. Oracle: the rootfs' own refusal of an occupied place
    /// and the package's bytes, kept.
    #[test]
    fn a_completion_another_laid_is_refused_and_never_replaced() {
        let completion = "/usr/share/fish/vendor_completions.d/open.fish";
        let mut packaged = Rootfs::new();
        packaged
            .write(completion, b"complete -c open -a a-package-s\n", 0o644)
            .expect("written");
        let refused = written(&mut packaged, &OPEN, &crate::desktop::tests::program())
            .expect_err("a package's completion where the name's goes");
        assert!(
            matches!(&refused, Error::ProgramLaid("atomos-open", error)
                if matches!(error.as_ref(), rootfs::Error::Occupied { path, what: "a file" }
                    if path == completion)),
            "{refused:?}"
        );
        assert_eq!(
            packaged.read(completion),
            Some(&b"complete -c open -a a-package-s\n"[..])
        );
        let mut laid = Rootfs::new();
        written(&mut laid, &OPEN, &crate::desktop::tests::program()).expect("laid");
        written(&mut laid, &OPEN, &crate::desktop::tests::program()).expect("its own, again");
    }
}
