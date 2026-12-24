// SPDX-License-Identifier: Apache-2.0

//! The run of the atomos command line: what `atomos` does with the command
//! line clap has parsed, from the first word it says to the status it
//! exits with. `src/main.rs` parses and hands over (M3.40); everything
//! after that is here, where a test reaches it.
//!
//! The only crate where `anyhow` may appear: it is the boundary where a
//! typed error becomes a message a person reads (§6).

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Error};
use atomos_directories::{Base, Directories};
use atomos_modulekit::sources::Sources;
use atomos_output::{Output, say};

use crate::command_line::arguments::{
    Administrators, Admitted, Cli, Command, Devices, InitArguments, Modules, Refusals, Secrets,
    Serving, ShellName, SshHosts, TestArguments,
};
use crate::{
    admin, approve, brake, build, cache, derived, dns, doctor, init, install, installer, journal,
    key, lock, machine, module, publish, reading, recipes, register, restore, scan, ssh_hosts,
    testing, validate, vault,
};

/// The atomos Network Manager's preview, which only a test's arguments
/// make (decision 0338).
pub use crate::testing::Preview;

/// The command `cli` names, run, every word said through `output`: the
/// status `atomos` exits with.
pub fn run(cli: &Cli, output: &Output) -> ExitCode {
    match begun(cli, output).and_then(|()| dispatched(cli, output)) {
        Ok(code) => code,
        Err(error) => {
            // The chain is the message. Each layer added the context it had,
            // and saying only the outermost would throw away the line number
            // the parser worked to keep. Each cause is said once, by the layer
            // that returns it (§6), and said as every program says its last
            // word (§5d rule 39).
            reading::failed(output, &error);
            ExitCode::FAILURE
        }
    }
}

/// The status atomos exits with before its words are read, where it is
/// refused: under the profile `AppArmor` lends the sandbox the user
/// namespace under, nothing but the inside of a sandbox -- its first word,
/// `first`, [`atomos_engine::sandbox::SENTINEL`] -- and the refusal before
/// anything else, the grammar's reading of the words, `--version` and
/// `--help` included (REQ-SEC-11). `None` where atomos goes on.
#[must_use]
pub fn refused_unread(first: Option<&std::ffi::OsStr>) -> Option<ExitCode> {
    said_refused(atomos_engine::sandbox::only_the_inside_under_its_profile(
        first == Some(std::ffi::OsStr::new(atomos_engine::sandbox::SENTINEL)),
    ))
}

/// The command `cli` names, run on the display `made` apart from the
/// terminal's signals (`atomos_tui::apart`) -- or, where it could not be,
/// refused before anything is done: the status `atomos` exits with.
pub fn started(cli: &Cli, made: Result<Output, atomos_tui::Error>) -> ExitCode {
    match made {
        Ok(output) => run(cli, &output),
        Err(error) => refused_to_start(&error),
    }
}

/// The status atomos exits with where its display could not be made apart
/// from the terminal's signals: `error` said, as every program says its
/// last word (§5d rule 39), on a display without the indicator, and nothing
/// done.
fn refused_to_start(error: &atomos_tui::Error) -> ExitCode {
    reading::failed(
        &Output::new(false),
        &anyhow::anyhow!(atomos_error::said(error)).context("atomos could not start"),
    );
    ExitCode::FAILURE
}

/// `refused`, where it is a refusal, said as every program says its last
/// word (§5d rule 39), and the status that ends the program.
fn said_refused(refused: Result<(), atomos_engine::sandbox::Error>) -> Option<ExitCode> {
    let error = refused.err()?;
    reading::failed(&Output::new(false), &Error::from(error));
    Some(ExitCode::FAILURE)
}

/// What every command but the inside of a sandbox does first: the
/// timeline, where one is asked for, and the listener.
fn begun(cli: &Cli, output: &Output) -> Result<(), Error> {
    // The inside of a sandbox is this program too, and logs nothing: its
    // standard error is how it speaks to the build that started it -- a
    // notice, or why it failed -- and that build logs it. Nor does it write
    // the timeline, which is the command's that started it.
    if !matches!(cli.command, Command::Sandbox { .. }) {
        timed(output)?;
        output.listen();
    }
    Ok(())
}

/// The command's timeline, written into the file `ATOMOS_TIMINGS` names,
/// where it names one (roadmap M15.49): every step of every route and the
/// spans of atomos's own, in the Trace Event Format, for `cargo xtask bench`
/// and for whoever opens it in a trace viewer. Read once, here, before
/// anything is done; a file that cannot be made stops the command before
/// it starts, since whoever asked for it is measuring.
fn timed(output: &Output) -> Result<(), Error> {
    let Some(path) =
        std::env::var_os(atomos_output::timeline::VARIABLE).filter(|path| !path.is_empty())
    else {
        return Ok(());
    };
    let path = PathBuf::from(path);
    output.timed_into(&path).with_context(|| {
        format!(
            "ATOMOS_TIMINGS names {}, where the command's timeline could not be made",
            path.display()
        )
    })
}

/// What names one machine's -- `--output`, its files, and `--from-record`,
/// its record -- refused where `machines` are built.
fn one_machine_where_asked(machines: usize, named: bool, recorded: bool) -> Result<(), Error> {
    if machines > 1 && named {
        anyhow::bail!(
            "--output names one machine's files, and this builds {machines} of them: name the \
             machine, or leave --output out and each is named after itself"
        );
    }
    if machines > 1 && recorded {
        anyhow::bail!(
            "--from-record names one machine's record, and this builds {machines} of them: name \
             the machine the record is of"
        );
    }
    Ok(())
}

/// The command `cli` names, run: what the program exits with -- a success
/// but for `atomos lock update`, whose exit says whether anything changed,
/// and `atomos scan`, whose exit says whether a finding holds an image back.
fn dispatched(cli: &Cli, output: &Output) -> Result<ExitCode, Error> {
    // The processor first, before anything is read or written: below the
    // baseline every program of atomos stops without a word, so this one
    // says why while it still can (decision 0301).
    atomos_hardware::level::held(&atomos_hardware::cpuid::Features::detected())?;
    // The velocity brake's alerts, before anything a command says (decision
    // 0097) -- but for what only a build, the shell or a reader runs.
    if !matches!(
        cli.command,
        Command::Sandbox { .. } | Command::Completion { .. } | Command::Manual { .. }
    ) {
        brake::alerts_first(output);
    }
    named_only_where_a_device_is_written(cli)?;
    let yes = cli.unattended();
    let ran = match &cli.command {
        Command::Validate {
            config: None,
            expectations,
            plan,
            settings: Some(settings),
        } => machine::check(settings, (*expectations, *plan), output),
        Command::Validate {
            config,
            expectations,
            plan,
            settings,
        } => validate::every(
            config.as_deref(),
            (*expectations, *plan),
            settings.as_ref(),
            output,
        ),
        Command::Installer { what } => installer::command(what, (yes, cli.yes_to()), output),
        asked @ Command::Install { .. } => install::command(asked, yes, output),
        asked @ Command::Build { .. } => built(asked, yes, output),
        Command::Test(arguments) => test(arguments, yes, output),
        Command::Completion { shell } => {
            completion(*shell);
            Ok(())
        }
        Command::Manual { directory } => manual(directory),
        Command::Vault { what } => secrets(what, yes, output),
        Command::Admin { what } => administrators(what, yes, output),
        Command::Key { what } => key::command(what, yes, output),
        Command::Ssh { what } => ssh_hosts(what, output),
        Command::Device { what } => devices(what, (yes, cli.yes_to()), output),
        Command::Init(arguments) => founded(arguments, yes, output),
        Command::Coverage { what } => crate::coverage::command(what, output),
        Command::Protection { what } => crate::protection::command(what, output),
        Command::Doc { what } => crate::doc::command(what, output),
        Command::Dns { what } => match what {
            Refusals::Why { name, config } => dns::why(name, config.as_deref(), output),
        },
        Command::Module { what } => match what {
            Modules::List => module::list(output),
            Modules::Show { name } => module::show(name, output),
        },
        Command::Sandbox { work, command } => {
            atomos_engine::sandbox::inside(work, command).context("inside the build sandbox")
        }
        Command::Cache { what } => cache::command(what, output),
        Command::Journal { what } => return journal::command(what, output),
        Command::Lock { what } => return lock::command(what, yes, output),
        Command::Scan(arguments) => return scan::command(arguments, output),
        Command::Doctor(arguments) => return doctor::command(arguments, output),
        Command::Publish(arguments) => publish::command(arguments, yes, output),
        Command::Approve(arguments) => approve::command(arguments, yes, output),
        Command::Brake { what } => brake::command(what),
        Command::Restore(arguments) => restore::command(arguments, output),
    };
    ran.map(|()| ExitCode::SUCCESS)
}

/// Refused where `--yes` is given a name and the command writes over no
/// device -- nor locks an infrastructure machine -- it would confirm by
/// one: a name nothing reads is a confirmation nobody checked.
fn named_only_where_a_device_is_written(cli: &Cli) -> Result<(), Error> {
    match (cli.yes_to(), &cli.command) {
        (
            Some(_),
            Command::Installer { .. }
            | Command::Device {
                what: Devices::Lock { .. },
            },
        )
        | (None, _) => Ok(()),
        (Some(name), _) => anyhow::bail!(
            "--yes={name} names a device to write over, and this command writes over none: \
             --yes alone says nobody is there"
        ),
    }
}

/// `atomos ssh <verb>`: each verb, with the project it names or the one in
/// the working directory.
fn ssh_hosts(what: &SshHosts, output: &Output) -> Result<(), Error> {
    match what {
        SshHosts::Admit {
            words,
            key,
            fingerprint,
        } => {
            let (config, words) = reading::with_words(words, 1)?;
            ssh_hosts::admit(&config, &words[0], (key, fingerprint), output)
        }
        SshHosts::Revoke { words } => {
            let (config, words) = reading::with_words(words, 1)?;
            ssh_hosts::revoke(&config, &words[0], output)
        }
        SshHosts::Trust {
            config,
            ssh_directory,
        } => ssh_hosts::trust(
            &reading::found(config.as_deref())?,
            ssh_directory.as_deref(),
            output,
        ),
    }
}

/// `atomos device <verb>`: each act, of the machine named in the project
/// named or the one in the working directory; a lock confirmed by
/// `confirming`, `--yes` and the name it was given.
fn devices(what: &Devices, confirming: (bool, Option<&str>), output: &Output) -> Result<(), Error> {
    let (act, kind) = match what {
        Devices::Admit {
            act,
            identity,
            subject,
            role,
            site,
            keys,
        } => {
            let admitting = register::Admitting {
                identity,
                subject: match subject {
                    Admitted::Device => atomos_register::identity::Subject::Device,
                    Admitted::Guest => atomos_register::identity::Subject::Guest,
                    Admitted::Foreign => atomos_register::identity::Subject::Foreign,
                },
                role: match role {
                    Serving::Infrastructure => atomos_register::act::Role::Infrastructure,
                    Serving::Endpoint => atomos_register::act::Role::Endpoint,
                },
                site: site.as_deref(),
                keys,
            };
            let project = reading::found(act.project.as_deref())?;
            return register::admit(
                &project,
                (&act.machine, &admitting),
                act.rehearsal.dry_run,
                &vault::Asking::new(confirming.0, &act.unlocking),
                output,
            );
        }
        Devices::Lock { act } => (act, atomos_register::act::Kind::Lock),
        Devices::Unlock { act } => (act, atomos_register::act::Kind::Unlock),
        Devices::Revoke { act } => (act, atomos_register::act::Kind::Revoke),
        Devices::Lift { act } => (act, atomos_register::act::Kind::Lift),
        Devices::Wipe { act } => (act, atomos_register::act::Kind::Wipe),
    };
    let project = reading::found(act.project.as_deref())?;
    register::decide(
        &project,
        (&act.machine, kind),
        (confirming, act.rehearsal.dry_run),
        &vault::Asking::new(confirming.0, &act.unlocking),
        output,
    )
}

/// `atomos admin <verb>`: each verb, with the project it names or the one in
/// the working directory; every secret it reads named by the flags the verb
/// takes (CLI-026, CLI-030).
fn administrators(what: &Administrators, yes: bool, output: &Output) -> Result<(), Error> {
    let asking = |unlocking| vault::Asking::new(yes, unlocking);
    match what {
        Administrators::Init {
            words,
            mail,
            sign_commits,
            unlocking,
        } => {
            let (config, words) = reading::with_words(words, 1)?;
            admin::init(
                &config,
                (&words[0], mail.as_deref()),
                *sign_commits,
                &asking(unlocking),
                output,
            )
        }
        Administrators::Add {
            words,
            appointing,
            key,
            fingerprint,
            recovering,
            unlocking,
        } => {
            let (config, words) = reading::with_words(words, 1)?;
            let granting = admin::Granting::from(appointing);
            if recovering.recovery {
                // clap gives --recovery-key-file only beside --recovery.
                return admin::recovery::admitted(
                    &config,
                    &words[0],
                    (key.as_deref(), fingerprint),
                    granting,
                    &asking(unlocking).reading(&recovering.recovery_key),
                    output,
                );
            }
            admin::add(
                &config,
                &words[0],
                (key.as_deref(), fingerprint),
                granting,
                &asking(unlocking),
                output,
            )
        }
        Administrators::Confirm {
            name,
            project,
            because,
            rehearsal,
            unlocking,
        } => admin::recovery::confirmed(
            &reading::found(project.project.as_deref())?,
            (name, because),
            (*rehearsal, &asking(unlocking)),
            output,
        ),
        Administrators::Set {
            name,
            project,
            right,
            standing,
            rehearsal,
            unlocking,
        } => admin::appointment::rights(
            &reading::found(project.project.as_deref())?,
            name,
            (right, standing.external),
            (*rehearsal, &asking(unlocking)),
            output,
        ),
        Administrators::Remove {
            words,
            rotate_recovery,
            writing,
            unlocking,
        } => {
            let (config, words) = reading::with_words(words, 1)?;
            // clap gives the new key's flags only beside --rotate-recovery.
            admin::remove(
                &config,
                &words[0],
                (*rotate_recovery, admin::recovery::written(writing)),
                &asking(unlocking).reading(&writing.typed_back),
                output,
            )
        }
        Administrators::List { config } => admin::list(&reading::found(config.as_deref())?, output),
    }
}

/// `atomos vault <verb>`: each verb, with the project it names -- by its
/// file, its directory or one of its machines' -- or the one in the working
/// directory; the passphrase that opens it named by `--passphrase-file`, or
/// typed (CLI-030).
fn secrets(what: &Secrets, yes: bool, output: &Output) -> Result<(), Error> {
    let asking = |unlocking| vault::Asking::new(yes, unlocking);
    let found = |config: &Option<PathBuf>| reading::found(config.as_deref());
    match what {
        Secrets::Init {
            config,
            fingerprint,
            unlocking,
        } => vault::create(&found(config)?, fingerprint, &asking(unlocking), output),
        Secrets::Set {
            words,
            file,
            generate,
            length,
            unlocking,
        } => {
            let (config, words) = reading::with_words(words, 1)?;
            let given = if *generate {
                vault::Given::Generated(*length)
            } else {
                vault::Given::Chosen(file.as_deref())
            };
            vault::set(&config, &words[0], given, &asking(unlocking), output)
        }
        Secrets::Rename { words, unlocking } => {
            let (config, words) = reading::with_words(words, 2)?;
            vault::rename(&config, (&words[0], &words[1]), &asking(unlocking), output)
        }
        Secrets::Verify { config, unlocking } => {
            vault::verify(&found(config)?, &asking(unlocking), output)
        }
        Secrets::Show {
            words,
            reveal,
            unlocking,
        } => {
            let (config, words) = reading::with_words(words, 1)?;
            vault::show(&config, &words[0], *reveal, &asking(unlocking), output)
        }
        Secrets::Delete { words, unlocking } => {
            let (config, words) = reading::with_words(words, 1)?;
            vault::delete(&config, &words[0], &asking(unlocking), output)
        }
        Secrets::List { config } => vault::list(&found(config)?, output),
    }
}

/// `atomos build`: the image -- and, for `--test`, its test (Q-185). Every
/// warning of the build at the end of everything the command says, after the
/// test, whether it passed or not.
fn build_and_test(
    place: &reading::Place,
    (asked, command): (&Where<'_>, &cache::Commanding),
    inputs: Inputs<'_>,
    wanted: Wanted<'_>,
    (recording, left_out): (
        Option<&testing::record::Recording>,
        &[crate::command_line::arguments::LeftOut],
    ),
    asking: &vault::Asking,
    output: &Output,
) -> Result<(), Error> {
    let made = build::build(
        place,
        (asked, command),
        inputs,
        wanted,
        (output, asking),
        build::Afterwards::Told,
    )?;
    // The keys directory the build kept its material in, beside the
    // configuration where nothing names another: the instance's root there is
    // what the test asks the sites of the internal CA's by (Q-198).
    let keys = asked.keys.cloned().unwrap_or_else(|| place.keys());
    let root = place.root_in(asked.keys);
    // The vault the build carried: beside the configuration, or the
    // machine's own of a project, opened by the passphrase the build had.
    let beside = vault::beside(place.home());
    let (carried, opened) = match &made.vault {
        Some((own, passphrase)) => (own.as_path(), Some(passphrase)),
        None => (beside.as_path(), None),
    };
    let tested = match wanted {
        Wanted::ATest(laid) => testing::after_a_build(
            &made.uki,
            (place.file(), place.home()),
            &testing::Asked {
                memory: None,
                laid,
                recording,
                declared: testing::Declared::at(place),
                vault: Some(carried),
                opened,
                root: Some(&root),
                asking,
                breaking: !left_out.contains(&crate::command_line::arguments::LeftOut::Breaking),
                left_out,
                unbroken: &[],
                // `build --test` borrows no device: its devices are the
                // build's own and the test's.
                borrowed: &[],
                building: Where {
                    keys: Some(&keys),
                    ..*asked
                },
                neighbours: &[],
                found: testing::Found::default(),
                sources: Some(&made.sources),
                coverage: false,
                measured: None,
            },
            output,
        ),
        Wanted::WhatShips => Ok(()),
    };
    reading::warned(output, &made.warnings);
    tested
}

/// `atomos test <file>`: an image, or a configuration whose image is built
/// first, booted beside the prober and asked every claim it carries.
fn test(arguments: &TestArguments, yes: bool, output: &Output) -> Result<(), Error> {
    let TestArguments {
        file,
        leave_out,
        unbroken,
        ..
    } = arguments;
    // One asker for the command: the project's vault's passphrase, asked
    // once for every machine it builds; and, for an image whose vault opens
    // at boot, that vault's, whose source is checked before anything is
    // built.
    let asking = vault::Asking::new(yes, &arguments.unlocking)
        .opening_a_vault(arguments.vault_passphrase_file.as_deref());
    if arguments.vault.is_some() {
        asking.before_opening(&[vault::Opening::CopiedVault])?;
    }
    let breaking = !leave_out.contains(&crate::command_line::arguments::LeftOut::Breaking);
    if !breaking && !unbroken.is_empty() {
        anyhow::bail!(
            "--unbroken names claims the breaking run does not break, and --leave-out breaking \
             leaves the run out: give one or the other"
        );
    }
    // The command line refused before anything is read.
    let programs = given(&arguments.programs)?;
    let reading::Located {
        places, reminders, ..
    } = reading::located(file.as_deref())?;
    // Whether what the test's builds open can be opened, said before the
    // first step (REQ-VAULT-241): one machine of a project of several is
    // tested beside every other, each built ([`tested_as_asked`]).
    let beside = match places.as_slice() {
        [reading::Place::Machine { project, .. }] => reading::places(Some(project))?,
        _ => Vec::new(),
    };
    let built = if beside.is_empty() { &places } else { &beside };
    asking.before_opening(&derived::opening(built, arguments.keys.as_deref())?)?;
    let tested = tested(&places, (arguments, programs), &asking, output);
    reading::remind(output, &reminders);
    tested
}

/// [`test()`] of the machines `places` are, as `arguments` ask, with the
/// programs `--program` said where each is.
fn tested(
    places: &[reading::Place],
    (arguments, programs): (&TestArguments, Given<'_>),
    asking: &vault::Asking,
    output: &Output,
) -> Result<(), Error> {
    let TestArguments {
        memory,
        cache,
        cache_size,
        report,
        leave_out,
        unbroken,
        vault,
        manual,
        desktop,
        keys,
        settings,
        peer,
        coverage,
        ..
    } = arguments;
    let breaking = !leave_out.contains(&crate::command_line::arguments::LeftOut::Breaking);
    let recording = testing::recording(report, *coverage)?;
    let asked = testing::Asked {
        memory: *memory,
        laid: testing::Laid {
            testd: programs.program(atomos_programs::TESTD.name),
            preview: testing::Preview::of(arguments),
        },
        recording: recording.as_ref(),
        declared: testing::Declared::default(),
        vault: vault.as_deref(),
        opened: None,
        root: keys.as_deref(),
        asking,
        breaking,
        left_out: leave_out,
        unbroken,
        borrowed: peer,
        building: Where {
            output: None,
            programs,
            manual: manual.as_ref(),
            desktop: desktop.as_ref(),
            cache: cache.as_ref(),
            cache_size: *cache_size,
            keys: keys.as_ref(),
            settings: settings.as_ref(),
        },
        neighbours: &[],
        found: testing::Found::default(),
        // A configuration's own, where its image is built for the test; an
        // image tested as it is has none.
        sources: None,
        coverage: *coverage,
        measured: None,
    };
    let tested = tested_as_asked(places, &asked, asking, output);
    testing::recorded(recording.as_ref(), (tested, places))
}

/// [`tested()`] of the machines `places` are, as `asked`: a project's
/// together, each beside the others; one machine of a project beside the
/// rest of it; and each other alone.
fn tested_as_asked(
    places: &[reading::Place],
    asked: &testing::Asked<'_>,
    asking: &vault::Asking,
    output: &Output,
) -> Result<(), Error> {
    // Several machines of a project: booted together, each beside the
    // others -- what the project derives made before the first is built,
    // so that none is built before the root it trusts is there.
    if places.len() > 1
        && places
            .iter()
            .all(|place| matches!(place, reading::Place::Machine { .. }))
    {
        derived::for_the_project(places, asking, output)?;
        return testing::project(places, None, asked, output);
    }
    // One machine of a project of several: tested as the project's test
    // tests it, with the others booted beside it -- what it is to reach of
    // them is there to be reached.
    if let [reading::Place::Machine { project, name, .. }] = places {
        let every = reading::places(Some(project))?;
        if every.len() > 1 {
            derived::for_the_project(&every, asking, output)?;
            return testing::project(&every, Some(name), asked, output);
        }
    }
    for place in places {
        let named = match place {
            reading::Place::Machine { name, .. } => Some(name.as_str()),
            reading::Place::File(_) => None,
        };
        let found = testing::Found {
            named,
            class: false,
        };
        testing::test(place, &testing::Asked { found, ..*asked }, output)?;
    }
    Ok(())
}

/// The manual pages, `atomos.1` and `atomos-<command>.1` for every command
/// and every command of a command people run, written into `directory`:
/// made from the parser itself, as the completion scripts are, footed with
/// this program's version and dated by the day of the commit it was built
/// from, so that the pages of one build are the same bytes wherever and
/// whenever they are written (decision 0071).
fn manual(directory: &Path) -> Result<(), Error> {
    let date = atomos_version::DAY.context(
        "this program does not know the commit it was built from, and its manual pages are \
         dated by that commit's day: build it with ATOMOS_COMMIT and ATOMOS_COMMIT_DATE stated, \
         as ci/revision.py computes them (decision 0068)",
    )?;
    anyhow::ensure!(
        directory.is_dir(),
        "writing the manual pages into {}: it is no directory",
        directory.display()
    );
    let pages = crate::man::pages(
        &crate::command_line::command(),
        env!("CARGO_PKG_VERSION"),
        date,
    );
    for (name, page) in &pages {
        let path = directory.join(name);
        std::fs::write(&path, page)
            .with_context(|| format!("writing the manual page {}", path.display()))?;
    }
    Ok(())
}

/// The completion script for a shell, on standard output -- made from the
/// parser itself, so that it can never offer what the parser does not take.
fn completion(shell: ShellName) {
    // clap's description of a command line, which starts no process.
    use clap::Command as Parser;
    use clap_complete::{Shell, generate};

    // Without the commands that are not for people: a generator offers a
    // hidden command like any other, and `__sandbox` at a prompt is an
    // invitation nobody should get.
    let full = crate::command_line::command();
    let mut command = Parser::new("atomos")
        .version(atomos_version::STATED)
        .args(full.get_arguments().cloned())
        .subcommands(
            full.get_subcommands()
                .filter(|subcommand| !subcommand.is_hide_set())
                .cloned(),
        );
    let mut script = Vec::new();
    let name = "atomos";
    match shell {
        ShellName::Bash => generate(Shell::Bash, &mut command, name, &mut script),
        ShellName::Zsh => generate(Shell::Zsh, &mut command, name, &mut script),
        ShellName::Fish => generate(Shell::Fish, &mut command, name, &mut script),
        ShellName::Elvish => generate(Shell::Elvish, &mut command, name, &mut script),
        ShellName::Powershell => generate(Shell::PowerShell, &mut command, name, &mut script),
    }
    say!("{}", String::from_utf8_lossy(&script).trim_end());
}

/// Where results are kept between builds when nothing says otherwise.
///
/// The user's cache directory, by the convention every other tool on the
/// machine follows: a cache is something the operating system may clear, and
/// putting it where the operating system expects is what makes that true. A
/// variable that is empty or not an absolute path says nothing, which is what
/// that convention says too.
///
/// # Errors
///
/// When neither says where the user's cache is. Not the temporary directory
/// instead: a name there that every user can predict is one another user can
/// make first, and fill with results this build would then serve.
pub(crate) fn default_cache() -> Result<PathBuf, Error> {
    cache_under(Directories::of_this_process().base(Base::Cache))
}

/// Where results are kept: where `--cache` says, or [`default_cache`].
///
/// As an absolute path: the sandbox binds the package cache in from inside a
/// tree it has moved into, where a relative path names nothing.
pub(crate) fn cache_root(named: Option<&PathBuf>) -> Result<PathBuf, Error> {
    match named {
        Some(named) => std::path::absolute(named)
            .with_context(|| format!("finding where the cache {} is", named.display())),
        None => default_cache(),
    }
}

/// [`default_cache`], beneath the user's cache directory `cache_home`
/// (`atomos_directories`), where one is known.
fn cache_under(cache_home: Result<&Path, atomos_directories::Error>) -> Result<PathBuf, Error> {
    let base = cache_home.context(
        "this user's cache is nowhere atomos knows of; --cache names a directory for it",
    )?;
    // The root of all four -- `steps`, `blobs`, `packages`, `sandbox` -- which
    // the cache and the sandbox name for themselves.
    Ok(base.join("atomos"))
}

/// The directory the configuration lives in, which is where the files it
/// refers to are.
///
/// A configuration and the files it ships travel together, so this is a
/// property of the path the command was given rather than anything
/// configurable.
pub(crate) fn sources_beside(config: &Path) -> Sources {
    Sources::new(directory_of(config))
}

/// The directory a configuration is in: `.` for one named without a
/// directory, whose parent is the empty path rather than none -- and a command
/// asked to run in the empty path does not run at all.
pub(crate) fn directory_of(config: &Path) -> &Path {
    match config.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// What a configuration keeps beside itself, by its own name with another
/// ending: `atomos.project.yaml` keeps `atomos.project.vault` and
/// `atomos.project.keys` -- and the configuration the prober is built from,
/// its own.
pub(crate) fn beside(configuration: &Path, ending: &str) -> PathBuf {
    configuration.with_extension(ending)
}

/// `atomos init`, with what it is told.
fn founded(arguments: &InitArguments, yes: bool, output: &Output) -> Result<(), Error> {
    init::init(
        arguments.directory.as_deref(),
        (
            arguments.administrator.as_deref(),
            arguments.mail.as_deref(),
            admin::recovery::written(&arguments.writing),
        ),
        (
            arguments.proprietary,
            &init::Facts {
                organisation: arguments.organisation.as_deref(),
                title: arguments.title.as_deref(),
                people: arguments.people,
            },
        ),
        &vault::Asking::new(yes, &arguments.unlocking).reading(&arguments.writing.typed_back),
        output,
    )
}

/// `atomos build --recipes-only`: each of `places`' recipes built in the
/// cache, and `reminders` said either way.
fn recipes_built(
    places: &[reading::Place],
    cache: (Option<&PathBuf>, bool),
    reminders: &[atomos_config::warnings::Warning],
    output: &Output,
) -> Result<(), Error> {
    let built = places
        .iter()
        .try_for_each(|place| recipes::built(place, cache, output));
    reading::remind(output, reminders);
    built
}

/// `atomos build`: every machine `asked` names built, one after the other,
/// and each tested where it asks for that -- with the reminders reading the
/// configuration gave said either way.
fn built(asked: &Command, yes: bool, output: &Output) -> Result<(), Error> {
    let Command::Build {
        config,
        output: named,
        programs,
        cache,
        cache_size,
        keys,
        settings,
        fresh,
        for_a_test,
        report,
        leave_out,
        manual,
        desktop,
        from_record,
        locked,
        recipes_only,
        unlocking,
    } = asked
    else {
        anyhow::bail!("atomos build was not asked for");
    };
    // The command line refused before anything is read.
    let programs = given(programs)?;
    let testd = programs.program(atomos_programs::TESTD.name);
    anyhow::ensure!(
        *for_a_test || testd.is_none(),
        "--program names {} for a build that is not tested: it is the daemon a test lays over \
         the image, which `atomos build --test` alone has",
        atomos_programs::TESTD.name
    );
    // A record is read before the project, whose every file is then
    // resolved as the record names its variables (Q-328).
    let recorded = from_record
        .as_deref()
        .map(build::recorded_from)
        .transpose()?;
    let reading::Located {
        places, reminders, ..
    } = match &recorded {
        Some(recorded) => reading::located_from(config.as_deref(), recorded.variables.clone())?,
        None => reading::located(config.as_deref())?,
    };
    let record = from_record
        .as_deref()
        .zip(recorded.as_ref())
        .map(|(path, recorded)| Record { path, recorded });
    if *recipes_only {
        return recipes_built(&places, (cache.as_ref(), *fresh), &reminders, output);
    }
    one_machine_where_asked(places.len(), named.is_some(), from_record.is_some())?;
    // One asker for the command: the project's vault's passphrase,
    // asked once for every machine it builds.
    let asking = vault::Asking::new(yes, unlocking);
    // Whether what the builds of several machines open can be opened,
    // said before the first is built (REQ-VAULT-241); one machine's build
    // says it itself, once its programs and its vault's pair are found
    // ([`build::build`]).
    if places.len() > 1 {
        asking.before_opening(&derived::opening(&places, keys.as_deref())?)?;
    }
    // What the project derives, made before the first machine is
    // built: none is built before the root it trusts is there.
    if places.len() > 1 {
        derived::for_the_project(&places, &asking, output)?;
    }
    // `build --test` is no coverage run: its test measures nothing.
    let recording = testing::recording(report, false)?;
    // One hold on the cache for the command, its project's machines' alike,
    // and one collection once it ends ([`cache::Commanding`]): said whether
    // the builds went through or not, and never in place of what stopped
    // them.
    let built = cache::Commanding::holding(
        cache.as_ref(),
        (&places, *cache_size),
        Some(output),
        |command| {
            places.iter().try_for_each(|place| {
                build_and_test(
                    place,
                    (
                        &Where {
                            output: named.as_ref(),
                            programs,
                            manual: manual.as_ref(),
                            desktop: desktop.as_ref(),
                            cache: cache.as_ref(),
                            cache_size: *cache_size,
                            keys: keys.as_ref(),
                            settings: settings.as_ref(),
                        },
                        command,
                    ),
                    Inputs {
                        fresh: *fresh,
                        record,
                        lock: lock::Taken::of(*locked),
                    },
                    if *for_a_test {
                        Wanted::ATest(testing::Laid::daemon(testd))
                    } else {
                        Wanted::WhatShips
                    },
                    (recording.as_ref(), leave_out),
                    &asking,
                    output,
                )
            })
        },
    );
    let built = testing::recorded(recording.as_ref(), (built, &places));
    reading::remind(output, &reminders);
    built
}

/// Where a build reads from and writes to, where the command line said so:
/// each one absent is the default the build works out.
#[derive(Clone, Copy, Default)]
pub(crate) struct Where<'a> {
    /// The image.
    pub(crate) output: Option<&'a PathBuf>,
    /// The programs of atomos's own the command line said where each is.
    pub(crate) programs: Given<'a>,
    /// The atomos Manual's HTML.
    pub(crate) manual: Option<&'a PathBuf>,
    /// The atomos Desktop's programs and data.
    pub(crate) desktop: Option<&'a PathBuf>,
    /// The cache.
    pub(crate) cache: Option<&'a PathBuf>,
    /// How much it may keep, where `--cache-size` said.
    pub(crate) cache_size: Option<u64>,
    /// The cryptographic material kept between builds.
    pub(crate) keys: Option<&'a PathBuf>,
    /// The settings of the one machine the image is for.
    pub(crate) settings: Option<&'a PathBuf>,
}

impl<'a> Where<'a> {
    /// Where the command line said the program `name` of atomos's own is
    /// (`--program`): none where it said nothing of it, and the program is
    /// beside this one.
    pub(crate) fn program(&self, name: &str) -> Option<&'a PathBuf> {
        self.programs.program(name)
    }
}

/// The programs of atomos's own `--program` said where each is, each named
/// once ([`given`]).
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Given<'a>(pub(crate) &'a [crate::command_line::arguments::ProgramAt]);

impl<'a> Given<'a> {
    /// Where `--program` said the program `name` is.
    pub(crate) fn program(self, name: &str) -> Option<&'a PathBuf> {
        self.0
            .iter()
            .find(|given| given.program.name == name)
            .map(|given| &given.path)
    }

    /// Of these, the programs `programs` alone, where they name them.
    pub(crate) fn only(
        self,
        programs: &[&atomos_programs::Program],
    ) -> Vec<crate::command_line::arguments::ProgramAt> {
        self.0
            .iter()
            .filter(|given| programs.contains(&given.program))
            .cloned()
            .collect()
    }
}

/// Every program a release puts beside this program, each at `path`, as
/// `--program` names them: what a test hands a command.
#[cfg(test)]
pub(crate) fn every_program_at(path: &Path) -> Vec<crate::command_line::arguments::ProgramAt> {
    atomos_programs::beside()
        .into_iter()
        .map(|program| crate::command_line::arguments::ProgramAt {
            program,
            path: path.to_path_buf(),
        })
        .collect()
}

/// What `--program` said, given again for each program: refused where it
/// names one twice -- which of the two is meant is nobody's to guess.
pub(crate) fn given(
    programs: &[crate::command_line::arguments::ProgramAt],
) -> Result<Given<'_>, Error> {
    for (at, given) in programs.iter().enumerate() {
        if let Some(again) = programs[..at]
            .iter()
            .find(|earlier| earlier.program == given.program)
        {
            anyhow::bail!(
                "--program names {} twice, at {} and at {}: once each",
                given.program.name,
                again.path.display(),
                given.path.display()
            );
        }
    }
    Ok(Given(programs))
}

/// How a build takes its inputs: from the cache where it keeps them or
/// fetched again, and as they are now or as an earlier build's record names
/// them (Q-328).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Inputs<'a> {
    /// Every step done again and nothing more (`--fresh`, Q-307): the
    /// downloads from the cache, held to their signed checksums.
    pub(crate) fresh: bool,
    /// The record of an earlier build whose inputs this build takes.
    pub(crate) record: Option<Record<'a>>,
    /// How it takes the project's lock list.
    pub(crate) lock: lock::Taken<'a>,
}

/// The record of an earlier build a build takes its inputs from (Q-328):
/// where it is, and what it says, read before the project is
/// ([`reading::located_from`]).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Record<'a> {
    /// Where it is, as `--from-record` names it.
    pub(crate) path: &'a Path,
    /// What it says.
    pub(crate) recorded: &'a atomos_engine::recorded::Recorded,
}

impl Inputs<'_> {
    /// As they are now, from the cache where it keeps them -- and from the
    /// project's lock list, which the build adds to.
    pub(crate) const NOW: Inputs<'static> = Inputs {
        fresh: false,
        record: None,
        lock: lock::Taken::Kept,
    };
}

/// What a build is asked for: always the image that ships, and no other
/// (Q-185) -- and, for `--test`, its test once it is built.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Wanted<'a> {
    /// The image.
    WhatShips,
    /// The image, then its test -- with what the test lays over or into it
    /// ([`testing::Laid`]).
    ATest(testing::Laid<'a>),
}

impl Wanted<'_> {
    /// What owns the image's interfaces: the atomos Network Manager where a
    /// test asks for its preview, NetworkManager everywhere else.
    pub(crate) const fn subsystem(self) -> atomos_config::machine::Subsystem {
        match self {
            Self::ATest(testing::Laid {
                preview: Some(_), ..
            }) => atomos_config::machine::Subsystem::AtomosNetworkManager,
            Self::ATest(_) | Self::WhatShips => atomos_config::machine::Subsystem::NetworkManager,
        }
    }
}

/// What becomes PID 1 inside the image.
pub(crate) fn init_binary(named: Option<&PathBuf>) -> Result<Vec<u8>, Error> {
    shipped_program(named, atomos_programs::INIT.name)
}

/// One of the programs this tool ships for the target, by name.
///
/// They are this project's own, so they cannot come out of the image the way
/// the kernel and the stub do. They are looked for **beside this program**,
/// which is where a release puts them, and a flag says otherwise.
///
/// Each is checked before it is used, because the failure it would otherwise
/// cause happens on somebody else's machine, at boot, with no shell: a program
/// for another machine, or not a program at all, is refused here. What it
/// needs to start -- the loader and the libraries it is linked against,
/// Debian's (decision 0039) -- the build finds in the image.
pub(crate) fn shipped_program(named: Option<&PathBuf>, program: &str) -> Result<Vec<u8>, Error> {
    let path = shipped_at(named, program)?;
    let binary = std::fs::read(&path).with_context(|| {
        format!(
            "cannot read {program} at {}: a release puts it beside this program; a working copy \
             builds it with `cargo build -p {program} --release`, and --program \
             {program}=<path> says where it is",
            path.display()
        )
    })?;

    if let Err(error) = atomos_elf::read(&binary) {
        anyhow::bail!(
            "{} is not usable: {}. It runs on the machine the image is for -- build it with \
             `cargo build -p {program} --release`",
            path.display(),
            atomos_error::said(&error)
        );
    }
    Ok(binary)
}

/// Where the program `program` is: where `named` says, or beside this
/// program, where a release puts it.
fn shipped_at(named: Option<&PathBuf>, program: &str) -> Result<PathBuf, Error> {
    match named {
        Some(named) => Ok(named.clone()),
        None => std::env::current_exe()
            .with_context(|| format!("finding this program, to look for {program} beside it"))?
            .parent()
            .map(|beside| beside.join(program))
            .ok_or_else(|| anyhow::anyhow!("this program is not in a directory")),
    }
}

/// What the program `program` -- where `named` says, or beside this
/// program -- is built from: the list the release that built it wrote
/// beside it, named as its file is ([`atomos_engine::sbom::crates`]).
pub(crate) fn shipped_crates(
    named: Option<&PathBuf>,
    program: &str,
) -> Result<Option<Vec<atomos_engine::manifest::Crate>>, Error> {
    let path = shipped_at(named, program)?;
    let name = path
        .file_name()
        .with_context(|| format!("{} names no file", path.display()))?;
    let directory = path.parent().unwrap_or_else(|| Path::new(""));
    listed(&atomos_engine::sbom::crates::list(
        directory,
        &name.to_string_lossy(),
    ))
}

/// What each of the atomos Desktop's `programs` -- the desktop where
/// `named` says, or beside this program -- is built from: the lists the
/// release wrote beside the desktop's directory, by each program's name.
pub(crate) fn desktop_crates<'a>(
    named: Option<&PathBuf>,
    programs: impl Iterator<Item = &'a str>,
) -> Result<atomos_engine::sbom::crates::Lists, Error> {
    let path = shipped_at(named, DESKTOP)?;
    let directory = path.parent().unwrap_or_else(|| Path::new(""));
    let mut lists = atomos_engine::sbom::crates::Lists::new();
    for program in programs {
        if let Some(list) = listed(&atomos_engine::sbom::crates::list(directory, program))? {
            lists.insert(program.to_owned(), list);
        }
    }
    Ok(lists)
}

/// The list of crates at `path`: none where nothing is there -- a working
/// copy's `cargo build` writes none, and the bill of materials then says
/// the program's crates are not known -- and a refusal where what is there
/// is no list a release writes.
fn listed(path: &Path) -> Result<Option<Vec<atomos_engine::manifest::Crate>>, Error> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| format!("cannot read {}", path.display()));
        }
    };
    atomos_engine::sbom::crates::read(&text)
        .map(Some)
        .with_context(|| {
            format!(
                "{} is no list of the crates a program is built from as a release writes one \
                 (ci/release-flags.sh's release_crates)",
                path.display()
            )
        })
}

/// Where a release puts the atomos Manual's HTML beside this program: a
/// link, in the Debian package, to the directory it is installed in.
const MANUAL: &str = "manual";

/// The atomos Manual's HTML a machine with a desktop session carries
/// (M12.16): looked for **beside this program**, as the programs this tool
/// ships for the target are, where a release puts it, and an option says
/// otherwise. Read whole before anything is built, and refused where it is
/// not this atomos's -- where a page every app's Help opens is missing.
pub(crate) fn shipped_manual(
    named: Option<&PathBuf>,
) -> Result<atomos_engine::manual::Manual, Error> {
    let path = match named {
        Some(named) => named.clone(),
        None => std::env::current_exe()
            .context("finding this program, to look for the manual beside it")?
            .with_file_name(MANUAL),
    };
    atomos_engine::manual::Manual::read(&path).with_context(|| {
        format!(
            "cannot read the atomos Manual at {}: a release puts it beside this program; a \
             working copy builds it with `ci/manual-diagrams.sh` and `cargo xtask manual build \
             --into <directory>`, and --manual says where it is",
            path.display()
        )
    })
}

/// Where a release puts the atomos Desktop beside this program: a link,
/// in the Debian package, to the directory it is installed in.
pub(crate) const DESKTOP: &str = "desktop";

/// The atomos Desktop a machine with a desktop session carries (M12.1):
/// looked for **beside this program**, where a release puts it, as the
/// manual is, and an option says otherwise. Read whole before anything is
/// built, and refused where it is not this atomos's -- where a program, an
/// app's desktop entry or its settings schema is missing, or a file lies
/// where no part of the desktop goes.
pub(crate) fn shipped_desktop(
    named: Option<&PathBuf>,
) -> Result<atomos_engine::desktop::Desktop, Error> {
    let path = match named {
        Some(named) => named.clone(),
        None => std::env::current_exe()
            .context("finding this program, to look for the atomos Desktop beside it")?
            .with_file_name(DESKTOP),
    };
    atomos_engine::desktop::Desktop::read(&path).with_context(|| {
        format!(
            "cannot read the atomos Desktop at {}: a release puts it beside this program; a \
             working copy builds it with `cargo build --release --workspace --bins` and \
             `. ci/release-flags.sh; release_lay \"$PWD\" target`, and --desktop says where it is",
            path.display()
        )
    })
}

#[cfg(test)]
mod tests {
    //! What this program reads and refuses itself: the init it puts inside
    //! an image, and the commands and caches it is handed.

    use atomos_directories::{Base, Directories, Variable};

    use super::{built, cache_root, cache_under, said_refused, shipped_program};
    use crate::command_line::arguments::a_cache_size;

    #[test]
    fn a_build_s_subsystem_is_the_atomos_network_manager_only_where_a_test_asks_its_preview() {
        // Requirement: decision 0338 items 1 and 2 -- the one choice follows
        // what the build was asked: the preview only by a test that asks for
        // it. Technique: partition over what is wanted. Oracle: the
        // decision's words.
        use atomos_config::machine::Subsystem;
        let arguments = |words: &[&str]| {
            let mut line = vec!["atomos", "test", "gw.atomos.yaml"];
            line.extend_from_slice(words);
            match <crate::command_line::arguments::Cli as clap::Parser>::parse_from(line).command {
                crate::command_line::arguments::Command::Test(arguments) => arguments,
                other => panic!("a test, not {other:?}"),
            }
        };
        let previewed = arguments(&["--network-manager-preview"]);
        let asked = crate::testing::Laid {
            preview: crate::testing::Preview::of(&previewed),
            ..crate::testing::Laid::default()
        };
        assert_eq!(
            super::Wanted::ATest(asked).subsystem(),
            Subsystem::AtomosNetworkManager
        );
        assert_eq!(
            super::Wanted::ATest(crate::testing::Laid::daemon(None)).subsystem(),
            Subsystem::NetworkManager
        );
        assert_eq!(
            super::Wanted::WhatShips.subsystem(),
            Subsystem::NetworkManager
        );
    }

    /// Requirement: REQ-SEC-11 -- under the sandbox's profile, a refusal
    /// ends the program before its words are read, and anything else lets
    /// it go on. Equivalence partition: the guard's two answers.
    #[test]
    fn a_refusal_before_the_words_are_read_ends_the_program_and_nothing_else_does() {
        assert!(said_refused(Ok(())).is_none());
        assert!(
            said_refused(Err(atomos_engine::sandbox::Error::Unavailable {
                why: "atomos runs under the AppArmor profile atomos//sandbox".to_owned(),
            }))
            .is_some()
        );
    }

    /// Requirement: 15-clisecrets -- where the display cannot be made apart
    /// from the terminal's signals, atomos says why and fails, doing nothing.
    /// Technique: the one refusal. Oracle: the status it ends with.
    #[test]
    fn a_display_not_made_apart_from_the_terminal_s_signals_fails_the_program() {
        use clap::Parser as _;

        let cli = crate::command_line::arguments::Cli::try_parse_from(["atomos", "validate"])
            .expect("parsed");
        assert_eq!(
            super::started(
                &cli,
                Err(atomos_tui::Error::NotText("the test's secret".to_owned()))
            ),
            std::process::ExitCode::FAILURE
        );
    }

    /// Requirement: a shipped program is checked before it goes into an
    /// image, as `shipped_program`'s documentation says, since it would
    /// otherwise fail at boot on another machine with no shell. Equivalence
    /// partition: a file that is not a program at all -- a script -- is
    /// refused, naming the file, why, and how the program is built.
    #[test]
    fn a_shipped_program_that_is_no_binary_is_refused_saying_how_to_build_it() {
        let directory = tempfile::tempdir().expect("a directory");
        let script = directory.path().join("atomos-testd");
        std::fs::write(&script, "#!/bin/sh\necho testd\n").expect("a script");
        let said = format!(
            "{:#}",
            shipped_program(Some(&script), "atomos-testd").expect_err("refused")
        );
        assert_eq!(
            said,
            format!(
                "{} is not usable: it is not an ELF binary. It runs on the machine the image is \
                 for -- build it with `cargo build -p atomos-testd --release`",
                script.display()
            )
        );
    }

    #[test]
    fn each_program_is_read_where_program_names_it_and_nowhere_else() {
        // Requirement: a program of atomos's own is read where `--program`
        // names it, and one it does not name beside this program. Technique:
        // a different place for every program a release puts beside this
        // one, parsed as the grammar parses them. Oracle: each program's own
        // place, and none for one left out.
        let every = atomos_programs::beside();
        let (left_out, named) = every.split_last().expect("programs beside atomos");
        let parsed: Vec<crate::command_line::arguments::ProgramAt> = named
            .iter()
            .map(|program| {
                crate::command_line::arguments::a_program(&format!(
                    "{}=/place/{}",
                    program.name, program.name
                ))
                .expect("a program of the table")
            })
            .collect();
        let asked = super::Where {
            programs: super::given(&parsed).expect("each once"),
            ..super::Where::default()
        };
        for program in named {
            assert_eq!(
                asked.program(program.name),
                Some(&std::path::PathBuf::from(format!(
                    "/place/{}",
                    program.name
                ))),
                "{}",
                program.name
            );
        }
        assert_eq!(asked.program(left_out.name), None, "{}", left_out.name);
    }

    #[test]
    fn a_program_the_table_does_not_have_is_refused_naming_it() {
        // Requirement: `--program` takes the programs of the one table
        // atomos puts beside itself, by name, and refuses any other naming
        // it. Technique: equivalence classes -- a name of no program, a
        // program of the desktop (no program beside atomos), the test's
        // daemon for a command that builds what ships, no `=`, no path.
        // Oracle: each refusal's words.
        use crate::command_line::arguments::{a_program, a_shipped_program};

        let why = a_program("atomos-nothing=/x").expect_err("no such program");
        assert!(
            why.starts_with(
                "atomos-nothing is no program this command builds an image with: it takes "
            ),
            "{why}"
        );
        for program in atomos_programs::beside() {
            assert!(why.contains(program.name), "{why}");
        }
        let why = a_program("atomos-files=/x").expect_err("a desktop program");
        assert!(why.starts_with("atomos-files is no program"), "{why}");
        assert!(a_program("atomos-testd=/x").is_ok());
        let why = a_shipped_program("atomos-testd=/x").expect_err("a test's daemon");
        assert!(why.starts_with("atomos-testd is no program"), "{why}");
        assert!(!why.contains("atomos-testd,"), "{why}");
        assert!(a_shipped_program("atomos-keyring=/x").is_ok());
        let why = a_program("atomos-keyring").expect_err("no path");
        assert!(
            why.starts_with("\"atomos-keyring\" is not <name>=<path>"),
            "{why}"
        );
        assert_eq!(
            a_program("atomos-keyring=").expect_err("an empty path"),
            "atomos-keyring= says nowhere where atomos-keyring is"
        );
    }

    #[test]
    fn a_program_named_twice_is_refused_naming_it_and_both_places() {
        // Requirement: `--program` names each program once; which of two
        // places is meant is nobody's to guess. Technique: the same program
        // at two places, after another. Oracle: the refusal names the
        // program and both places.
        let parsed: Vec<crate::command_line::arguments::ProgramAt> = [
            "atomos-keyring=/one",
            "atomos-node=/n",
            "atomos-keyring=/two",
        ]
        .into_iter()
        .map(|text| crate::command_line::arguments::a_program(text).expect("a program"))
        .collect();
        let said = super::given(&parsed)
            .map(|_| ())
            .expect_err("twice is refused")
            .to_string();
        assert_eq!(
            said,
            "--program names atomos-keyring twice, at /one and at /two: once each"
        );
    }

    #[test]
    fn a_program_not_where_it_is_said_to_be_is_refused_naming_it() {
        // Requirement: a program that is not there is refused, naming it
        // and the option that says where it is. Technique: a path that
        // names nothing. Oracle: the refusal's words.
        let missing = std::path::PathBuf::from("/nonexistent/atomos-update");
        let said = format!(
            "{:#}",
            super::shipped_program(Some(&missing), atomos_programs::UPDATE.name)
                .expect_err("nothing there")
        );
        assert!(
            said.starts_with(
                "cannot read atomos-update at /nonexistent/atomos-update: a release puts it \
                 beside this program; a working copy builds it with `cargo build -p \
                 atomos-update --release`, and --program atomos-update=<path> says where it is"
            ),
            "{said}"
        );
    }

    #[test]
    fn a_build_handed_another_command_is_refused_rather_than_guessed_at() {
        let said = format!(
            "{:#}",
            built(
                &crate::command_line::arguments::Command::Manual {
                    directory: std::path::PathBuf::from("manual"),
                },
                false,
                &atomos_output::Output::new(false),
            )
            .expect_err("refused")
        );
        assert_eq!(said, "atomos build was not asked for");
    }

    #[test]
    fn the_recipes_alone_of_a_configuration_that_builds_none_write_nothing_beside_it() {
        // Technique: partition -- a configuration none of whose steps builds
        // from source, through the whole of `atomos build --recipes-only`;
        // and an option of an image beside it, refused. Oracle: docs/cli.md:
        // no image, no record and no key is written, and the transcript's
        // refusal of `--output`.
        use clap::Parser as _;
        let directory = tempfile::Builder::new()
            .prefix("atomos-recipes-only-")
            .tempdir()
            .expect("a directory of the test's own");
        let project = directory.path().join("project");
        std::fs::create_dir(&project).expect("made");
        std::fs::write(
            project.join(atomos_config::project::FILE),
            atomos_config::project::alone_s("gw"),
        )
        .expect("a project");
        let file = project.join("gw.atomos.yaml");
        std::fs::write(&file, "target: vm\n").expect("a configuration");
        atomos_config::recommended::write(&file).expect("its choices written");
        let listed = || {
            let mut names: Vec<_> = std::fs::read_dir(&project)
                .expect("listed")
                .map(|entry| entry.expect("an entry").file_name())
                .collect();
            names.sort();
            names
        };
        let before = (listed(), std::fs::read(&file).expect("read"));
        let cache = directory.path().join("cache");
        let words = |more: &[&str]| {
            let named = [file.as_os_str(), "--cache".as_ref(), cache.as_os_str()];
            let given = ["atomos".as_ref(), "build".as_ref()]
                .into_iter()
                .chain(named);
            crate::command_line::arguments::Cli::try_parse_from(
                given.chain(more.iter().map(std::ffi::OsStr::new)),
            )
        };
        // Fresh or not: the sandbox opened with the shared packages or
        // without them.
        for asked in [&["--recipes-only"][..], &["--recipes-only", "--fresh"]] {
            let asked = words(asked).expect("parsed");
            built(&asked.command, true, &atomos_output::Output::new(false))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())));
            assert_eq!((listed(), std::fs::read(&file).expect("read")), before);
        }
        assert!(cache.join("steps").is_dir(), "the cache opened");
        let refused = words(&["--recipes-only", "--output", "gw.efi"]).expect_err("refused");
        assert_eq!(refused.kind(), clap::error::ErrorKind::ArgumentConflict);
    }

    #[test]
    fn a_cache_named_from_here_is_named_from_anywhere() {
        let named = std::path::PathBuf::from("target/cache");
        let root = cache_root(Some(&named)).expect("found");
        assert!(root.is_absolute(), "{}", root.display());
        assert!(root.ends_with("target/cache"));
        let absolute = std::path::PathBuf::from("/var/cache/atomos");
        assert_eq!(cache_root(Some(&absolute)).expect("found"), absolute);
        // Named nowhere: the user's cache.
        assert_eq!(
            cache_root(None).map_err(|error| atomos_error::said(error.as_ref())),
            super::default_cache().map_err(|error| atomos_error::said(error.as_ref()))
        );
    }

    #[test]
    fn the_cache_goes_where_the_user_s_cache_is_and_nowhere_anybody_could_guess() {
        let given = |value: &'static str| Some(std::ffi::OsString::from(value));
        let under = |cache_home: Option<std::ffi::OsString>, home: Option<std::ffi::OsString>| {
            let directories = Directories::of(|variable| match variable {
                Variable::CacheHome => cache_home.clone(),
                Variable::Home => home.clone(),
                _ => None,
            });
            cache_under(directories.base(Base::Cache))
        };
        assert_eq!(
            under(given("/var/cache/me"), given("/home/me")).expect("said"),
            std::path::Path::new("/var/cache/me/atomos")
        );
        // Empty, or not an absolute path, says nothing: not the directory
        // the command was run in.
        for unsaid in ["", "relative/cache"] {
            assert_eq!(
                under(given(unsaid), given("/home/me")).expect("from HOME"),
                std::path::Path::new("/home/me/.cache/atomos")
            );
        }
        // And with neither, a refusal: a name in the temporary directory is
        // one another user can make first.
        let said = format!("{:#}", under(None, given("")).expect_err("refused"));
        assert!(said.contains("--cache"), "{said}");
    }

    #[test]
    fn a_cache_size_is_a_size_as_a_configuration_writes_one() {
        assert_eq!(a_cache_size("80GiB"), Ok(80 << 30));
        for refused in ["80GB", "80", "lots"] {
            let why = a_cache_size(refused).expect_err("not a size");
            assert!(why.contains("binary unit"), "{refused}: {why}");
        }
        assert!(a_cache_size("0GiB").is_err(), "nothing is no size");
    }
}
