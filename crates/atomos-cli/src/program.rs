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
    Administrators, Admitted, AppointingArguments, Cli, Command, Devices, InitArguments, Modules,
    Refusals, Secrets, Serving, ShellName, SshHosts, TestArguments,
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
    named_only_where_a_name_confirms(cli)?;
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
        Command::Manual { directory } => manual(directory, atomos_version::DAY),
        Command::Vault { what } => secrets(what, (yes, cli.yes_to()), output),
        Command::Admin { what } => administrators(what, yes, output),
        Command::Key { what } => key::command(what, yes, output),
        Command::Ssh { what } => ssh_hosts(what, output),
        Command::Device { what } => devices(what, (yes, cli.yes_to()), output),
        Command::Init(arguments) => founded(arguments, yes, output),
        Command::Protection { what } => crate::protection::command(what, output),
        Command::Doc { what } => crate::doc::command(what, output),
        Command::Reach { what } => crate::reach::command(what, output),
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
        Command::Diff(arguments) => crate::diff::command(arguments, output),
        Command::Format(arguments) => return crate::format::command(arguments, output),
        Command::Publish(arguments) => publish::command(arguments, yes, output),
        Command::Approve(arguments) => approve::command(arguments, yes, output),
        Command::Brake { what } => brake::command(what),
        Command::Restore(arguments) => restore::command(arguments, output),
    };
    ran.map(|()| ExitCode::SUCCESS)
}

/// Refused where `--yes` is given a name and the command confirms nothing
/// by one -- a device written over, a machine's vault deleted, an
/// infrastructure machine locked: a name nothing reads is a confirmation
/// nobody checked.
fn named_only_where_a_name_confirms(cli: &Cli) -> Result<(), Error> {
    match (cli.yes_to(), &cli.command) {
        (
            Some(_),
            Command::Installer { .. }
            | Command::Vault {
                what: Secrets::Delete { .. },
            }
            | Command::Device {
                what: Devices::Lock { .. },
            },
        )
        | (None, _) => Ok(()),
        (Some(name), _) => anyhow::bail!(
            "--yes={name} names a device to write over, a machine whose vault is deleted or an \
             infrastructure machine to lock, and this command confirms none of these: --yes \
             alone says nobody is there"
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
                &vault::Performance::of(
                    act.rehearsal,
                    vault::Sources::new(confirming.0, &act.unlocking),
                ),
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
        confirming,
        &vault::Performance::of(
            act.rehearsal,
            vault::Sources::new(confirming.0, &act.unlocking),
        ),
        output,
    )
}

/// `atomos admin <verb>`: each verb, with the project it names or the one in
/// the working directory; every secret it reads named by the flags the verb
/// takes (CLI-026, CLI-030).
fn administrators(what: &Administrators, yes: bool, output: &Output) -> Result<(), Error> {
    let asking = |unlocking| vault::Asking::new(yes, unlocking);
    let performance = |rehearsal, unlocking| {
        vault::Performance::of(rehearsal, vault::Sources::new(yes, unlocking))
    };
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
                None,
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
        } => admitted(
            words,
            (appointing, key.as_deref(), fingerprint),
            (recovering.recovery, &recovering.recovery_key),
            asking(unlocking),
            output,
        ),
        Administrators::Confirm {
            name,
            project,
            because,
            rehearsal,
            unlocking,
        } => admin::recovery::confirmed(
            &reading::found(project.project.as_deref())?,
            (name, because),
            &performance(*rehearsal, unlocking),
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
            &performance(*rehearsal, unlocking),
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

/// `atomos admin add`: the one `words` names, with the project it names or
/// the one in the working directory, admitted to what `appointing` grants,
/// by the key given or the one `fingerprint` vouches for -- under an
/// owner's signature, or, for `recovery`, the recovery key's, its words
/// typed or read from the file `recovery_key` names; every secret by
/// `asking`.
fn admitted(
    words: &[String],
    (appointing, key, fingerprint): (&AppointingArguments, Option<&str>, &[String]),
    (recovery, recovery_key): (bool, &crate::command_line::arguments::RecoveryKeyReading),
    asking: vault::Asking,
    output: &Output,
) -> Result<(), Error> {
    let (config, words) = reading::with_words(words, 1)?;
    let granting = admin::Granting::from(appointing);
    if recovery {
        // clap gives --recovery-key-file only beside --recovery.
        return admin::recovery::admitted(
            &config,
            &words[0],
            (key, fingerprint),
            granting,
            &asking.reading(recovery_key),
            output,
        );
    }
    admin::add(
        &config,
        &words[0],
        (key, fingerprint),
        granting,
        &asking,
        output,
    )
}

/// `atomos vault <verb>`: each verb, with the project it names -- by its
/// file, its directory or one of its machines' -- or the one in the working
/// directory; `yes` where nobody is there, and `named` the name `--yes` was
/// given, which confirms a machine's vault deleted; the passphrase that
/// opens the vault named by `--passphrase-file`, or typed (CLI-030).
fn secrets(
    what: &Secrets,
    (yes, named): (bool, Option<&str>),
    output: &Output,
) -> Result<(), Error> {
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
            vault::delete(&config, &words[0], named, &asking(unlocking), output)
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
    wanted: Wanted,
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
    let (carried, opened) = vault::BuiltWith::after_a_build(made.vault.as_ref(), &beside);
    let tested = match wanted {
        Wanted::ATest(preview) => testing::after_a_build(
            &made.uki,
            (place.file(), place.home()),
            &testing::Asked {
                memory: None,
                preview,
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
    let tested = tested(&places, arguments, &asking, output);
    reading::remind(output, &reminders);
    tested
}

/// [`test()`] of the machines `places` are, as `arguments` ask.
fn tested(
    places: &[reading::Place],
    arguments: &TestArguments,
    asking: &vault::Asking,
    output: &Output,
) -> Result<(), Error> {
    let TestArguments {
        memory,
        cache,
        cache_size,
        programs,
        report,
        leave_out,
        unbroken,
        vault,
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
        preview: testing::Preview::of(arguments),
        recording: recording.as_ref(),
        declared: testing::Declared::default(),
        vault: vault.as_deref().map(vault::BuiltWith::File),
        opened: None,
        root: keys.as_deref(),
        asking,
        breaking,
        left_out: leave_out,
        unbroken,
        borrowed: peer,
        building: Where {
            output: None,
            programs: crate::shipped::Directory::of(programs),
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
/// whenever they are written (decision 0071): `day`, where this program
/// knows it.
fn manual(directory: &Path, day: Option<&str>) -> Result<(), Error> {
    let date = day.context(
        "this program does not know the commit it was built from, and its manual pages are \
         dated by that commit's day: build it with ATOMOS_COMMIT and ATOMOS_COMMIT_DATE stated, \
         as ci/revision.py computes them (decision 0068)",
    )?;
    pages_into(directory, date)
}

/// The manual pages of every command, dated `date`, written into
/// `directory`, which is there: one file per page, named as `man` looks
/// for it.
///
/// # Errors
///
/// `directory` is no directory, or a page cannot be written.
fn pages_into(directory: &Path, date: &str) -> Result<(), Error> {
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
    cache_under(Directories::of_this_process().atomos(Base::Cache))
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

/// [`default_cache`], atomos's own directory beneath the user's cache
/// directory (`atomos_directories::Directories::atomos`), where one is
/// known: the root of all four -- `steps`, `blobs`, `packages`, `sandbox` --
/// which the cache and the sandbox name for themselves.
fn cache_under(store: Result<PathBuf, atomos_directories::Error>) -> Result<PathBuf, Error> {
    store.context("this user's cache is nowhere atomos knows of; --cache names a directory for it")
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
        from_record,
        locked,
        recipes_only,
        unlocking,
    } = asked
    else {
        anyhow::bail!("atomos build was not asked for");
    };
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
                            programs: crate::shipped::Directory::of(programs),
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
                        Wanted::ATest(None)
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
    /// Where atomos's own programs for the image are, with the atomos
    /// Manual and the atomos Desktop.
    pub(crate) programs: crate::shipped::Directory<'a>,
    /// The cache.
    pub(crate) cache: Option<&'a PathBuf>,
    /// How much it may keep, where `--cache-size` said.
    pub(crate) cache_size: Option<u64>,
    /// The cryptographic material kept between builds.
    pub(crate) keys: Option<&'a PathBuf>,
    /// The settings of the one machine the image is for.
    pub(crate) settings: Option<&'a PathBuf>,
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
pub(crate) enum Wanted {
    /// The image.
    WhatShips,
    /// The image, then its test -- with the daemon a test lays over it, from
    /// where atomos's programs are, and the atomos Network Manager in place
    /// of NetworkManager where the test asks for its preview
    /// ([`testing::Preview`], decision 0338).
    ATest(Option<testing::Preview>),
}

impl Wanted {
    /// What owns the image's interfaces: the atomos Network Manager where a
    /// test asks for its preview, NetworkManager everywhere else.
    pub(crate) const fn subsystem(self) -> atomos_config::machine::Subsystem {
        match self {
            Self::ATest(Some(_)) => atomos_config::machine::Subsystem::AtomosNetworkManager,
            Self::ATest(None) | Self::WhatShips => {
                atomos_config::machine::Subsystem::NetworkManager
            }
        }
    }
}

#[cfg(test)]
mod tests {
    //! What this program reads and refuses itself: the commands and caches
    //! it is handed.

    use atomos_directories::{Base, Directories, Variable};

    use super::{built, cache_root, cache_under, manual, pages_into, said_refused};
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
        let asked = crate::testing::Preview::of(&previewed);
        assert_eq!(
            super::Wanted::ATest(asked).subsystem(),
            Subsystem::AtomosNetworkManager
        );
        assert_eq!(
            super::Wanted::ATest(None).subsystem(),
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

    /// `atomos manual` writes every command's page, dated by
    /// the day it is given, into a directory that is there (decision 0071).
    /// Technique: partition of the place -- a directory, a file, a page's
    /// name taken by a directory. Oracle: `man::pages` for the same grammar,
    /// version and day, byte for byte; the refusals name the place.
    #[test]
    fn the_manual_pages_are_written_whole_into_a_directory_or_refused_naming_where() {
        let directory = tempfile::Builder::new()
            .prefix("atomos-manual-pages-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = directory.path();
        let pages = crate::man::pages(
            &crate::command_line::command(),
            env!("CARGO_PKG_VERSION"),
            "2026-12-24",
        );
        let written_into = at.join("pages");
        std::fs::create_dir(&written_into).expect("made");
        pages_into(&written_into, "2026-12-24").expect("written");
        for (name, page) in &pages {
            assert_eq!(
                &std::fs::read(written_into.join(name)).expect("written"),
                page,
                "{name}"
            );
        }
        assert_eq!(
            std::fs::read_dir(&written_into).expect("listed").count(),
            pages.len()
        );
        // A file is no directory to write them into.
        let file = at.join("a-file");
        std::fs::write(&file, "").expect("written");
        assert_eq!(
            pages_into(&file, "2026-12-24")
                .expect_err("no directory")
                .to_string(),
            format!(
                "writing the manual pages into {}: it is no directory",
                file.display()
            )
        );
        // A page whose name a directory has taken is not written over it.
        let taken = at.join("taken");
        let (first, _) = pages.first_key_value().expect("a page");
        std::fs::create_dir_all(taken.join(first)).expect("made");
        assert_eq!(
            pages_into(&taken, "2026-12-24")
                .expect_err("taken")
                .to_string(),
            format!("writing the manual page {}", taken.join(first).display())
        );
    }

    /// `atomos manual` dates its pages by the day of the commit the
    /// program was built from, and refuses to write any where the program
    /// does not know it (decisions 0068, 0071). Technique: partition -- the
    /// day known, or not. Oracle: `man::pages` for that day, byte for
    /// byte; the refusal names what to state.
    #[test]
    fn the_manual_pages_are_dated_by_the_commit_s_day_or_not_written() {
        let directory = tempfile::Builder::new()
            .prefix("atomos-manual-dated-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = directory.path();
        let refused = format!("{:#}", manual(at, None).expect_err("no day"));
        assert!(
            refused.contains("build it with ATOMOS_COMMIT and ATOMOS_COMMIT_DATE stated"),
            "{refused}"
        );
        assert_eq!(std::fs::read_dir(at).expect("listed").count(), 0);
        manual(at, Some("2026-12-24")).expect("written");
        let pages = crate::man::pages(
            &crate::command_line::command(),
            env!("CARGO_PKG_VERSION"),
            "2026-12-24",
        );
        for (name, page) in &pages {
            assert_eq!(
                &std::fs::read(at.join(name)).expect("written"),
                page,
                "{name}"
            );
        }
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
        // and an option of an image beside it, refused. Oracle: the manual's "What a build
        // delivers", "Its recipes alone":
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
            cache_under(directories.atomos(Base::Cache))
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
