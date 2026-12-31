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
use atomos_engine::actions::Seat;
use atomos_modulekit::proofs::Kept;
use atomos_modulekit::sources::Sources;
use atomos_output::{Output, say};

use crate::command_line::arguments::{
    Administrators, Admitted, Cli, Command, Devices, InitArguments, Modules, Refusals, Report,
    Secrets, Serving, ShellName, SshHosts, TestArguments, Tunnelling, Vpns,
};
use crate::{
    admin, approve, assignment, brake, build, cache, derived, dns, doctor, init, install,
    installer, journal, key, ledger, lock, machine, module, publish, reading, recipes, register,
    restore, sarif, scan, ssh_hosts, testing, together, validate, vault, vpn,
};

/// The atomos Network Manager's preview, which only a test's arguments
/// make (decision 0338).
pub use crate::testing::Preview;

/// The command `cli` names, run, every word said through `output`: the
/// status `atomos` exits with.
pub fn run(cli: &Cli, output: &Output) -> ExitCode {
    let code = match begun(cli, output).and_then(|()| dispatched(cli, output)) {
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
    };
    // Then, once, how to read on about every finding it said (roadmap
    // M14.8): its identifiers, and where each one's page is.
    output.read_on();
    code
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

/// What atomos does before it reads a word: refused first, where it is
/// refused ([`refused_unread`]), and only then, started as the scan's
/// reader of its feeds, that reader ([`atomos_scan::confined::entered`]),
/// which takes its request and readies its digest before it confines
/// itself -- so that under the sandbox's profile no entry but the inside of
/// a sandbox does anything before the refusal (REQ-SEC-11). Neither starts
/// a thread, so the reader still confines itself with one. `None` where
/// atomos goes on to read its words.
#[must_use]
pub fn before_the_words(first: Option<&std::ffi::OsStr>) -> Option<ExitCode> {
    refused_or_entered(refused_unread(first), atomos_scan::confined::entered)
}

/// `refused`, where atomos is refused; else what `entered` does, the
/// scan's reader's entry, which returns where this is not the reader.
fn refused_or_entered(refused: Option<ExitCode>, entered: impl FnOnce()) -> Option<ExitCode> {
    if refused.is_some() {
        return refused;
    }
    entered();
    None
}

/// The display a command speaks on ([`Output::new`]), its thread -- the
/// clock of a running step -- started apart from the terminal's signals
/// ([`atomos_tui::apart`]), so that a secret's prompt is the thread that
/// takes them (REQ-VAULT-370). A mask that cannot be changed starts no
/// thread: the display goes on unturned, as where the system gives none.
#[must_use]
pub fn display(verbose: bool) -> Output {
    Output::new(verbose).threads_started_by(|start| {
        // Refused before anything was started: a status line is no reason
        // to stop a command.
        drop(atomos_tui::apart(start));
    })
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
    // Nor does the signer beside a build, which takes what the build handed
    // it on its one thread.
    if !matches!(cli.command, Command::Sandbox { .. } | Command::Signer(_)) {
        timed(output)?;
        crate::events::listen(output);
    }
    Ok(())
}

/// The command's timeline, written into the file `ATOMOS_TIMINGS` names,
/// where it names one (roadmap M15.49): every step of every route and the
/// spans of atomos's own, in the Trace Event Format, for `cargo xtask
/// scenario verify` and for whoever opens it in a trace viewer. Read once, here, before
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
/// `atomos scan`, whose exit says whether a finding holds an image back, and
/// `atomos journal verify` and `atomos ledger list`, whose exits say what
/// holds and what has no verdict yet.
fn dispatched(cli: &Cli, output: &Output) -> Result<ExitCode, Error> {
    // The processor first, before anything is read or written: below the
    // baseline every program of atomos stops without a word, so this one
    // says why while it still can (decision 0301).
    atomos_hardware::level::held(&atomos_hardware::cpuid::Features::detected())?;
    // The velocity brake's alerts, before anything a command says (decision
    // 0097) -- but for what only a build or the shell runs.
    if !matches!(
        cli.command,
        Command::Sandbox { .. } | Command::Signer(_) | Command::Completion { .. }
    ) {
        brake::alerts_first(output);
    }
    named_only_where_a_name_confirms(cli)?;
    let yes = cli.unattended();
    let ran = match &cli.command {
        Command::Validate {
            config,
            expectations,
            plan,
            settings,
            report,
        } => sarif::reported(
            (
                sarif::Command::new("validate", config.as_deref()),
                findings_asked(report, None)?,
                output,
            ),
            |findings| match config {
                // Machines' settings alone: no configuration's findings.
                None if !settings.is_empty() => {
                    machine::checked_each(settings, (*expectations, *plan), output)
                }
                _ => validate::every(
                    config.as_deref(),
                    (*expectations, *plan),
                    settings,
                    (output, findings),
                ),
            },
        ),
        Command::Installer { what } => installer::command(what, (yes, cli.yes_to()), output),
        asked @ Command::Install { .. } => install::command(asked, yes, output),
        asked @ Command::Build {
            config,
            for_a_test,
            report,
            ..
        } => sarif::reported(
            (
                sarif::Command::new("build", config.as_deref()),
                findings_asked(report, Some(*for_a_test))?,
                output,
            ),
            |findings| built(asked, (yes, findings), output),
        ),
        Command::Test(arguments) => test(arguments, yes, output),
        Command::Completion { shell } => {
            completion(*shell);
            Ok(())
        }
        Command::Vault { what } => secrets(what, (yes, cli.yes_to()), output),
        Command::Admin { what } => administrators(what, yes, output),
        Command::Key { what } => key::command(what, yes, output),
        Command::Ssh { what } => ssh_hosts(what, output),
        Command::Vpn { what } => vpn_command(what, yes, output),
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
        Command::Signer(arguments) => crate::signer::serve(arguments),
        Command::Cache { what } => cache::command(what, output),
        Command::Journal { what } => {
            let crate::command_line::arguments::Journals::Verify(verify) = what;
            let asking = vault::Asking::new(yes, &verify.unlocking);
            return journal::command(what, &asking, output);
        }
        Command::Lock { what } => return lock::command(what, yes, output),
        Command::Ledger { what } => return ledger::command(what, output),
        Command::Scan(arguments) => return scan::command(arguments, output),
        Command::Doctor(arguments) => return doctor::command(arguments, output),
        Command::Diff(arguments) => crate::diff::command(arguments, output),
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

/// `atomos vpn <verb>`: a device let into a network of the project named,
/// or the one in the working directory.
fn vpn_command(what: &Vpns, yes: bool, output: &Output) -> Result<(), Error> {
    match what {
        Vpns::Add {
            name,
            network,
            address,
            tunnel,
            key,
            preshared_key,
            project,
            rehearsal,
            unlocking,
        } => vpn::add(
            &reading::found(project.project.as_deref())?,
            &vpn::Adding {
                name,
                network,
                address: address.as_deref(),
                tunnel: tunnel.map(|tunnel| match tunnel {
                    Tunnelling::Split => atomos_config::schema::wireguard::Tunnel::Split,
                    Tunnelling::Full => atomos_config::schema::wireguard::Tunnel::Full,
                }),
                key: key.as_deref(),
                preshared: preshared_key.as_deref(),
            },
            rehearsal.dry_run,
            &vault::Asking::new(yes, unlocking),
            output,
        ),
        Vpns::Remove {
            name,
            network,
            project,
            rehearsal,
            unlocking,
        } => vpn::remove(
            &reading::found(project.project.as_deref())?,
            &vpn::Removing { name, network },
            rehearsal.dry_run,
            &vault::Asking::new(yes, unlocking),
            output,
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
        SshHosts::Add {
            project,
            rehearsal,
            unlocking,
        } => crate::ssh_agent::add(
            &reading::found(project.project.as_deref())?,
            rehearsal.dry_run,
            &vault::Asking::new(false, unlocking),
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
                &vault::Performance::of(act.rehearsal, confirming.0, &act.unlocking),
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
        &vault::Performance::of(act.rehearsal, confirming.0, &act.unlocking),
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
            unlocking,
        } => {
            let (config, words) = reading::with_words(words, 1)?;
            admin::init(
                &config,
                (&words[0], mail.as_deref()),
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
            statement,
            project,
            because,
            rehearsal,
            unlocking,
        } => {
            let project = reading::found(project.project.as_deref())?;
            let performance = vault::Performance::of(*rehearsal, yes, unlocking);
            if let Some(statement) = statement {
                brake::confirmed(&project, (statement, because), &performance, output)
            } else {
                let name = name.as_deref().context(
                    "`atomos admin confirm` names the administrator the recovery key admitted, \
                     or the acts past a limit by `--statement`",
                )?;
                admin::recovery::confirmed(&project, (name, because), &performance, output)
            }
        }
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
            &vault::Performance::of(*rehearsal, yes, unlocking),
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
/// directory; `yes` where nobody is there, and `named` the name `--yes` was
/// given, which confirms a machine's vault deleted; the passphrase that
/// opens it named by `--passphrase-file`, or typed (CLI-030).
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
        Secrets::Restore {
            project,
            rehearsal,
            unlocking,
        } => vault::written::restore(
            &found(&project.project)?,
            *rehearsal,
            &asking(unlocking),
            output,
        ),
        Secrets::Accept { project, rehearsal } => {
            vault::written::accept(&found(&project.project)?, *rehearsal, output)
        }
        Secrets::List { config } => vault::list(&found(config)?, output),
    }
}

/// Each of `machines` built by `making` at once ([`together::at_once`]),
/// each by its own settings file, and then handed to `tested` in turn
/// ([`each_tested`]): two steps of one machine -- the machine its test is
/// handed is the one its build was, its settings with it, and what that
/// build made.
fn each_built_then_tested<T: Send>(
    machines: &[assignment::Assigned<'_>],
    making: &(dyn Fn(assignment::Assigned<'_>, &Seat<'_>) -> Result<T, Error> + Sync),
    tested: impl FnMut(assignment::Assigned<'_>, &T) -> Result<(), Error>,
    output: &Output,
) -> Result<(), Error> {
    each_tested(
        machines,
        together::at_once(machines, making, output),
        tested,
    )
}

/// What `atomos build` tests each machine it built by, for `--test`
/// (Q-185): where it built, what it was asked for, the recording, what is
/// left out, how a passphrase is asked, and the command's one store of the
/// firewall's proofs.
struct Testing<'a> {
    asked: &'a Where<'a>,
    wanted: Wanted,
    recording: Option<&'a testing::record::Recording>,
    left_out: &'a [crate::command_line::arguments::LeftOut],
    asking: &'a vault::Asking,
    proofs: &'a atomos_modulekit::proofs::Kept,
    output: &'a Output,
}

/// What `made` made of each of `machines`, in the project's order -- every
/// machine built first, at once -- each handed to `tested` in turn with
/// its settings: the first failure, or what `made` failed with.
fn each_tested<T>(
    machines: &[assignment::Assigned<'_>],
    made: Result<Vec<T>, Error>,
    mut tested: impl FnMut(assignment::Assigned<'_>, &T) -> Result<(), Error>,
) -> Result<(), Error> {
    (machines.iter().zip(&made?)).try_for_each(|(machine, made)| tested(*machine, made))
}

impl Testing<'_> {
    /// `atomos build`: for `--test`, the test of the image `made` of
    /// `machine` (Q-185). Every warning of the build at the end of
    /// everything the command says, after the test, whether it passed or
    /// not.
    fn tested(&self, machine: assignment::Assigned<'_>, made: &build::Made) -> Result<(), Error> {
        let place = machine.place();
        let Self {
            asked,
            wanted,
            recording,
            left_out,
            asking,
            proofs,
            output,
        } = *self;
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
                    project_keys: Some(&place.shared_keys()),
                    asking,
                    proofs,
                    breaking: !left_out
                        .contains(&crate::command_line::arguments::LeftOut::Breaking),
                    left_out,
                    unbroken: &[],
                    warn: None,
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
}

/// `atomos test <file>`: an image, or a configuration whose image is built
/// first, booted beside the prober and asked every claim it carries.
#[expect(
    clippy::disallowed_methods,
    reason = "atomos test builds each machine it boots: its reading takes the build's grant (R139-7)"
)]
fn test(arguments: &TestArguments, yes: bool, output: &Output) -> Result<(), Error> {
    let TestArguments {
        file,
        leave_out,
        unbroken,
        ..
    } = arguments;
    // One asker for the command: the project's vault's passphrase, asked
    // once for every machine it builds; and, for an image whose vault opens
    // at boot, what opens the vault --vault names -- a project's by the
    // administrator's key, any other by its own passphrase
    // ([`vault::opening_for_a_test`]) -- whose source is checked before
    // anything is built.
    let asking = vault::Asking::new(yes, &arguments.unlocking)
        .opening_a_vault(arguments.vault_passphrase_file.as_deref());
    let named = arguments
        .vault
        .as_deref()
        .map(|named| (named, vault::opening_for_a_test(named)));
    if let Some((_, opening)) = named {
        asking.before_opening(&[opening])?;
    }
    let breaking = !leave_out.contains(&crate::command_line::arguments::LeftOut::Breaking);
    if !breaking && !unbroken.is_empty() {
        anyhow::bail!(
            "--unbroken names claims the breaking run does not break, and --leave-out breaking \
             leaves the run out: give one or the other"
        );
    }
    sarif::reported(
        (
            sarif::Command::new("test", file.as_deref()),
            findings_asked(&arguments.report, Some(true))?,
            output,
        ),
        |findings| {
            // A file a build wrote beside the image is no image: the image is
            // named before anything is read.
            if let Some(file) = file.as_deref() {
                testing::beside_its_uki(file)?;
            }
            // Whoever builds an image runs the commands its variables name:
            // the grant is taken before the project is read (R139-7).
            let reading::Located {
                places, reminders, ..
            } = reading::located_with(file.as_deref(), build::granted(build::Building::Test))?;
            sarif::located(findings, &places);
            // Whether what the test's builds open can be opened, said before
            // the first step (REQ-VAULT-241): one machine of a project of
            // several is tested beside every other, each built
            // ([`tested_as_asked`]).
            let beside = match places.as_slice() {
                [reading::Place::Machine { project, .. }] => reading::places(Some(project.file()))?,
                _ => Vec::new(),
            };
            let built = if beside.is_empty() { &places } else { &beside };
            let mut opening = derived::opening(built, arguments.keys.as_deref())?;
            asking.before_opening(&opening)?;
            opening.extend(named.map(|(_, opened)| opened));
            // The administrator's passphrase read here, on the thread a
            // prompt is safe on: the machines are built at once, each on a
            // thread of its own ([`crate::together::at_once`]).
            if opening.contains(&vault::Opening::AdministratorKey) {
                vault::asked_for_opening(&asking)?;
            }
            // The copied vault's passphrase read once, here, on the thread
            // a prompt is safe on: the machines are tested side by side,
            // each opening its copy with it.
            let copied = named.and_then(|(named, opened)| {
                (opened == vault::Opening::CopiedVault).then_some(named)
            });
            asking.vault_passphrase_kept_where(copied)?;
            let tested = tested(&places, arguments, &asking, (output, findings));
            reading::remind(output, &reminders);
            tested
        },
    )
}

/// [`test()`] of the machines `places` are, as `arguments` ask, the
/// findings of what it builds kept in `findings` where a report of them is
/// asked for.
fn tested(
    places: &[reading::Place],
    arguments: &TestArguments,
    asking: &vault::Asking,
    (output, findings): (&Output, Option<&sarif::Findings>),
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
        parallel,
        field_version,
        warn,
        ..
    } = arguments;
    let breaking = !leave_out.contains(&crate::command_line::arguments::LeftOut::Breaking);
    let recording = testing::recording(report, *coverage)?;
    let project_keys = testing::image_s_project_keys(keys.as_ref());
    // One store of the proofs of the firewall's rulesets for the command,
    // for every machine it builds (D-20261230-0330).
    let proofs = atomos_modulekit::proofs::Kept::new();
    let asked = testing::Asked {
        memory: *memory,
        preview: testing::Preview::of(arguments),
        recording: recording.as_ref(),
        declared: testing::Declared::default(),
        vault: vault.as_deref().map(vault::BuiltWith::File),
        opened: None,
        root: keys.as_deref(),
        // An image's: the one above `--keys`. A configuration's machine is
        // tested with its own project's, once it is known which it is
        // (`testing::Built::tested`).
        project_keys: project_keys.as_deref(),
        asking,
        proofs: &proofs,
        breaking,
        left_out: leave_out,
        unbroken,
        warn: warn.as_deref(),
        borrowed: peer,
        building: Where {
            output: None,
            programs: crate::shipped::Directory::of(programs),
            cache: cache.as_ref(),
            cache_size: *cache_size,
            keys: keys.as_ref(),
            findings,
        },
        neighbours: &[],
        found: testing::Found::default(),
        // A configuration's own, where its image is built for the test; an
        // image tested as it is has none.
        sources: None,
        coverage: *coverage,
        measured: None,
    };
    let tested = if *field_version {
        at_their_field_versions(places, (&asked, settings), output)
    } else {
        tested_as_asked(places, (&asked, settings, *parallel), asking, output)
    };
    testing::recorded(recording.as_ref(), (tested, places))
}

/// [`tested()`] of the machines `places` are at the versions they run in the
/// field (`--field-version`): each alone, in turn, as `asked`, bound by the
/// settings file of `settings` that names it -- the first refusal or failure
/// said.
fn at_their_field_versions(
    places: &[reading::Place],
    (asked, settings): (&testing::Asked<'_>, &[PathBuf]),
    output: &Output,
) -> Result<(), Error> {
    let assignment = assignment::assigned(places, settings)?;
    for machine in assignment.each() {
        let named = match machine.place() {
            reading::Place::Machine { name, .. } => Some(name.as_str()),
            reading::Place::File(_) => None,
        };
        let found = testing::Found {
            named,
            class: false,
        };
        testing::at_its_field_version(machine, &testing::Asked { found, ..*asked }, output)?;
    }
    Ok(())
}

/// [`tested()`] of the machines `places` are, as `asked`, each bound by the
/// settings file of `settings` that names it ([`assignment::assigned`]): a
/// project's together, each beside the others, at most `parallel` of their
/// tests at once; one machine of a project beside the rest of it; and each
/// other alone.
fn tested_as_asked(
    places: &[reading::Place],
    (asked, settings, parallel): (
        &testing::Asked<'_>,
        &[PathBuf],
        Option<std::num::NonZeroUsize>,
    ),
    asking: &vault::Asking,
    output: &Output,
) -> Result<(), Error> {
    // Several machines of a project: booted together, each beside the
    // others -- each one's settings matched to it, and what the project
    // derives made, before the first is built, so that none is built before
    // the root it trusts is there.
    if places.len() > 1
        && places
            .iter()
            .all(|place| matches!(place, reading::Place::Machine { .. }))
    {
        let assignment = assignment::assigned(places, settings)?;
        derived::for_the_project(places, asking, output)?;
        return testing::project(&assignment, (None, parallel), asked, output);
    }
    // One machine of a project of several: tested as the project's test
    // tests it, with the others booted beside it -- what it is to reach of
    // them is there to be reached, each bound by its own settings.
    if let [reading::Place::Machine { project, name, .. }] = places {
        let every = project.places();
        if every.len() > 1 {
            let assignment = assignment::assigned(&every, settings)?;
            derived::for_the_project(&every, asking, output)?;
            // Its test alone: nothing runs beside it for a number to bound.
            return testing::project(&assignment, (Some(name), None), asked, output);
        }
    }
    let assignment = assignment::assigned(places, settings)?;
    for machine in assignment.each() {
        let named = match machine.place() {
            reading::Place::Machine { name, .. } => Some(name.as_str()),
            reading::Place::File(_) => None,
        };
        let found = testing::Found {
            named,
            class: false,
        };
        testing::test(machine, &testing::Asked { found, ..*asked }, output)?;
    }
    Ok(())
}

/// The file `reports` asks the findings to be written to, as SARIF, where
/// they ask: the reports of a test refused unless `test` says which
/// command's test writes them -- `atomos build` without `--test` and
/// `atomos validate` run none.
///
/// # Errors
///
/// A report of a test asked of a command that runs none, and the findings
/// asked twice.
fn findings_asked(
    reports: &[Report],
    test: Option<bool>,
) -> Result<Option<&std::path::Path>, Error> {
    if let Some(report) = reports.iter().find(|report| !report.format.of_findings()) {
        anyhow::ensure!(
            test == Some(true),
            "--report {}={} is a report of a test, and {}: --report sarif=<file> writes the \
             findings{}",
            report.format.word(),
            report.file.display(),
            match test {
                None => "atomos validate runs none",
                Some(_) => "atomos build runs one only with --test",
            },
            match test {
                None => "",
                Some(_) => ", with or without --test",
            },
        );
    }
    let mut findings = reports.iter().filter(|report| report.format.of_findings());
    let first = findings.next();
    if let (Some(first), Some(second)) = (first, findings.next()) {
        anyhow::bail!(
            "--report sarif= is given twice, {} and {}: the findings are written once",
            first.file.display(),
            second.file.display()
        );
    }
    Ok(first.map(|report| report.file.as_path()))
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

/// The directory a cache of made keys or seeds is kept in, `place` named
/// for what it holds: the files of its set, in the order their maker makes
/// them, and the revision of their form, digested into the name. A cache an
/// older tree made of another set, or of another form, lies under another
/// name and is never met: what one tree makes there, another never reads
/// as a set it lacks a part of (the prober's keys once they were four, the
/// acceptance tests' administrator key once it had a seed).
#[must_use]
pub fn named_for(place: &Path, holds: &[&str], revision: u32) -> PathBuf {
    let mut what = format!("form {revision}\n");
    for file in holds {
        what.push_str(file);
        what.push('\n');
    }
    let digest = atomos_cryptography::digest::content(what.as_bytes());
    let mut name = place.as_os_str().to_owned();
    name.push("-");
    name.push(atomos_hexadecimal::encode(
        digest.get(..8).unwrap_or(&digest),
    ));
    PathBuf::from(name)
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
        &init::Facts {
            organisation: arguments.organisation.as_deref(),
            title: arguments.title.as_deref(),
            people: arguments.people,
        },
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

/// What a command that builds several machines at once asks before the
/// first is built: whether what their builds open can be opened
/// (REQ-VAULT-241); what the project derives, made first, so that none is
/// built before the root it trusts is there; and the administrator's
/// passphrase, read here on the command's thread, where a prompt may be --
/// the machines are built each on a thread of its own
/// ([`crate::together::at_once`]). Nothing where it builds one machine,
/// whose build says what it opens itself.
///
/// # Errors
///
/// What [`derived::opening`], [`vault::Asking::before_opening`],
/// [`derived::for_the_project`] and [`vault::asked_for_opening`] refuse.
fn before_the_machines(
    places: &[reading::Place],
    keys: Option<&Path>,
    asking: &vault::Asking,
    output: &Output,
) -> Result<(), Error> {
    // One machine's build says what it opens itself ([`build::build`]).
    if places.len() < 2 {
        return Ok(());
    }
    let opening = derived::opening(places, keys)?;
    asking.before_opening(&opening)?;
    derived::for_the_project(places, asking, output)?;
    if opening.contains(&vault::Opening::AdministratorKey) {
        vault::asked_for_opening(asking)?;
    }
    Ok(())
}

/// `atomos build`: every machine `asked` names built, at once
/// ([`each_built_then_tested`]), and then each tested in turn where it asks for that
/// -- with the reminders reading the configuration gave said either way, and
/// its findings kept in `findings` where a report of them is asked for.
#[expect(
    clippy::disallowed_methods,
    reason = "atomos build: its reading takes the build's grant (R139-7)"
)]
fn built(
    asked: &Command,
    (yes, findings): (bool, Option<&sarif::Findings>),
    output: &Output,
) -> Result<(), Error> {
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
    // Whoever builds an image runs the commands its variables name: the
    // grant is taken before the project is read (R139-7).
    let (commands, config) = (build::granted(build::Building::Build), config.as_deref());
    // A record is read before the project, whose every file is then
    // resolved as the record names its variables (Q-328).
    let recorded = from_record
        .as_deref()
        .map(build::recorded_from)
        .transpose()?;
    let reading::Located {
        places, reminders, ..
    } = match &recorded {
        Some(recorded) => reading::located_from(config, recorded.variables.clone(), commands)?,
        None => reading::located_with(config, commands)?,
    };
    sarif::located(findings, &places);
    let record = from_record
        .as_deref()
        .zip(recorded.as_ref())
        .map(|(path, recorded)| Record { path, recorded });
    if *recipes_only {
        return recipes_built(&places, (cache.as_ref(), *fresh), &reminders, output);
    }
    one_machine_where_asked(places.len(), named.is_some(), from_record.is_some())?;
    // Each machine's settings file, matched to it before anything is made.
    let assignment = assignment::assigned(&places, settings)?;
    // What is proprietary in an image, said once for the command, before
    // its first machine is read.
    build::proprietary_said(output);
    let asked = Where {
        output: named.as_ref(),
        programs: crate::shipped::Directory::of(programs),
        cache: cache.as_ref(),
        cache_size: *cache_size,
        keys: keys.as_ref(),
        findings,
    };
    let wanted = Wanted::asked(*for_a_test);
    // What every machine reads that this computer provides, each input
    // not there said at once with what provides it, before anything is
    // asked, made, brought up to date, built or collected -- after what
    // the build is refused for whatever it builds, which each machine's
    // build says again before it reads anything.
    build::before_anything()?;
    build::provided::every_machine(&places, (&asked, wanted))?;
    // One asker for the command -- the project's vault's passphrase, asked
    // once for every machine it builds -- and one store of the proofs of
    // the firewall's rulesets, for every machine it builds (D-20261230-0330).
    let (asking, proofs) = (vault::Asking::new(yes, unlocking), Kept::new());
    // What is asked and made before the first machine ([`before_the_machines`]).
    before_the_machines(&places, keys.as_deref(), &asking, output)?;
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
            let inputs = Inputs {
                fresh: *fresh,
                record,
                lock: lock::Taken::of(*locked),
                commands,
            };
            let testing = Testing {
                asked: &asked,
                wanted,
                recording: recording.as_ref(),
                left_out: leave_out,
                asking: &asking,
                proofs: &proofs,
                output,
            };
            // Every machine built first, at once, each by its own settings;
            // then each tested in turn.
            let machines: Vec<_> = assignment.each().collect();
            each_built_then_tested(
                &machines,
                &|machine, seat| {
                    build::build(
                        machine,
                        (&asked, command),
                        inputs,
                        wanted,
                        (output, &asking, &proofs),
                        (build::Afterwards::Told, Some(seat)),
                    )
                },
                |machine, made| testing.tested(machine, made),
                output,
            )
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
    /// Where the findings it says are kept for their report, where one is
    /// asked for (`--report sarif=`).
    pub(crate) findings: Option<&'a sarif::Findings>,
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
    /// What it does with a variable's command: runs it, with the build's
    /// grant ([`build::granted`]) -- a command's output is an input like a
    /// package's version (§13).
    pub(crate) commands: atomos_engine::variables::Commands,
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
    /// project's lock list, which the build adds to -- each variable's
    /// command as `commands` says.
    pub(crate) const fn now(commands: atomos_engine::variables::Commands) -> Inputs<'static> {
        Inputs {
            fresh: false,
            record: None,
            lock: lock::Taken::Kept,
            commands,
        }
    }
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
    /// What `atomos build` is asked for: the image, and its test where
    /// `--test` asks for one (no preview: `atomos test` alone asks that).
    pub(crate) const fn asked(for_a_test: bool) -> Self {
        if for_a_test {
            Self::ATest(None)
        } else {
            Self::WhatShips
        }
    }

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

    use std::num::NonZeroU64;

    use atomos_directories::{Base, Directories, Variable};

    use super::{
        built, cache_root, cache_under, each_tested, findings_asked, named_for,
        one_machine_where_asked, refused_or_entered, said_refused,
    };
    use crate::command_line::arguments::{Report, ReportFormat, a_cache_size, a_memory_size};

    /// A cache of made keys is named for its set and its form's revision:
    /// the same set the same name, beside the place it names; another set
    /// -- one key more, as the prober's when its second PCR policy key
    /// came -- or another revision, another name, so a cache of the older
    /// set is never taken for the newer. Technique: equivalence classes --
    /// the same set, a set with one more file, the same set reordered, and
    /// another revision. Oracle: specification (the name is the digest of
    /// the set and the revision, in the order the maker makes them).
    #[test]
    fn a_cache_of_made_keys_is_named_for_its_set_and_its_form() {
        let place = std::path::Path::new("/cache/prober/prober.atomos.keys");
        let three = ["secure-boot-db.key", "secure-boot-db.crt", "pcr-policy.key"];
        let four = [
            "secure-boot-db.key",
            "secure-boot-db.crt",
            "pcr-policy.key",
            "pcr-policy-ready.key",
        ];
        let named = named_for(place, &four, 1);
        assert_eq!(
            named,
            named_for(place, &four, 1),
            "the same set, the same name"
        );
        assert_eq!(named.parent(), place.parent(), "beside the place it names");
        let name = named
            .file_name()
            .and_then(|name| name.to_str())
            .expect("a name");
        let digest = name
            .strip_prefix("prober.atomos.keys-")
            .expect("the place's name, then the digest");
        assert_eq!(digest.len(), 16);
        assert!(
            digest.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "{name}"
        );
        assert_ne!(named, named_for(place, &three, 1), "a key more");
        assert_ne!(named, named_for(place, &four, 2), "another form");
        let reordered = [
            "secure-boot-db.crt",
            "secure-boot-db.key",
            "pcr-policy.key",
            "pcr-policy-ready.key",
        ];
        assert_ne!(
            named,
            named_for(place, &reordered, 1),
            "another maker's order"
        );
        assert_ne!(named, place, "never the older name itself");
    }

    /// What names one machine's -- `--output` its files, `--from-record` its
    /// record -- is refused where more than one machine is built, and taken
    /// where one is. Technique: boundary over the count of machines, one and
    /// two, for each option and for neither. Oracle: the options' help,
    /// which says each names one machine's.
    #[test]
    fn what_names_one_machine_s_is_refused_where_more_are_built() {
        for (named, recorded) in [(false, false), (true, false), (false, true), (true, true)] {
            assert!(one_machine_where_asked(1, named, recorded).is_ok());
        }
        assert!(one_machine_where_asked(2, false, false).is_ok());
        let said = |named, recorded| {
            atomos_error::said(
                one_machine_where_asked(2, named, recorded)
                    .expect_err("two machines")
                    .as_ref(),
            )
        };
        let output = said(true, false);
        assert!(
            output.starts_with("--output names one machine's files, and this builds 2"),
            "{output}"
        );
        let record = said(false, true);
        assert!(
            record.starts_with("--from-record names one machine's record, and this builds 2"),
            "{record}"
        );
    }

    /// Verifies: REQ-CLI-131. Technique: boundary. Oracle: specification.
    #[test]
    fn the_findings_are_written_to_one_file_and_asked_twice_are_refused() {
        // What decides it: decision 0281, R9 -- a command writes its findings once, to the file
        // `--report sarif=` names; two such files are refused before anything is read.
        let sarif = |file: &str| Report {
            format: ReportFormat::Sarif,
            file: std::path::PathBuf::from(file),
        };
        let once = [sarif("a.sarif")];
        assert_eq!(
            findings_asked(&once, Some(false)).expect("once"),
            Some(std::path::Path::new("a.sarif"))
        );
        assert_eq!(findings_asked(&[], None).expect("none"), None);
        let both = [sarif("a.sarif"), sarif("b.sarif")];
        let twice = findings_asked(&both, None);
        let why = atomos_error::said(twice.expect_err("twice").as_ref());
        assert!(why.contains("a.sarif and b.sarif"), "{why}");
    }

    /// Verifies: REQ-BUILD-741. Technique: partition. Oracle: specification.
    ///
    /// The machines `atomos build` built at once, each tested in turn in the
    /// project's order; the first test that fails stops the rest; a build
    /// that failed tests nothing and is what the command says.
    #[test]
    fn each_machine_built_at_once_is_tested_in_its_order_and_a_failed_build_tests_none() {
        let places: Vec<crate::reading::Place> = ["a", "b", "c"]
            .iter()
            .map(|name| crate::reading::Place::File(std::path::PathBuf::from(name)))
            .collect();
        let machines: Vec<_> = (places.iter())
            .map(crate::assignment::Assigned::unbound)
            .collect();
        let mut tested = Vec::new();
        each_tested(&machines, Ok(vec![1, 2, 3]), |machine, made| {
            tested.push((machine.place().file().display().to_string(), *made));
            Ok(())
        })
        .expect("every test passed");
        assert_eq!(
            tested,
            [
                ("a".to_owned(), 1),
                ("b".to_owned(), 2),
                ("c".to_owned(), 3)
            ]
        );
        let mut asked = 0;
        let failed = each_tested(&machines, Ok(vec![1, 2, 3]), |_, made| {
            asked += 1;
            anyhow::ensure!(*made != 2, "the second failed");
            Ok(())
        })
        .expect_err("a test failed");
        assert_eq!(
            (failed.to_string(), asked),
            ("the second failed".to_owned(), 2)
        );
        let unbuilt = each_tested(
            &machines,
            Err::<Vec<u8>, _>(anyhow::anyhow!("a build failed")),
            |_, _| panic!("nothing built is tested"),
        )
        .expect_err("the build's failure");
        assert_eq!(unbuilt.to_string(), "a build failed");
    }

    /// Verifies: REQ-BUILD-741, REQ-CONFIG-716. Technique: partition.
    /// Oracle: specification.
    ///
    /// Two machines of a project, each bound by a settings file of its own
    /// (given in the other order than the project's), built at once and
    /// then tested: each built once, by its own file, and each tested with
    /// that same file and what its own build made -- building and testing
    /// two steps of one machine, not two lists of machines.
    #[test]
    fn two_machines_with_settings_of_their_own_are_each_built_once_and_tested_by_them() {
        let directory = tempfile::tempdir().expect("a directory");
        let project = directory.path().join("project");
        std::fs::create_dir(&project).expect("made");
        std::fs::write(
            project.join(atomos_config::project::FILE),
            "name: test\nsites:\n  - name: here\n    timezone: UTC\nmachines:\n  - name: gw\n    \
             instances: one\n  - name: files\n    instances: one\n",
        )
        .expect("a project");
        for machine in ["gw", "files"] {
            std::fs::write(
                project.join(format!("{machine}.atomos.yaml")),
                "target: vm\n",
            )
            .expect("a machine");
        }
        atomos_config::recommended::write(&project).expect("its choices written");
        let own = |name: &str| directory.path().join(format!("{name}.settings.yaml"));
        for name in ["gw", "files"] {
            std::fs::write(own(name), format!("hostname: {name}\n")).expect("the settings");
        }
        let places = crate::reading::places(Some(&project)).expect("the project reads");
        let given = [own("files"), own("gw")];
        let assignment = crate::assignment::assigned(&places, &given).expect("assigned");
        let machines: Vec<_> = assignment.each().collect();
        let of = |machine: crate::assignment::Assigned<'_>| {
            (
                crate::testing::named(machine.place()),
                machine.settings().map(std::path::Path::to_path_buf),
            )
        };
        let built = std::sync::Mutex::new(Vec::new());
        let mut tested = Vec::new();
        super::each_built_then_tested(
            &machines,
            &|machine, _| {
                built.lock().expect("held").push(of(machine));
                Ok(of(machine))
            },
            |machine, made| {
                tested.push((of(machine), made.clone()));
                Ok(())
            },
            &atomos_output::Output::new(false),
        )
        .expect("built and tested");
        let mut built = built.into_inner().expect("held");
        built.sort();
        let gw = ("gw".to_owned(), Some(own("gw")));
        let files = ("files".to_owned(), Some(own("files")));
        assert_eq!(
            built,
            [files.clone(), gw.clone()],
            "each built once, by its own file"
        );
        assert_eq!(
            tested,
            [(gw.clone(), gw), (files.clone(), files)],
            "each tested in the project's order, by its own file and its own build"
        );
    }

    /// Verifies: REQ-BUILD-741. Technique: partition. Oracle: specification.
    ///
    /// A machine built for what ships, not for a test: its test is nothing
    /// but the build's warnings said, and passes.
    #[test]
    fn a_machine_built_for_what_ships_is_tested_by_nothing_but_its_warnings() {
        let asked = super::Where::default();
        let asking =
            crate::vault::Asking::new(true, &crate::command_line::arguments::Unlocking::default());
        let proofs = atomos_modulekit::proofs::Kept::new();
        let output = atomos_output::Output::new(false);
        let testing = super::Testing {
            asked: &asked,
            wanted: super::Wanted::WhatShips,
            recording: None,
            left_out: &[],
            asking: &asking,
            proofs: &proofs,
            output: &output,
        };
        let made = crate::build::Made {
            measured: crate::testing::measuring::Measured::default(),
            uki: std::path::PathBuf::from("gw.efi"),
            warnings: Vec::new(),
            files: crate::sarif::Files::default(),
            vault: None,
            class: None,
            lock: None,
            record: std::path::PathBuf::from("gw.manifest.json"),
            cached: std::collections::BTreeSet::new(),
            sources: Vec::new(),
        };
        let place = crate::reading::Place::File(std::path::PathBuf::from("gw.atomos.yaml"));
        (testing.tested(crate::assignment::Assigned::unbound(&place), &made))
            .expect("nothing to test");
    }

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

    /// Verifies: REQ-VAULT-370. Technique: partition. Oracle: specification.
    /// The display atomos speaks on starts its thread -- the clock of a
    /// running step -- apart from the terminal's signals: while a step
    /// runs, a thread of that name blocks `SIGINT`, which none a display
    /// made otherwise does.
    #[test]
    fn the_display_s_thread_is_started_apart_from_the_terminal_s_signals() {
        let output = super::display(false);
        let route = output.route("Hold a step");
        let looking = route.add("Look at the threads");
        route.plan();
        let apart = route
            .run(looking, || {
                Ok::<_, anyhow::Error>(a_clock_blocks_the_interrupt())
            })
            .expect("looked");
        assert!(apart, "the clock takes no SIGINT");
    }

    /// Whether a thread of the process that is the display's clock blocks
    /// `SIGINT`, as proc(5)'s `SigBlk` -- bit `n - 1` for signal `n` --
    /// says it. The clock is named `output-clock` by itself, once it runs:
    /// until then it bears the name of the thread that made it, this test's,
    /// so a thread of either name but this one is taken for it.
    fn a_clock_blocks_the_interrupt() -> bool {
        let own = std::fs::read_link("/proc/thread-self").expect("this thread");
        let own_name = std::fs::read_to_string("/proc/thread-self/comm").expect("its name");
        std::fs::read_dir("/proc/self/task")
            .expect("the threads")
            .any(|task| {
                let task = task.expect("a thread").path();
                let id = task.file_name().map(std::ffi::OsStr::to_owned);
                let other = id.as_deref() != own.file_name();
                other
                    && std::fs::read_to_string(task.join("comm"))
                        .is_ok_and(|name| name.trim_end() == "output-clock" || name == own_name)
                    && std::fs::read_to_string(task.join("status")).is_ok_and(|status| {
                        status.lines().any(|line| {
                            line.strip_prefix("SigBlk:")
                                .and_then(|mask| u64::from_str_radix(mask.trim(), 16).ok())
                                .is_some_and(|mask| mask & 0b10 != 0)
                        })
                    })
            })
    }

    #[test]
    fn a_build_handed_another_command_is_refused_rather_than_guessed_at() {
        let said = format!(
            "{:#}",
            built(
                &crate::command_line::arguments::Command::Completion {
                    shell: crate::command_line::arguments::ShellName::Bash,
                },
                (false, None),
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
            built(
                &asked.command,
                (true, None),
                &atomos_output::Output::new(false),
            )
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())));
            assert_eq!((listed(), std::fs::read(&file).expect("read")), before);
        }
        assert!(cache.join("steps").is_dir(), "the cache opened");
        let refused = words(&["--recipes-only", "--output", "gw.efi"]).expect_err("refused");
        assert_eq!(refused.kind(), clap::error::ErrorKind::ArgumentConflict);
    }

    /// Verifies: REQ-CONFIG-716. Technique: partition. Oracle: specification.
    #[test]
    fn settings_are_given_once_for_each_machine_and_never_beside_a_finished_image() {
        // Partition over the commands that take `--settings`: given again
        // for each machine to `build`, `test` and `validate`, in the order
        // given; and `publish`, whose finished `--image` was bound by its
        // build's own, refuses one beside it.
        use clap::Parser as _;
        let parsed = |words: &[&str]| {
            crate::command_line::arguments::Cli::try_parse_from(words.iter().copied())
        };
        for command in ["build", "test", "validate"] {
            let given = parsed(&[
                "atomos",
                command,
                "office",
                "--settings",
                "gw01.yaml",
                "--settings",
                "files.yaml",
            ])
            .expect("parsed");
            let said = format!("{:?}", given.command);
            assert!(
                said.contains(r#"settings: ["gw01.yaml", "files.yaml"]"#),
                "{command}: {said}"
            );
        }
        let refused = parsed(&[
            "atomos",
            "publish",
            "gw01",
            "--at",
            "gw01",
            "--image",
            "gw01.efi",
            "--settings",
            "gw01.yaml",
        ])
        .expect_err("refused");
        assert_eq!(refused.kind(), clap::error::ErrorKind::ArgumentConflict);
    }

    /// Verifies: REQ-CONFIG-716. Technique: partition. Oracle: specification.
    #[test]
    fn one_machine_of_a_project_tested_matches_every_machine_s_settings_before_anything() {
        // Partition of `atomos test` over what it tests: one machine of a
        // project of several, which its test boots beside the others, so
        // that the files are matched over every machine of the project --
        // a file naming none of them is refused there, before anything is
        // derived or built. Oracle: specification -- the refusal's sentence,
        // and the project's directory as it was.
        use clap::Parser as _;
        let directory = tempfile::Builder::new()
            .prefix("atomos-test-one-of-several-")
            .tempdir()
            .expect("a directory of the test's own");
        let project = directory.path().join("project");
        std::fs::create_dir(&project).expect("made");
        std::fs::write(
            project.join(atomos_config::project::FILE),
            "name: test\nsites:\n  - name: here\n    timezone: UTC\nmachines:\n  - name: gw\n    \
             instances: one\n  - name: files\n    instances: one\n",
        )
        .expect("a project");
        for machine in ["gw", "files"] {
            std::fs::write(
                project.join(format!("{machine}.atomos.yaml")),
                "target: vm\n",
            )
            .expect("a machine");
        }
        atomos_config::recommended::write(&project).expect("its choices written");
        let settings = directory.path().join("class.settings.yaml");
        std::fs::write(&settings, "networks: []\n").expect("the settings");
        let listed = || {
            let mut names: Vec<_> = std::fs::read_dir(&project)
                .expect("listed")
                .map(|entry| entry.expect("an entry").file_name())
                .collect();
            names.sort();
            names
        };
        let before = listed();
        let gateway = project.join("gw.atomos.yaml");
        let given = crate::command_line::arguments::Cli::try_parse_from([
            "atomos".as_ref(),
            "test".as_ref(),
            gateway.as_os_str(),
            "--settings".as_ref(),
            settings.as_os_str(),
        ])
        .expect("parsed");
        let crate::command_line::arguments::Command::Test(arguments) = &given.command else {
            panic!("a test: {:?}", given.command);
        };
        let refused = super::test(arguments, true, &atomos_output::Output::new(false))
            .expect_err("a file naming no machine, where the project's two are built");
        assert!(
            atomos_error::said(refused.as_ref()).contains(&format!(
                "{} names no machine -- it has no `hostname` -- and this command binds several: \
                 gw, files.",
                settings.display()
            )),
            "{}",
            atomos_error::said(refused.as_ref())
        );
        assert_eq!(listed(), before);
    }

    /// Verifies: REQ-TEST-852. Technique: boundary. Oracle: specification.
    #[test]
    fn a_project_s_tests_at_once_are_lowered_by_a_count_of_one_and_more() {
        use clap::Parser as _;
        let parsed = |more: &[&str]| {
            let words = ["atomos", "test", "project"].iter().chain(more);
            crate::command_line::arguments::Cli::try_parse_from(words).map(|cli| {
                let crate::command_line::arguments::Command::Test(arguments) = cli.command else {
                    panic!("atomos test parsed as another command");
                };
                arguments.parallel.map(std::num::NonZeroUsize::get)
            })
        };
        assert_eq!(parsed(&[]).ok(), Some(None), "unbounded but by the host");
        assert_eq!(parsed(&["--parallel", "1"]).ok(), Some(Some(1)));
        assert_eq!(parsed(&["--parallel", "12"]).ok(), Some(Some(12)));
        // None at once is no test, and a count is a bare number (CLI-029).
        for refused in ["0", "two", "2x"] {
            let error = parsed(&["--parallel", refused]).expect_err(refused);
            assert_eq!(
                error.kind(),
                clap::error::ErrorKind::ValueValidation,
                "{refused}"
            );
        }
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

    #[test]
    fn a_machine_s_memory_is_a_size_as_a_configuration_writes_one_in_mebibytes() {
        assert_eq!(a_memory_size("4GiB").map(NonZeroU64::get), Ok(4096));
        assert_eq!(a_memory_size("3584MiB").map(NonZeroU64::get), Ok(3584));
        for refused in ["4096", "4GB", "0MiB"] {
            let why = a_memory_size(refused).expect_err("not a size");
            assert!(why.contains("binary unit"), "{refused}: {why}");
        }
        assert_eq!(
            a_memory_size("1536KiB"),
            Err(
                "1536KiB is no whole number of mebibytes, which a machine's memory is given in"
                    .to_owned()
            )
        );
        // Through the grammar: `atomos test --memory 4GiB` gives the guest
        // 4096 MiB, and a bare count is refused as a usage error, exit 2.
        let asked = |memory: &str| {
            <crate::command_line::arguments::Cli as clap::Parser>::try_parse_from([
                "atomos", "test", "gw.efi", "--memory", memory,
            ])
        };
        let crate::command_line::arguments::Command::Test(test) =
            asked("4GiB").expect("parsed").command
        else {
            panic!("not a test");
        };
        assert_eq!(test.memory.map(NonZeroU64::get), Some(4096));
        let refused = asked("4096").expect_err("a bare count");
        assert_eq!(refused.kind(), clap::error::ErrorKind::ValueValidation);
        assert_eq!(refused.exit_code(), 2);
    }

    /// Verifies: REQ-SEC-11. Technique: state transitions (refused, not
    /// refused). Oracle: specification -- under the sandbox's profile the
    /// refusal comes before anything else, the scan's reader's entry
    /// included, which takes its request and readies OpenSSL before it
    /// confines itself.
    #[test]
    fn a_refused_atomos_enters_not_even_the_scan_s_reader() {
        let refused = Some(std::process::ExitCode::FAILURE);
        let mut entered = false;
        assert_eq!(refused_or_entered(refused, || entered = true), refused);
        assert!(!entered, "the reader entered before the refusal");
        assert_eq!(refused_or_entered(None, || entered = true), None);
        assert!(entered, "the reader's entry not asked where atomos goes on");
    }
}
