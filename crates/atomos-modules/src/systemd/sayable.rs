// SPDX-License-Identifier: Apache-2.0

//! What a unit file cannot say so that systemd reads it back as it was
//! given, and what a unit may not start by atomos's policy: the checks the
//! unit module holds a service, its user, its session, its times and its
//! conditions to before a line of it is written -- and the program it
//! starts, to what a user of the moment would leave behind (`left_behind`)
//! and to the owner's acts, the only changes of persistent state a program
//! makes by itself (`unacted`).

use atomos_config::schema::desktop::CONSOLES_HALTED_UNIT;
use atomos_modulekit::rootfs::Rootfs;
use atomos_program_manifest::{
    AddressFamily, COMPOSITOR_OWN, Device, Exception, Executes, Failing, Kind, MESA_ENVIRONMENT,
    Mounting, Network, Patience, Pids, Restart, Root, Screen, Shown, Slice, Stopped, Succeeding,
    SystemCalls, User,
};
use atomos_programs::{Act, Change};
use atomos_unit_file::written;

use super::{AtShutdown, Service, Starts, families, unloadable};

/// A word of any command of a service's that holds a NUL byte, said, if
/// any: where a program's argument ends, so that the unit would run another
/// command than the one described.
fn a_nul_in_its_commands(service: &Service) -> Option<String> {
    let start = service.program.argv();
    service
        .program
        .start_before
        .iter()
        .chain([&start])
        .chain(&service.program.start_after)
        .chain(&service.program.stop_after)
        .chain([&service.program.reload])
        .chain(
            service
                .program
                .commands
                .iter()
                .chain(&service.run_if)
                .map(|command| &command.argv),
        )
        .flatten()
        .find(|word| word.contains('\0'))
        .map(|word| {
            format!("the command word {word:?} holds a NUL byte, where a program's argument ends")
        })
}

/// Why a unit excepted as [`Exception::OwnHome`] cannot be said, if it
/// cannot: the home it writes in is the one of the account it runs as, so
/// it runs as a named account ([`User::Fixed`]) -- never as a user of the
/// moment or root.
fn unsayable_own_home(service: &Service) -> Option<String> {
    (service.program.exception == Some(Exception::OwnHome)
        && !matches!(service.program.user, User::Fixed(_)))
    .then(|| {
        format!(
            "{} writes in the home of the account it runs as, and runs as no named account: \
             it runs as the account whose home it is",
            service.program.name
        )
    })
}

/// A change of persistent state its program makes by itself that no act of
/// the owner's allows, said, if any (CONTRIBUTING §3, "A state is set
/// once", and §11e, "What runs by itself").
///
/// Every unit the module writes is started by the machine -- a boot, a
/// login, a timer, a path, a socket, the bus, another unit -- never by a
/// person's command, which runs in the person's own process: so a program
/// whose code applies a changed configuration ([`Change::AppliedConfiguration`])
/// is laid only where its crate declares an act of the owner's, the one that
/// change is part of (a staged update applied, a network plan restored).
/// Which act a call is, C-STATE-1 holds to the crate's `acts` by the call's
/// grant; a repair at every start that ships today, to its row of
/// `ci/repairs.tsv`.
pub(super) fn unacted(service: &Service) -> Option<String> {
    let manifest = &service.program;
    let program = manifest.own?;
    let change = Change::AppliedConfiguration;
    (manifest.changes().contains(&change) && manifest.acts().is_empty()).then(|| {
        format!(
            "{} (crate {}) declares `{}` in its `changes` -- its code's calls granted \
             `applied configuration: ` (C-STATE-1) -- and no act of the owner's: a unit is \
             started by the machine, never by a person's command, so a change it makes of \
             persistent state is one of the acts CONTRIBUTING's \"What runs by itself\" \
             lists, declared in its crate's `acts` -- {}",
            program.name,
            program.package,
            change.word(),
            Act::ALL.map(Act::word).join(", ")
        )
    })
}

/// What in a service a unit file cannot say so that systemd reads it back as
/// it was given, if anything.
///
/// Each would otherwise be a unit that loads and does something else: a line
/// systemd ignores with a warning nobody reads at boot, a word that is not the
/// word, a working directory with its last space gone.
pub(super) fn unsayable(service: &Service) -> Option<String> {
    if let Some(problem) = unsayable_session(service).or_else(|| service.activation.unsayable()) {
        return Some(problem);
    }
    if let Some(problem) =
        unsayable_listening(service).or_else(|| unsayable_reach(service.program.network))
    {
        return Some(problem);
    }
    if let Some(problem) = unsayable_user(service).or_else(|| unsayable_commands(service)) {
        return Some(problem);
    }
    if let Some(problem) = unsayable_run(service)
        .or_else(|| unsayable_persons_own(service))
        .or_else(|| unsayable_own_home(service))
        .or_else(|| unsayable_starts(service))
        .or_else(|| unsayable_end(service))
        .or_else(|| a_nul_in_its_commands(service))
        .or_else(|| super::profile::unsayable(service))
        .or_else(|| unsayable_environment(service))
    {
        return Some(problem);
    }
    if let Some(directory) = &service.program.working_directory
        && (directory.contains(char::is_control) || directory.trim() != directory)
    {
        return Some(format!(
            "the working directory {directory:?} cannot be written: `WorkingDirectory=` takes \
             the rest of its line as it stands, which has no way to say a control character \
             or a space at either end"
        ));
    }
    let directories = &service.program.directories;
    let named = [
        &directories.state,
        &directories.runtime,
        &directories.configuration,
    ];
    if let Some(name) = named.into_iter().flatten().find(|name| name.contains('"')) {
        return Some(format!(
            "the directory {name:?} cannot be written: systemd reads a directory's name a \
             second time, and there a double quote cannot be escaped"
        ));
    }
    if let Some(problem) = unsayable_conditions(&service.conditions)
        .or_else(|| unsayable_time(service.program.limits.time.as_deref()))
        .or_else(|| match service.program.restart {
            Restart::OnFailureAfter(wait) => unsayable_time(Some(wait)),
            _ => None,
        })
        .or_else(|| too_few_files(service.program.limits.files))
    {
        return Some(problem);
    }
    if let Some(problem) = unsayable_effects(service).or_else(|| unsayable_walls(service)) {
        return Some(problem);
    }
    if service.program.private_devices
        && (!service.program.devices.is_empty() || service.program.session.is_some())
    {
        return Some(
            "a /dev of its own would hide the devices it was granted, or its session's console"
                .to_owned(),
        );
    }
    if let Some(path) = named
        .into_iter()
        .chain([
            &service.program.writable,
            &service.program.readable,
            &service.program.hidden,
        ])
        .flatten()
        .find(|path| path.contains(char::is_control))
    {
        return Some(format!(
            "the path {path:?} cannot be written: a unit's list of paths resolves no escapes, \
             so it has no way to say a control character"
        ));
    }
    unsayable_credentials(service)
}

/// What of a service's credentials a unit cannot say, if anything: one it
/// starts without that is loaded and imported from nothing, whose default
/// (`atomos_secret::credential::NOT_GIVEN`) stands in for no source; and a
/// credential `LoadCredential=` cannot load ([`unloadable`]).
fn unsayable_credentials(service: &Service) -> Option<String> {
    let program = &service.program;
    if let Some(name) = program.optional_credentials.iter().find(|name| {
        !program
            .credentials
            .iter()
            .any(|(loaded, _)| loaded == *name)
            && !program.imported_credentials.contains(name)
    }) {
        return Some(format!(
            "the credential {name:?} has a default and is loaded from nothing: a default stands \
             in for a source that does not read"
        ));
    }
    unloadable(
        service
            .program
            .credentials
            .iter()
            .map(|(name, source)| (name.as_str(), source.as_str())),
    )
    .or_else(|| untried(service))
}

/// Why `service`'s environment cannot be written, if it cannot: a value
/// that holds a NUL byte, where an environment variable ends. A variable's
/// name is one systemd sets by its type (`Variable`).
fn unsayable_environment(service: &Service) -> Option<String> {
    for (name, value) in &service.program.environment {
        if value.contains('\0') {
            return Some(format!(
                "the value of {name} holds a NUL byte, where an environment variable ends"
            ));
        }
    }
    None
}

/// Why `service`'s walls cannot hold its program, if they cannot: one that
/// opens beneath a directory cannot have `RestrictSUIDSGID=` left out, as
/// the lift costs a system unit nothing only where it writes nowhere
/// (REQ-PERM-280); and one that reads of `/proc` what they hide, handed it
/// by nothing, would read nothing (the brief procsubset, item 4).
fn unsayable_walls(service: &Service) -> Option<String> {
    let walls = service.program.walls();
    walls
        .beneath_unlifted()
        .map(str::to_owned)
        .or_else(|| walls.proc_unreached())
        .or_else(|| unsayable_open_files(&service.program.open_files))
}

/// What of the files its manager opens for it (`OpenFile=`) a unit cannot
/// say, if anything: a path that is none -- not absolute, or with a `:`,
/// which ends it, or a control character, which the line cannot hold --,
/// and a name systemd hands no descriptor under -- empty, longer than 255
/// bytes, or with a byte that is no printable ASCII but a space, or a `:`,
/// which `LISTEN_FDNAMES` separates names by (`sd_listen_fds(3)`); and a name
/// given twice, whose second file the program could not tell from the
/// first.
fn unsayable_open_files(open_files: &[(String, String)]) -> Option<String> {
    open_files
        .iter()
        .enumerate()
        .find_map(|(at, (name, path))| {
            if !path.starts_with('/') || path.contains(':') || path.contains(char::is_control) {
                return Some(format!(
                    "{path:?} is no path systemd opens a file at: absolute, without a `:` or a \
                 control character"
                ));
            }
            if name.is_empty()
                || name.len() > 255
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_graphic() && byte != b':')
            {
                return Some(format!(
                    "{name:?} is no name systemd hands a file under: up to 255 printable ASCII \
                 characters, no space and no `:`"
                ));
            }
            open_files
                .iter()
                .take(at)
                .any(|(earlier, _)| earlier == name)
                .then(|| format!("{name:?} names two files opened for it"))
        })
}

/// What a unit cannot say of how often `service` may be started, if
/// anything: a window or a count of none, which systemd reads as no limit
/// at all ([`Starts::Unlimited`] says that), or a limit beside a restart
/// that sets its own (systemd.unit(5): the last line read is the one
/// held).
fn unsayable_starts(service: &Service) -> Option<String> {
    let Starts::AtMost { starts, seconds } = service.starts else {
        return None;
    };
    if starts == 0 || seconds == 0 {
        return Some(format!(
            "it may be started {starts} times in {seconds} seconds, and a limit of nought turns \
             systemd's limit off: say that it is unlimited"
        ));
    }
    if matches!(
        service.program.restart,
        Restart::OnceABoot | Restart::Recovering(_) | Restart::Persisting(_)
    ) {
        return Some(format!(
            "it may be started {starts} times in {seconds} seconds, and its restart sets a \
             start limit of its own"
        ));
    }
    None
}

/// What a unit cannot say of how the machine or a shutdown ends a service,
/// if anything: a failure that halts the machine without where it says why
/// ([`Service::halted`], decision 0269 point 3), or where it says why of a
/// failure that halts nothing; and a service a shutdown waits for that
/// keeps systemd's default dependencies, which end it at a shutdown, or is
/// any but the consoles' unit and the one loader of the enforced profiles.
fn unsayable_end(service: &Service) -> Option<String> {
    match (service.program.failing, service.halted) {
        (Failing::Halts, None) => {
            return Some(
                "its failure halts the machine, and it does not say where the machine says why \
                 (`Service::halted`, read from its step by `systemd::Halted::declared`; decision \
                 0269 point 3)"
                    .to_owned(),
            );
        }
        (Failing::Said | Failing::FallsBack, Some(halted)) => {
            return Some(format!(
                "it says where the machine says why it halted ({halted:?}), and its failure \
                 halts nothing"
            ));
        }
        _ => {}
    }
    if service.at_shutdown == AtShutdown::Ended {
        return None;
    }
    if !service.ordering.drops_the_defaults() {
        return Some(
            "a shutdown waits for it, and systemd's default dependencies, which it keeps, end it \
             at one (`Conflicts=shutdown.target`): only a service that drops them \
             (`Ordering::drops_the_defaults`) is waited for"
                .to_owned(),
        );
    }
    let unit = format!("{}.service", service.program.name);
    let loader = atomos_config::expectations::profiles_loader_unit();
    (unit != CONSOLES_HALTED_UNIT && unit != loader).then(|| {
        format!(
            "a shutdown waits for it, and only {CONSOLES_HALTED_UNIT} is waited for, with the \
             one loader of the enforced profiles ({loader}), its own among them: the units in \
             systemd's own slice, beside no layer (decision 0152 point 2, the coordinator's \
             rulings of 2026-12-28 and, for the loader, of 2026-12-30 14:45)"
        )
    })
}

/// Why `service`, whose program says its act done ([`Kind::Act`]), cannot
/// be said so, if it cannot: its one command is a program of atomos's own,
/// by its entry in the table of them, and nothing else -- no step, no
/// command before or after its start, none that decides whether it runs.
/// systemd counts each such command as it counts the start, and none of
/// them says it is ready: its early count of one (roadmap M24.79) would
/// pass in silence, where the act's own word turns it into a failed start
/// (roadmap M24.107). A unit of several commands, or of a program not
/// atomos's own, takes this form once its work is one program of
/// atomos's.
fn unsayable_act(service: &Service) -> Option<String> {
    let program = &service.program;
    if program.kind != Kind::Act {
        return None;
    }
    let not_its_own = program.own.is_none();
    let commands = !program.commands.is_empty()
        || !program.start_before.is_empty()
        || !program.start_after.is_empty()
        || !service.run_if.is_empty();
    (not_its_own || commands).then(|| {
        format!(
            "{} says its act done (Kind::Act), and runs {}: the one command of a unit whose \
             program says so is a program of atomos's own, by its entry in the table of them, \
             with no step beside it, no command before or after its start (ExecStartPre=, \
             ExecStartPost=) and none that decides whether it runs (ExecCondition=), each of \
             which systemd counts as it counts the start and none of which says it is ready \
             (roadmap M24.107)",
            program.name,
            if not_its_own {
                "a program that is not atomos's own"
            } else {
                "more than its one command"
            }
        )
    })
}

/// What in a service's commands a unit cannot say, if anything: a unit
/// whose program says its act done with more than its one command
/// ([`unsayable_act`]); steps beside a program, or of a unit whose start is
/// not its run; and a command not named by its path
/// ([`a_program_not_by_its_path`]).
fn unsayable_commands(service: &Service) -> Option<String> {
    if let Some(problem) = unsayable_act(service) {
        return Some(problem);
    }
    let oneshot = matches!(
        service.program.kind,
        Kind::Oneshot | Kind::Standing | Kind::Held
    );
    if !service.program.commands.is_empty() && (!service.program.argv().is_empty() || !oneshot) {
        return Some(
            "it runs steps beside its program, or steps where its start is not its run: a \
             oneshot runs its steps, and nothing else runs one"
                .to_owned(),
        );
    }
    if let Some(problem) = a_program_not_by_its_path(service) {
        return Some(problem);
    }
    if service.program.start_patience.is_some() && service.program.kind.starts_as_it_runs() {
        return Some(
            "its start is its run, which its time limit bounds: a patience of its start is \
             for a unit whose start is not its run"
                .to_owned(),
        );
    }
    if let Some(super::Patience::Span(span)) = service.program.start_patience
        && !is_span(span)
    {
        return Some(format!(
            "{span:?} is not a span of time a unit waits: a number and ms, s, min, h or d"
        ));
    }
    if service.program.pids == super::Pids::Own && !matches!(service.program.user, User::Fixed(_)) {
        return Some(
            "a PID namespace of its own is a service account's to ask for: a user of the \
             moment shares its uid with nobody, and root's is its case's (§12b)"
                .to_owned(),
        );
    }
    if let Pids::Callers(why) = service.program.pids {
        if !matches!(service.program.user, User::Fixed(_)) {
            return Some(
                "reading its callers among the machine's processes is a service account's to \
                 ask for: root's is its case's (§12b), and a user of the moment asks nobody"
                    .to_owned(),
            );
        }
        if why.trim().is_empty() {
            return Some("a service that reads its callers says why".to_owned());
        }
    }
    if service.program.declared_status == Some(0) {
        return Some("status 0 is a success already, and declares nothing".to_owned());
    }
    service
        .then_starts
        .as_ref()
        .filter(|then| {
            let stem = then.strip_suffix(".target").unwrap_or(then);
            !is_unit_name(stem) || stem.ends_with('@')
        })
        .map(|then| format!("{then:?} is not a service's name, nor a target's"))
}

/// What of how `service`'s starts are tried ([`atomos_program_manifest::Tries`]) a unit may not
/// say, if anything.
///
/// A unit systemd waits to hear is up -- a notify unit, one that holds for
/// another, a forking one -- and starts again within its start limit
/// ([`Restart::Always`], [`Restart::OnFailure`],
/// [`Restart::OnFailureAfter`]; [`Starts::Limited`], [`Starts::AtMost`]) is
/// tried a counted number of times ([`Patience::Tried`]): a start that
/// hangs until its timeout is otherwise started again for ever, as no
/// window of systemd's default limit, five starts in ten seconds, holds
/// five such starts, and what its failure starts never runs. One that is
/// to be started again for ever says so, with its reason, by its kind of
/// restart ([`Restart::Recovering`], [`Restart::Persisting`]) or by its
/// starts ([`Starts::Unlimited`]). A unit's tries are counted only where
/// systemd waits for its start and starts it again within the limit, and
/// each is a start of some length, one at least.
fn untried(service: &Service) -> Option<String> {
    tries_unsayable(service).or_else(|| unbounded_stop(service))
}

/// What of `service`'s tries a unit may not say, if anything ([`untried`]).
fn tries_unsayable(service: &Service) -> Option<String> {
    let waited = matches!(
        service.program.kind,
        Kind::Notify | Kind::Holding | Kind::Forking
    );
    // Started again after a start that failed, within a start limit:
    // systemd's own, or one the unit says (`Starts::AtMost`), which no
    // more than systemd's knows how long a start that hangs takes.
    let started_again = matches!(
        service.program.restart,
        Restart::Always | Restart::OnFailure | Restart::OnFailureAfter(_)
    ) && matches!(service.starts, Starts::Limited | Starts::AtMost { .. });
    match service.program.start_patience {
        Some(Patience::Tried(tries)) if waited && started_again => {
            let program = &service.program;
            if tries.count == 0 || tries.each.is_zero() {
                Some(format!(
                    "{} tries of {} ms each are no tries: a start is tried once at least, and \
                     waited for longer than nought -- a timeout of nought waits for ever",
                    tries.count,
                    tries.each.as_millis()
                ))
            } else if let Starts::AtMost { starts, seconds } = service.starts {
                Some(format!(
                    "its starts are tried, and it says its own start limit, {starts} starts in \
                     {seconds} seconds: its tries write the limit that holds them, and a unit \
                     says one"
                ))
            } else if !program.start_before.is_empty()
                || !program.start_after.is_empty()
                || !service.run_if.is_empty()
            {
                Some(
                    "its starts are tried, and it runs a command before or after its program, \
                     or a condition: systemd times each command of a start on its own, so a try \
                     would take a timeout for each and outlast its window"
                        .to_owned(),
                )
            } else if !program.stop_after.is_empty() {
                Some(
                    "its starts are tried, and it runs a command after its stop: systemd runs it \
                     after a try's kill too, under a stop timeout of its own, which the window \
                     does not count"
                        .to_owned(),
                )
            } else if program.kind == Kind::Holding && program.limits.time.is_some() {
                Some(
                    "its starts are tried, and its time is bounded: both are its start's \
                     timeout, and a unit says one"
                        .to_owned(),
                )
            } else {
                None
            }
        }
        Some(Patience::Tried(_)) => Some(
            "its starts are tried a counted number of times, which counts only for a unit \
             systemd waits to hear is up -- a notify, holding or forking one -- and starts \
             again within its start limit"
                .to_owned(),
        ),
        _ if waited && started_again => Some(
            "it is started again whatever its start did, which systemd waits to hear is up: a \
             start that hangs would be waited for, and started again at each timeout, for \
             ever, as no window of systemd's start limit, five starts in ten seconds, holds \
             six starts each waited for longer than two seconds -- give it its tries \
             (Patience::Tried), or say it is started again for ever, and why \
             (Restart::Recovering, Restart::Persisting, Starts::Unlimited)"
                .to_owned(),
        ),
        _ => None,
    }
}

/// Why `service`'s stop bound is none, if it is: a bound of nought, which
/// systemd reads as a stop waited for for ever (`TimeoutStopSec=0`).
fn unbounded_stop(service: &Service) -> Option<String> {
    match service.program.stopped {
        Stopped::Within(bound) if bound.is_zero() => Some(
            "it is stopped within a bound of nought, which systemd reads as none: its stop \
             would be waited for for ever"
                .to_owned(),
        ),
        _ => None,
    }
}

/// A command of `service`'s whose program is not named by its path, said,
/// if any ([`not_by_its_path`]). A step's command and a condition's are the
/// unit's own as much as its start, an empty one too: an empty start or
/// reload writes no line, and every other command writes one.
fn a_program_not_by_its_path(service: &Service) -> Option<String> {
    let program = &service.program;
    let start = program.argv();
    [&start, &program.reload]
        .into_iter()
        .filter(|words| !words.is_empty())
        .chain(&program.start_before)
        .chain(&program.start_after)
        .chain(&program.stop_after)
        .chain(
            program
                .commands
                .iter()
                .chain(&service.run_if)
                .map(|command| &command.argv),
        )
        .find_map(|words| not_by_its_path(words))
}

/// The command `words`, said, where its program is not named by its path.
/// systemd reads the first word of a command for its prefixes
/// (systemd.service(5), "Command lines"), which change how it runs --
/// whether its failure counts (`-`), its `argv[0]` (`@`), its variables
/// (`:`), its privileges past the unit's user, capabilities or sandbox
/// (`+`, `!`, `!!`), a shell's reading of the line (`|`) -- and searches
/// for a word without a `/`; and an empty command line resets the list of
/// such lines before it. Either way the unit would run otherwise than
/// described. A unit, a drop-in over a package's unit and a person's unit
/// are held to it alike.
pub(super) fn not_by_its_path<W: AsRef<str> + std::fmt::Debug>(words: &[W]) -> Option<String> {
    words
        .first()
        .is_none_or(|program| !program.as_ref().starts_with('/'))
        .then(|| {
            format!(
                "{words:?} does not name its program by its path: systemd reads a first word \
                 that is no path for its prefixes (-, @, :, +, !, !!, |), which change how the \
                 command runs, searches for a word without a slash, and takes an empty line \
                 for a reset of the lines before it, so the unit would run otherwise than \
                 described"
            )
        })
}

/// Whether a caller may show `shown` (under `/run`, already held to that)
/// to a service with a `/run` of its own: anything but systemd's directory,
/// the bus's and the users' ([`USERS`]) -- each component's own, never a
/// prefix of a name -- of which the password agents' directory
/// ([`atomos_program_manifest::PASSWORD_QUESTIONS`]) and, read-only, the
/// image's signed PCR policy ([`atomos_program_manifest::PCR_POLICY`]),
/// logind's records ([`atomos_program_manifest::SESSION_RECORDS`]) and the
/// user database's multiplexer ([`atomos_program_manifest::USER_DATABASE`],
/// decision 0317 point 7), each itself and nothing above it, alone. The
/// manager's sockets, and each user manager's, are never a caller's to
/// show, and the notify socket, the bus, systemd's measuring service
/// ([`atomos_program_manifest::PCR_EXTENSION`]) and journald's Varlink
/// service ([`atomos_program_manifest::JOURNAL_CONTROL`]) are the unit
/// module's (`run_shown`).
fn shown_by_its_caller(shown: &Shown) -> bool {
    let path = shown.path.as_str();
    let within = |directory: &str| {
        path.strip_prefix(directory)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    };
    path == atomos_program_manifest::PASSWORD_QUESTIONS
        || (!shown.writable
            && (atomos_program_manifest::PCR_POLICY.contains(&path)
                || atomos_program_manifest::SESSION_RECORDS.contains(&path)
                || path == atomos_program_manifest::USER_DATABASE))
        || !(within("/run/systemd")
            || within(atomos_program_manifest::BUS_DIRECTORY)
            || within(USERS))
}

/// The users' runtime directories, each with its user's own manager's
/// private socket and bus (`/run/user/<uid>/systemd/private`, `.../bus`):
/// root's among them, whose manager is root's as well.
const USERS: &str = "/run/user";

/// What of the `/run`, the boot's identifier and the directories a service
/// sees a unit cannot say, if anything.
fn unsayable_run(service: &Service) -> Option<String> {
    if let Some(path) = service.program.own_run.iter().flatten().find(|shown| {
        !shown.path.starts_with("/run/")
            || shown
                .path
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || c == '%' || c == '\\')
            // Each component a name: what it names is where it is.
            || shown.path[1..]
                .split('/')
                .any(|component| matches!(component, "" | "." | ".."))
    }) {
        return Some(format!(
            "{:?} is not a path of /run a unit can show as it is",
            path.path
        ));
    }
    if let Some(path) = service
        .program
        .own_run
        .iter()
        .flatten()
        .find(|shown| !shown_by_its_caller(shown))
    {
        return Some(format!(
            "{:?} is the manager's, a user manager's or the bus's: of /run/systemd a caller \
             shows the password agents' directory ({}) and, to read, the image's signed PCR \
             policy ({}), logind's records ({}) and the user database's multiplexer ({}) alone, \
             and the unit module shows the notify socket, the bus and systemd's measuring \
             service by the service's kind and case",
            path.path,
            atomos_program_manifest::PASSWORD_QUESTIONS,
            atomos_program_manifest::PCR_POLICY.join(" "),
            atomos_program_manifest::SESSION_RECORDS.join(" "),
            atomos_program_manifest::USER_DATABASE
        ));
    }
    if super::run_shown(service).is_some()
        && let Some(path) = [
            &service.program.writable,
            &service.program.readable,
            &service.program.hidden,
        ]
        .into_iter()
        .flatten()
        .find(|path| {
            let path = path.trim_start_matches('-');
            path == "/run" || path.starts_with("/run/")
        })
    {
        // Measured on 257.13: a path its tmpfs does not hold, named in
        // `ReadWritePaths=`, `ReadOnlyPaths=` or `InaccessiblePaths=`,
        // keeps the unit from starting (226/NAMESPACE), or with `-` is
        // passed over -- either way, not the machine's path.
        return Some(format!(
            "{path:?} is a path of the machine's /run, and it sees one of its own: shown to \
             read or to write, never listed"
        ));
    }
    if service.program.directories.alone.runtime
        && service.program.directories.group_access != super::GroupAccess::None
    {
        return Some(
            "its runtime directory is its own alone, and its group's to reach as well".to_owned(),
        );
    }
    if service.program.directories.alone.state
        && service.program.directories.group_access != super::GroupAccess::None
    {
        return Some("what it keeps is its own alone, and its group's to reach as well".to_owned());
    }
    if (service.program.session.is_some() || service.program.persons_own.is_some())
        && service.program.directories.group_access == super::GroupAccess::Read
    {
        // Its unit starts it with the person's mask, whatever its group
        // reads (`atomos_program_manifest::PERSON_UMASK`).
        return Some(
            "it is a program of a login session, which makes what it writes its own alone \
             (REQ-PERM-295), and its group's to read as well"
                .to_owned(),
        );
    }
    if let Some(problem) = unsayable_withheld(service) {
        return Some(problem);
    }
    if let Some(name) =
        service.program.imported_credentials.iter().find(|name| {
            name.is_empty() || !name.bytes().all(|b| b.is_ascii_graphic() && b != b'/')
        })
    {
        return Some(format!("{name:?} is not a credential's name"));
    }
    None
}

/// Why what `service` keeps cannot be withheld from the rest of its account
/// ([`atomos_program_manifest::Alone::withheld`]), if it cannot: only a
/// named account's is -- a user of the moment's is withheld as it is, and
/// root's from nobody --, and only a directory its own alone that systemd
/// makes private: its state directory, or its runtime directory kept past
/// its run, which systemd otherwise leaves at `/run/<name>`, the account's
/// to enter.
fn unsayable_withheld(service: &Service) -> Option<String> {
    let directories = &service.program.directories;
    if !directories.alone.withheld {
        return None;
    }
    if !matches!(service.program.user, User::Fixed(_)) {
        return Some(
            "what it keeps is withheld from the rest of its account, which only a named \
             account's is: a user of the moment's is so as it is, and root's from nobody"
                .to_owned(),
        );
    }
    let state = !directories.state.is_empty() && directories.alone.state;
    let runtime = !directories.runtime.is_empty()
        && directories.alone.runtime
        && directories.runtime_preserved != super::Preserved::No;
    (!state && !runtime).then(|| {
        "what it keeps is withheld from the rest of its account, and it keeps nothing its own \
         alone past its run"
            .to_owned()
    })
}

/// What of a reach held to the local networks ([`Network::Local`]) a unit
/// cannot say as it was given, if anything: no network at all, which
/// `IPAddressAllow=` would read as nothing allowed; a network of no bits,
/// every address of its family, which is the internet's and no local
/// network; and an address with a bit set past its prefix, which systemd
/// and nftables would read as the network around it. Each group is one
/// systemd reads as it is written by its type, which makes no other.
fn unsayable_reach(network: Network) -> Option<String> {
    let Network::Local { networks, .. } = network else {
        return None;
    };
    if networks.is_empty() {
        return Some(
            "it is held to the local networks and names none, which reaches no address: a \
             service that reaches nothing over IP reaches local sockets alone"
                .to_owned(),
        );
    }
    if let Some(every) = networks.iter().find(|network| network.length() == 0) {
        return Some(format!(
            "it is held to the local networks and names {every}, every address of its family, \
             which is the internet's and no local network"
        ));
    }
    networks
        .iter()
        .find(|network| network.network() != **network)
        .map(|host| {
            format!(
                "it is held to the local networks and names {host}, an address with a bit set \
                 past its prefix, which systemd reads as the network {}",
                host.network()
            )
        })
}

/// What in a service's socket ([`Service::listening`], [`Service::accepting`])
/// a socket unit cannot say as it was given, if anything: both at once, a
/// service that accepts connections wanted by a target, a path outside
/// `/run` or one a unit file would read otherwise, a path in a directory
/// the updater's units keep for one another ([`in_the_updater_s_keeping`]),
/// a mode no socket has, a limit no socket keeps, an owner that is root --
/// whose a socket is where none is named -- or no account's name.
fn unsayable_listening(service: &Service) -> Option<String> {
    // One standard input: the console a person answers on, or the socket
    // its unit hands it -- systemd takes the last `StandardInput=` it reads,
    // and would read the other without a word (the independent review of
    // realuse-r4-1, finding 8).
    if service.program.standard_input == atomos_program_manifest::Input::Console
        && (service.listening.is_some() || service.accepting.is_some())
    {
        return Some(
            "it reads the console a person answers on and is handed a socket as its standard \
             input: one standard input, one way"
                .to_owned(),
        );
    }
    if let Some(path) = in_the_updater_s_keeping(service) {
        return Some(format!(
            "{path:?} is in a directory the updater's units keep for one another, which a \
             writer of a push, root, is shown beside the time service's socket (section \
             12b): no socket is listened on there"
        ));
    }
    if let Some(accepting) = &service.accepting {
        if service.listening.is_some() {
            return Some(
                "it listens on one socket for itself and accepts connections on another: one \
                 socket, one way"
                    .to_owned(),
            );
        }
        if !service.activation.is_on_demand() {
            return Some(
                "it accepts connections, so it is a template started for each one by its \
                 socket, and no other unit can want it"
                    .to_owned(),
            );
        }
        return accepting.unsayable();
    }
    if let Some(owner) = service
        .listening
        .as_ref()
        .and_then(|listening| listening.owner.as_deref())
        .filter(|owner| *owner == "root" || !super::drop_ins::group_name(owner))
    {
        return Some(format!(
            "{owner:?} is no account a socket is given to: a service account's name, never \
             root's, whose a socket is where none is named"
        ));
    }
    let listening = service.listening.as_ref()?;
    if !listening.path.starts_with("/run/")
        || listening.path.split('/').any(|part| part == "..")
        || listening
            .path
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '%' || c == '\\')
    {
        return Some(format!(
            "{:?} is not a path under /run a socket unit can listen on",
            listening.path
        ));
    }
    (listening.mode > 0o777).then(|| format!("{:o} is not a socket's mode", listening.mode))
}

/// Whether `service` is the one form of a unit whose start is its run that
/// may back off: one that stays active ([`Kind::Standing`]), bound to a
/// device (`BindsTo=` a `.device`), with a refusal of its own counted done
/// (`declared_status`). Its device's upholding starts it again at once
/// whenever it is failed or inactive, at every turn, and so a run that
/// cannot succeed must end done; a run that met the device not yet ready
/// alone backs off (decision 0086, measured on systemd 257).
fn backs_off_for_its_device(service: &Service) -> bool {
    service.program.kind == Kind::Standing
        && service.program.declared_status.is_some()
        && service
            .bound_to
            .iter()
            .any(|unit| unit.ends_with(".device"))
}

/// The path of `service`'s socket -- one it listens on, or accepts
/// connections on -- where it lies in a directory the updater's units keep
/// for one another ([`super::KEPT_BY_THE_UPDATER`]): what a writer of a
/// push, root, with local sockets, is shown beside the time service's
/// socket, which section 12b admits only as no socket is there to reach.
fn in_the_updater_s_keeping(service: &Service) -> Option<&str> {
    let listened = service
        .listening
        .as_ref()
        .map(|listening| listening.path.as_str());
    let accepted = service
        .accepting
        .as_ref()
        .and_then(|accepting| match &accepting.at {
            super::accepting::Address::Path { path, .. }
            | super::accepting::Address::Shared { path, .. } => Some(path.as_str()),
            super::accepting::Address::Port { .. } => None,
        });
    listened.into_iter().chain(accepted).find(|path| {
        super::KEPT_BY_THE_UPDATER
            .iter()
            .any(|kept| std::path::Path::new(path).starts_with(kept))
    })
}

/// What of what a service does beyond its process a unit may not say, if
/// anything: mounting, by any but root, or where every call that mounts is
/// refused; starting the machine again, by a unit with a command of its
/// own, or with no condition of systemd's; backing off, by a unit whose
/// start is its run, but for one that waits for its device
/// ([`backs_off_for_its_device`]); and a watchdog, by a unit that says
/// nothing to systemd.
fn unsayable_effects(service: &Service) -> Option<String> {
    if let Restart::Recovering(recovery) | Restart::Persisting(recovery) = service.program.restart
        && let Some(span) = [recovery.first, recovery.last]
            .into_iter()
            .find(|span| !is_span(span))
    {
        return Some(format!(
            "{span:?} is not a span of time a unit waits: a number and ms, s, min, h or d"
        ));
    }
    if service.program.kind == Kind::NotifyReload && !service.program.reload.is_empty() {
        return Some(
            "it is reloaded by systemd's SIGHUP and says when the reload is done, and runs no \
             command for it"
                .to_owned(),
        );
    }
    if let Some(watchdog) = &service.program.watchdog {
        if !matches!(service.program.kind, Kind::Notify | Kind::NotifyReload) {
            return Some(
                "it is watched for a sign of life, which only a unit that tells systemd over \
                 sd_notify gives"
                    .to_owned(),
            );
        }
        if !is_span(watchdog) {
            return Some(format!(
                "{watchdog:?} is not a span of time a unit waits: a number and ms, s, min, h or d"
            ));
        }
    }
    if let Restart::Backing(backoff) = service.program.restart {
        if service.program.kind.starts_as_it_runs() && !backs_off_for_its_device(service) {
            return Some(
                "it is started again after a wait, which a unit whose start is its run would \
                 either wait through, holding what is ordered after it, or fail its start at \
                 every try: a unit that backs off is up once its program was executed"
                    .to_owned(),
            );
        }
        if let Some(span) = [backoff.first, backoff.last]
            .into_iter()
            .find(|span| !is_span(span))
        {
            return Some(format!(
                "{span:?} is not a span of time a unit waits: a number and ms, s, min, h or d"
            ));
        }
    }
    if matches!(service.program.mounting, Mounting::OwnNamespace { .. })
        && (!matches!(service.program.user, User::Root(_))
            || service.program.refused_calls.contains(&SystemCalls::Mount))
    {
        return Some(
            "it mounts, which only root does, and only where it is not refused every call that \
             mounts"
                .to_owned(),
        );
    }
    if service.program.succeeding == Succeeding::Restarts
        && (service.program.kind != Kind::Oneshot
            || service.conditions.is_empty()
            || !service.program.argv().is_empty()
            || !service.program.commands.is_empty()
            || !service.run_if.is_empty()
            || service.program.start_before.len()
                + service.program.start_after.len()
                + service.program.stop_after.len()
                > 0
            || !service.program.reload.is_empty())
    {
        return Some(
            "it starts the machine again as it succeeds, which a oneshot does only with no \
             command at all and a condition of systemd's that decides whether it runs: a \
             command, or one that decides, would end it in success, and start the machine \
             again whatever it said; and with no condition, every start would"
                .to_owned(),
        );
    }
    None
}

/// Whether `case`, the case of root's `service` runs as, may open the
/// sockets of `families`: any, where its project granted it root and
/// acknowledged it the machine's administrator; local ones where its case
/// answers or asks over them or its program says its act done
/// ([`super::root_with_a_local_socket`]), or it asks the time service alone
/// ([`asks_the_time_service_alone`]); local ones and netlink where its case
/// hears the kernel.
fn sockets_of_its_case(service: &Service, case: Root, families: &[AddressFamily]) -> bool {
    case.reaches_the_network()
        || ((super::root_with_a_local_socket(service).is_some()
            || asks_the_time_service_alone(service, case))
            && families == Network::Unix.families())
        || (case.hears_the_kernel() && families == [AddressFamily::Unix, AddressFamily::Netlink])
}

/// Whether a unit of root's of `case` is the one case that opens a local
/// socket beside those its case argues (section 12b): the updater's units
/// asking the time service whether the clock is set ([`Root::Update`]; the
/// owner's D-20261225-0926-5, the updater may always ask the time service
/// of its machine). No socket of systemd's or D-Bus's is open to it: of
/// `/run` one of its own (`own_run`) that shows the time service's socket
/// and, beside it, only the directories the updater's units keep
/// ([`super::KEPT_BY_THE_UPDATER`]) -- the one socket there to reach; local
/// sockets in a network namespace of its own ([`Network::Unix`]), which
/// holds the abstract sockets it reaches; beyond `/run`, every tree where
/// another daemon may listen hidden ([`super::HIDDEN_FROM_THE_UPDATER`]),
/// as a socket is reached by its path on a read-only mount too; and a PID
/// namespace of its own, so that no `/proc/<pid>/root` leads to the
/// machine's `/run`.
fn asks_the_time_service_alone(service: &Service, case: Root) -> bool {
    let socket = atomos_time::program::Context::of_the_machine().interface;
    case == Root::Update
        && service.program.own_run.as_ref().is_some_and(|shown| {
            shown
                .iter()
                .any(|path| std::path::Path::new(&path.path) == socket)
                && shown.iter().all(|path| {
                    std::path::Path::new(&path.path) == socket
                        || super::KEPT_BY_THE_UPDATER.contains(&path.path.as_str())
                })
        })
        && service.program.network == Network::Unix
        && super::HIDDEN_FROM_THE_UPDATER
            .iter()
            .all(|tree| service.program.hidden.iter().any(|hidden| hidden == tree))
        && case.shares_processes().is_none()
}

/// What in who a service runs as a unit may not say, if anything: root by a
/// name, root with any socket, and a declaration that it leaves nothing
/// behind from anybody but a user of the moment, or one that is not a line.
fn unsayable_user(service: &Service) -> Option<String> {
    let families = families(service);
    match &service.program.user {
        User::Fixed(name) if name == "root" || name.parse::<u32>() == Ok(0) => {
            return Some(format!(
                "{name:?} is root, which is never a name a service is given: it runs as root \
                 only as one of the cases this module argues (§12b)"
            ));
        }
        // Root a project granted is a project's service's alone: one the
        // operator declares, whose code comes from the image alone (D-30).
        User::Root(Root::Granted)
            if !service.program.directories.operator_service
                || service.program.executes != Executes::TheImage =>
        {
            return Some(
                "it runs as root a project granted, and is no service of a project's own that \
                 runs code from the image alone: that case is the project's acknowledged \
                 finding, and atomos's own units run as root only as one of the cases this \
                 module argues (§12b)"
                    .to_owned(),
            );
        }
        // systemd takes any process of root's that reaches its private
        // socket or D-Bus for an administrator, whatever its capabilities,
        // and starts what it asks for outside every confinement; a socket
        // of any family is a way there -- taken by the cases that answer or
        // ask over a local one, and by the one unit that asks the time
        // service alone ([`asks_the_time_service_alone`]), and only those.
        // A case of a package's daemon's is laid over its package's unit by
        // a drop-in (`harden`), and is never one a unit of atomos's runs as.
        User::Root(case) if case.packaged() => {
            return Some(format!(
                "it runs as root for {case:?}, the case of a daemon a package ships, which a \
                 drop-in over its package's unit runs as root and no unit atomos writes does \
                 (§12b)"
            ));
        }
        // The container host is root, keeps running and reaches the network
        // by its case, and its case alone (Q-550); and no other case is
        // the container host's.
        User::Root(Root::ContainerHost)
            if service.program.exception != Some(Exception::ContainerHost) =>
        {
            return Some(
                "it runs as k3s, the container host, without the container host's exception: \
                 the one case of root that keeps running and reaches the network is the \
                 container host's, with every directive it lifts said (Q-550)"
                    .to_owned(),
            );
        }
        User::Root(Root::ContainerHost) => {}
        _ if service.program.exception == Some(Exception::ContainerHost) => {
            return Some(
                "it is excepted as the container host and runs as anybody but the container \
                 host's root (Q-550)"
                    .to_owned(),
            );
        }
        User::Root(case)
            if families.as_slice() != Network::None.families()
                && !sockets_of_its_case(service, *case, &families) =>
        {
            return Some(format!(
                "it runs as root and may open sockets ({}), and a process of root's that \
                 reaches systemd or D-Bus is an administrator, whatever its capabilities: root \
                 reaches no network, and a local socket or netlink only where its case says \
                 why -- or a local socket alone where its program says its act done, behind a \
                 /run of its own, or where it asks the time service alone, a /run of its own \
                 showing that socket and nothing else but what the updater's units keep, and \
                 every tree beyond it where another daemon may listen hidden -- or the service \
                 runs as an account of its own (§12b)",
                families
                    .iter()
                    .map(|family| family.word())
                    .collect::<Vec<_>>()
                    .join(" ")
            ));
        }
        // The first process of a PID namespace is given no signal it has no
        // handler for (pid_namespaces(7)): a program that keeps running and
        // handles none would be stopped only by `SIGKILL`, once systemd's
        // patience ran out. A case among the machine's processes is no first
        // of one, and a case whose program handles `SIGTERM` ends at it --
        // each case of atomos's argued so (§12b). Root a project granted runs
        // a program atomos did not write, which may handle it or not: it is
        // stopped within seconds either way ([`Stopped::Within`]),
        // and only it is admitted so.
        User::Root(case)
            if case.shares_processes().is_none()
                && case.answers_its_stop().is_none()
                && !(*case == Root::Granted && service.program.stopped.answered().is_some())
                && !service.program.kind.ends() =>
        {
            return Some(
                "it runs as root and keeps running, and root runs each process the first of a \
                 PID namespace of its own, which no signal reaches that it has no handler for: \
                 root runs what runs to its end (§12b)"
                    .to_owned(),
            );
        }
        _ => {}
    }
    match &service.program.leaves_nothing {
        Some(_) if service.program.user != User::Dynamic => Some(
            "only a user of the moment says it leaves nothing behind: what anybody else leaves \
             is its own"
                .to_owned(),
        ),
        Some(why) if why.trim().is_empty() || why.contains(char::is_control) => Some(format!(
            "why it leaves nothing behind, {why:?}, is not one line that says something"
        )),
        _ => None,
    }
}

/// Why `service` may not hold its console as a session, if it may not: the
/// image's audit lets a session hold its console only where it is one of
/// the set the unit builder writes sessions for (D-20261226-1715), and no
/// other unit opens one.
fn outside_the_console_sessions(service: &Service) -> Option<String> {
    let unit = format!("{}.service", service.program.name);
    atomos_config::expectations::console_session(&unit)
        .is_none()
        .then(|| {
            format!(
                "{unit} would open a login session on a console, which only {} do -- the set the \
             image's audit lets hold a console (atomos_config::expectations::CONSOLE_SESSIONS)",
                atomos_config::expectations::CONSOLE_SESSIONS
                    .iter()
                    .map(|session| session.unit)
                    .collect::<Vec<_>>()
                    .join(" and ")
            )
        })
}

/// What in a service's login session, or in the account's slice it is in, a
/// unit file cannot say, if anything.
fn unsayable_session(service: &Service) -> Option<String> {
    let account = match service.program.slice {
        Slice::Layer => None,
        Slice::Account(uid) => Some(format!("user-{uid}.slice")),
        Slice::Session(uid) => Some(atomos_peer::unit::session_slice(uid)),
    };
    if let Some(slice) = account {
        if service.program.session.is_some() {
            return Some(format!(
                "{slice} would say nothing of a service with a login session: logind moves the \
                 session's leader into a scope of its own"
            ));
        }
        if !matches!(service.program.user, User::Fixed(_)) {
            return Some(format!(
                "{slice} is an account's, and the service runs as no fixed account"
            ));
        }
    }
    if service.program.session.is_some() && service.program.console.is_some() {
        return Some(
            "a session's unit holds no console of its own: its console's holder is a unit \
             beside it, which the module writes (decision 0293, rule 2)"
                .to_owned(),
        );
    }
    if let Some(console) = service.program.console
        && service.program.user != User::Root(Root::ConsoleHolder)
    {
        return Some(format!(
            "tty{console} is held by the holder of a compositor's session's console alone, a \
             case of root's (decision 0293, rule 2)"
        ));
    }
    if service.program.user == User::Root(Root::ConsoleHolder) && service.program.console.is_none()
    {
        return Some(
            "the holder of a console holds one: it is given the console it holds".to_owned(),
        );
    }
    if let Some(console) = service.program.console
        && !(1..=63).contains(&console)
    {
        return Some(format!(
            "tty{console} is not a virtual console: they are numbered from 1 to 63"
        ));
    }
    if let Some(session) = &service.program.session {
        if let Some(why) = outside_the_console_sessions(service) {
            return Some(why);
        }
        if service.program.user == User::Dynamic {
            return Some(
                "a login session is an account's, and a dynamic user is nobody's".to_owned(),
            );
        }
        if session.pam.is_empty()
            || !session
                .pam
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Some(format!(
                "{:?} is not the name of a PAM service: lower-case letters, digits and `-`",
                session.pam
            ));
        }
        if !(1..=63).contains(&session.console) {
            return Some(format!(
                "tty{} is not a virtual console: they are numbered from 1 to 63",
                session.console
            ));
        }
        if let Some(name) = session
            .unset()
            .into_iter()
            .find(|name| service.program.environment.contains_key(*name))
        {
            return Some(format!(
                "{name} is taken out of a session's environment once PAM has run \
                 (UnsetEnvironment=), and a value of the unit's own with it: a session's \
                 program is told its runtime directory by $RUNTIME_DIRECTORY and its bus on \
                 its command line, and a compositor's names no place of the person's home"
            ));
        }
        if session.screen == Screen::NodesFromLogind {
            return unsayable_compositor_environment(service);
        }
    }
    None
}

/// Why a compositor's unit cannot say the environment `service` gives it,
/// if it cannot: a variable of Mesa's that its confinement says already,
/// or one beside those of [`COMPOSITOR_OWN`] -- a compositor's environment
/// is written whole (decision 0297, point 2).
fn unsayable_compositor_environment(service: &Service) -> Option<String> {
    if let Some((name, _)) = MESA_ENVIRONMENT
        .iter()
        .find(|(name, _)| service.program.environment.contains_key(name))
    {
        return Some(format!(
            "{name} is said by a compositor's confinement, once, and never by its unit's own \
             environment (measurement 0237)"
        ));
    }
    said_by_its_unit(service)
        .into_iter()
        .find(|name| !COMPOSITOR_OWN.contains(&name.as_str()))
        .map(|name| {
            format!(
                "{name} is no variable a compositor's unit says: its environment is written \
                 whole, its unit's own variables those of COMPOSITOR_OWN alone, so that it names \
                 no place of the person's home and no library or module to load (decision 0297, \
                 point 2)"
            )
        })
}

/// The names of the variables `service`'s unit says itself: its own, the
/// boot's identifier's and those of the person's own it sees.
fn said_by_its_unit(service: &Service) -> Vec<String> {
    service
        .program
        .environment
        .keys()
        .map(|name| name.word().to_owned())
        .chain(service.program.boot_in.map(|name| name.word().to_owned()))
        .chain(
            service
                .program
                .persons_own
                .iter()
                .flat_map(|own| own.environment(""))
                .map(|(name, _)| name),
        )
        .collect()
}

/// What a user of the moment would leave behind it, if anything (§12b).
///
/// Its uid is handed to the next service systemd starts once it stops
/// (`DynamicUser=` in systemd.exec(5)), so a pool or a dataset it made, or a
/// file it left beside the directories systemd makes and hands to it, would
/// be that service's -- a defect of ownership and of security at once.
///
/// One that reaches ZFS, or may write a path beside its own directories,
/// says why it makes nothing that outlasts it: a positive declaration,
/// [`atomos_program_manifest::ProgramManifest::leaves_nothing`], which a
/// reviewer reads and the audit of the finished image finds in its unit. Its commands are read as well, as a
/// second guard -- as written, and each script of atomos's own one runs
/// that the same step wrote -- and one that makes a pool or a dataset is
/// refused whatever it declares. The reading is no proof that one makes
/// none: a script may call another, or a program by a path it builds.
pub(super) fn left_behind(rootfs: &Rootfs, service: &Service) -> Option<String> {
    if service.program.user != User::Dynamic {
        return None;
    }
    if service.program.directories.runtime_preserved == super::Preserved::Yes {
        return Some(
            "a user of the moment keeps its runtime directory past its run, and what is in it \
             would belong to the uid the next service is given: it runs as an account that owns \
             what it keeps (§12b)"
                .to_owned(),
        );
    }
    if matches!(
        service.program.directories.group_access,
        super::GroupAccess::RuntimeRequests | super::GroupAccess::Connect
    ) {
        return Some(
            "a user of the moment shares its runtime directory with its group, which is its own \
             and no other service's: it runs as an account whose group the services it leaves \
             requests for are in (§12b)"
                .to_owned(),
        );
    }
    let reaches_zfs = service.program.devices.contains(&Device::Zfs);
    if service.program.leaves_nothing.is_none()
        && (reaches_zfs || !service.program.writable.is_empty())
    {
        let what = service.program.writable.first().map_or_else(
            || "reaches ZFS, whose datasets' roots belong to the user that makes them".to_owned(),
            |path| format!("may write {path}"),
        );
        return Some(format!(
            "a user of the moment {what}, and says nothing of why it leaves nothing there: what \
             it left would belong to the uid the next service is given. It declares why it \
             makes nothing that outlasts it, or runs as an account that owns what it makes \
             (§12b)"
        ));
    }
    let start = service.program.argv();
    let commands = service
        .program
        .start_before
        .iter()
        .chain([&start])
        .chain(&service.program.start_after)
        .chain(&service.program.stop_after)
        .chain([&service.program.reload])
        .chain(
            service
                .program
                .commands
                .iter()
                .chain(&service.run_if)
                .map(|command| &command.argv),
        );
    for command in commands {
        // A script this step wrote is read back as its own work, which is
        // no read of what it was given.
        let script = command
            .first()
            .filter(|program| {
                atomos_modulekit::rootfs::key_of(program)
                    .is_ok_and(|key| rootfs.changes().contains(&key))
            })
            .and_then(|program| rootfs.read(program))
            .filter(|bytes| bytes.starts_with(b"#!"))
            .map(String::from_utf8_lossy);
        let made = makes_a_dataset(&command.join(" "))
            .or_else(|| script.as_deref().and_then(makes_a_dataset));
        if let Some(made) = made {
            return Some(format!(
                "a user of the moment runs `{made}`, and ZFS gives what it makes to the user that \
                 makes it -- the uid the next service is given: it runs as root, for storage \
                 (§12b)"
            ));
        }
    }
    None
}

/// The ZFS command in `text` that makes a pool or a dataset, as a program
/// and its subcommand, if there is one: `zpool create` or `split`, `zfs
/// create`, `clone` or `receive`. Words are split as a shell splits a plain
/// line, at blanks and at what ends a command or a group.
fn makes_a_dataset(text: &str) -> Option<String> {
    let words: Vec<&str> = text
        .split(|c: char| c.is_whitespace() || matches!(c, ';' | '&' | '|' | '(' | ')' | '{' | '}'))
        .filter(|word| !word.is_empty())
        .collect();
    words.windows(2).find_map(|pair| {
        let program = pair[0].rsplit_once('/').map_or(pair[0], |(_, name)| name);
        let makes = matches!(
            (program, pair[1]),
            ("zpool", "create" | "split") | ("zfs", "create" | "clone" | "receive" | "recv")
        );
        makes.then(|| format!("{program} {}", pair[1]))
    })
}

/// What is wrong with a time limit a unit cannot say, if anything.
fn unsayable_time(time: Option<&str>) -> Option<String> {
    time.filter(|time| !is_span(time)).map(|time| {
        format!("{time:?} is not a span of time a unit says: a number and ms, s, min, h or d")
    })
}

/// What is wrong with a ceiling on open files, if anything: one that
/// leaves a service fewer than its three standard streams and one file
/// more, which no program runs with.
fn too_few_files(files: Option<u32>) -> Option<String> {
    files.filter(|files| *files < FEWEST_FILES).map(|files| {
        format!(
            "a ceiling of {files} open files leaves a service fewer than its standard streams \
             and one file more: {FEWEST_FILES} at least"
        )
    })
}

/// The fewest open files a ceiling leaves a service: its three standard
/// streams, and one file more.
const FEWEST_FILES: u32 = 4;

/// Whether `time` is a span systemd reads as it is written: a number, not
/// nought, and one unit of time -- milliseconds the shortest, for a wait
/// that must end within a moment.
pub(super) fn is_span(time: &str) -> bool {
    let digits = time.bytes().take_while(u8::is_ascii_digit).count();
    let (number, unit) = time.split_at(digits);
    !number.is_empty()
        && number.bytes().any(|digit| digit != b'0')
        && matches!(unit, "ms" | "s" | "min" | "h" | "d")
}

/// Whether `name` is a unit's name without its suffix as systemd takes
/// one: letters, digits and `:-_.\\@`, and no suffix of a unit's kind
/// already on it.
pub(super) fn is_unit_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() < 240
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b":-_.\\@".contains(&b))
        && ![
            ".service", ".timer", ".socket", ".target", ".mount", ".path",
        ]
        .iter()
        .any(|suffix| name.ends_with(suffix))
}

/// The first of a service's conditions a unit cannot say as it was given,
/// said, if any.
fn unsayable_conditions(conditions: &[(String, String)]) -> Option<String> {
    conditions
        .iter()
        .map(|(directive, value)| (directive, written::literal(value)))
        .find(|(directive, value)| !is_condition(directive) || !sayable_value(value))
        .map(|(directive, value)| {
            format!("{directive}={value:?} is not a condition a unit can say as it is")
        })
}

/// Whether `directive` is one of systemd's conditions: `Condition` and the
/// kind's name.
pub(super) fn is_condition(directive: &str) -> bool {
    directive
        .strip_prefix("Condition")
        .is_some_and(|kind| !kind.is_empty() && kind.bytes().all(|b| b.is_ascii_alphanumeric()))
}

/// Whether systemd reads a condition's `value` back as it was given: the
/// parser trims a value and joins a line ending in a backslash to the next;
/// `%` starts a specifier, and is doubled on the way in.
pub(super) fn sayable_value(value: &str) -> bool {
    !value.is_empty()
        && value.trim() == value
        && !value.ends_with('\\')
        && !value.chars().any(char::is_control)
}

/// Why a program of a person's session
/// ([`atomos_program_manifest::PersonsOwn`]) cannot be
/// said: one that runs as another than a named account -- the person --,
/// that has no runtime directory of its own or more than one to see the
/// person's own below -- more than one only where it withholds what it
/// keeps ([`atomos_program_manifest::Alone::withheld`]), each beside the
/// first a place of its own it keeps, the first still the one it sees the
/// person's own below --, one whose runtime directory's name holds a byte a
/// D-Bus address must escape -- the person's bus is told by its path below
/// it, unescaped, and the specification leaves unescaped only
/// `[-0-9A-Za-z_/.*]` ("Server Addresses"): an instance's `@` and a `\`
/// among those it escapes --, or that sets one of the variables it is told what it
/// sees by itself, which would say two things.
fn unsayable_persons_own(service: &Service) -> Option<String> {
    let own = service.program.persons_own.as_ref()?;
    if !matches!(service.program.user, User::Fixed(_)) {
        return Some(format!(
            "{} sees a person's own, and runs as no named account: it runs as the person",
            service.program.name
        ));
    }
    let directories = &service.program.directories;
    if directories.runtime.is_empty()
        || (directories.runtime.len() > 1 && !directories.alone.withheld)
    {
        return Some(format!(
            "{} sees a person's own below its runtime directory, and has {} of them: it has one",
            service.program.name,
            service.program.directories.runtime.len()
        ));
    }
    if let Some(runtime) = service.program.directories.runtime.first()
        && !runtime
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_/.*".contains(&byte))
    {
        return Some(format!(
            "{} sees a person's own below its runtime directory {runtime}, whose name a D-Bus \
             address must escape: name it of letters, digits and `-_/.*` alone",
            service.program.name
        ));
    }
    own.environment("")
        .iter()
        .find(|(name, _)| service.program.environment.contains_key(name.as_str()))
        .map(|(name, _)| {
            format!(
                "{} sets {name}, which it is told as it sees a person's own: said once",
                service.program.name
            )
        })
}
