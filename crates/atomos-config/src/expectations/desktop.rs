// SPDX-License-Identifier: Apache-2.0

//! The desktop session, claimed on the running machine (Q-465): what every
//! app's Help opens is there, and opens.
//!
//! **The manual's desktop pages** -- each page of its part The atomos
//! Desktop, the pages Help opens among them -- are there whole: the page,
//! what it loads and links to, and the search index it names, so that the
//! page shows and its search works with no network. The pages are the
//! manual's own list ([`crate::schema::desktop::pages`]), never a second.
//!
//! **A page handed to the desktop opens in the browser**: `text/html`
//! resolves to Chromium's desktop entry as GIO resolves it for
//! `GtkUriLauncher`, with its program there to run. Chromium is the desktop
//! image's browser and owns `text/html` (Q-528); a project that lays a
//! `mimeapps.list` of its own (`files`) chooses another, and the claim is
//! then that the type opens in an application installed on the machine,
//! whichever the project's list names.
//!
//! **Every script has a face** (decision 0254 section 5, Q10): the
//! machine's fonts, read as the PDF engine reads them for a font a
//! document does not embed, give a face for every script the engine draws,
//! and each Han script a face of its own region -- what the desktop's Noto
//! faces are there for, so that a package that drops a script is a failed
//! claim, not a document silently drawn from the standard 14.
//!
//! **The image's fonts are mapped, a person's squashfs read** (decision
//! 0393, SC-20; decision 0061, amended 2026-12-27): the record of the
//! verified layer's device atomos-init wrote is root's alone to change; a
//! face of the machine's own is mapped as the user interface library maps
//! it -- a file of the verified layer, its mapping the bytes a read gives;
//! a face copied up into the root's layer in memory by root is mapped
//! still, and once given to another user is refused a mapping and read
//! (the coordinator's ruling D-20261227-1526-33); and the same face of the partition the system was read from,
//! mounted as squashfs through a loop device, as a person's image is, past
//! dm-verity, is refused a mapping and read (`atomos-testd mapping`).
//!
//! **The kiosk's login is not there** (the owner, 2026-12-22): the kiosk's
//! unit logs its account in at boot with no password, and a machine with a
//! session for people never carries it -- systemd knows no such unit, and
//! starts none. The check of the file and the build's audit refuse it
//! first; this is the machine's own word for it.
//!
//! **No virtual console is drawn on the screen** (decision 0269): the
//! firmware's logo stays on it from power-on until the compositor takes it,
//! which Debian's kernel -- its framebuffer console takes the screen at
//! once, with no deferred takeover -- allows only where no virtual console
//! is mapped to a framebuffer ([`UNMAPPED_CONSOLES`]). The claim reads
//! the kernel's own word for it: no virtual console's driver is the
//! framebuffer console's.
//!
//! **The control group hierarchy favours dynamic modifications** (rule
//! R22.51, measurement 0216): every start of an app in a unit of its own
//! changes the hierarchy, and [`FAVOURED_DYNAMIC_MODIFICATIONS`] has the
//! kernel favour such changes over forks and exits. The claim reads the
//! kernel's own word for it: the options it shows for the cgroup2
//! hierarchy, in the mount table of the process that asks.
//!
//! The power service the Settings and the settings daemon ask is every
//! machine's, and so are its claims (`power`).
//!
//! **The session runs, and each app it carries** (19-sessioncompose's
//! claims, written here first, roadmap M22.298): the session's
//! unit is active -- the person logged in and the compositor in the
//! session -- and each app the Desktop root takes with the applications
//! the block chooses, the Settings among them, is an active unit of the
//! person's service manager, `app-<identifier>.service`, asked of that
//! manager by systemd's own way to it (`--user --machine=<person>@.host`).
//! The apps a machine claims are the ones it carries, so that the desktop
//! alone claims the Settings alone and an application chosen claims it.
//!
//! **The compositor is undumpable from its exec on** (lane lockrecord): its
//! program is executable and not readable by the person it runs as
//! (`atomos_programs::Program::undumpable`), so that the kernel starts it
//! undumpable and no other process of the person's reaches the lock's
//! record it is handed at its start. PID 1 executes it in the machine's
//! user namespace; and the kernel keeps a program its person cannot read
//! the machine's even where she starts it in a namespace of her own
//! (`would_dump` in `fs/exec.c`), where she would hold the capability it
//! asks of a tracer (`docs/modules/hardening.md`, "Who may trace a
//! process"). Two claims hold it, for it takes
//! both: the file's mode, whose breaker lays a readable copy over it, the
//! compositor's program as it was laid before; and its owner, root, whose
//! breaker lays a copy of the same mode another user owns -- who may read
//! it, the mode's bits for others being no bits of the owner's.
//!
//! **The session's compositor is watched** (archreview-r73 R73-22): its
//! unit has systemd's watchdog of
//! [`COMPOSITOR_WATCHDOG`](crate::schema::desktop::COMPOSITOR_WATCHDOG), as the kiosk's
//! compositor has, so that a compositor whose loop stands still while it
//! works -- stopped by a signal, or caught in a turn -- is ended by systemd
//! rather than leaving the person's screen frozen for good, and the unit's
//! own restart policy acts on it; at rest it is not watched, and is again
//! as it wakes (`atomos_journal::notify::Watch`).
//!
//! **Its toolkit speaks its person's language** (roadmap M12.36): the
//! catalogues of GTK, libadwaita and GLib, and of GtkSourceView and
//! libgweather where an application it carries lays them, translate what
//! they are asked as their releases do, for the machine's locale
//! ([`super::toolkit`]).
//!
//! A machine without a desktop session is claimed to have neither by having
//! no claim of either: what it does not carry is the image's business, and
//! the image tree's test holds it.

use super::{AddedUnit, Breaker, Check, Expectation, Level, Origin, Outcome, Section, Why};
use crate::schema::desktop::{BROWSER, MANUAL, SESSION, pages};
use crate::schema::{Config, FileCopy};

/// What the kernel's command line of a machine with a desktop session says
/// beyond every image's: [`UNMAPPED_CONSOLES`] and
/// [`FAVOURED_DYNAMIC_MODIFICATIONS`], each claimed by what the running
/// kernel reports of it.
pub const DESKTOP_COMMAND_LINE: &[&str] = &[UNMAPPED_CONSOLES, FAVOURED_DYNAMIC_MODIFICATIONS];

/// Every virtual console mapped to framebuffer 9, which no driver
/// registers (decision 0269, measurement 0187), so that the framebuffer
/// console takes over none -- neither the firmware's `efifb` as the kernel
/// starts nor the GPU driver's as it loads -- and the firmware's logo stays
/// on the screen, untouched, until the compositor takes it (`fbcon=map:`,
/// `drivers/video/fbdev/core/fbcon.c`). Debian's kernel is built without
/// the framebuffer console's deferred takeover, which would leave the
/// screen alone until text is written to it; this is the one switch it has
/// for the same. No text reaches the screen from the kernel or from
/// systemd either way: the serial line and the journal keep every line.
pub const UNMAPPED_CONSOLES: &str = "fbcon=map:9";

/// The cgroup2 hierarchy mounted favouring dynamic modifications (rule
/// R22.51, measurement 0216), which the kernel's documentation states as
/// "Reduce the latencies of dynamic cgroup modifications such as task
/// migrations and controller on/offs at the cost of making hot path
/// operations such as forks and exits more expensive"
/// (`Documentation/admin-guide/cgroup-v2.rst`, `favordynmods`, as Linux
/// 6.12.122's source says it), and "the static usage pattern of creating a
/// cgroup, enabling controllers, and then seeding it with
/// `CLONE_INTO_CGROUP` is not affected by this option".
///
/// Every start of an app in a unit of its own changes the hierarchy while
/// the session runs: a control group made, its controllers turned on, its
/// first process placed -- systemd 257 seeds it with `CLONE_INTO_CGROUP`
/// (`pidfd_spawn` with `posix_spawnattr_setcgroup_np`, glibc 2.39), so what
/// the word changes for an app is the rest of the start, measured, not
/// argued. Measurement 0216 holds both sides on one guest, in
/// boots alternated with and without the word: what an app's start gains,
/// and what forks and exits pay, one at a time and on every processor at
/// once. The word rather than a remount: it is the kernel's default for
/// every mount and remount of the hierarchy, so that systemd's first mount
/// has it, and no option of the hierarchy's takes it away while the machine
/// runs.
pub const FAVOURED_DYNAMIC_MODIFICATIONS: &str = "cgroup_favordynmods=true";

/// What the kernel shows among the cgroup2 hierarchy's own options -- its
/// superblock's, the last field of its line in the mount table -- where it
/// favours dynamic modifications (`cgroup_show_options`,
/// `kernel/cgroup/cgroup.c`).
pub const FAVOURED_MOUNT_OPTION: &str = "favordynmods";

/// Where the control group hierarchy is mounted, the unified one alone on
/// a machine of atomos's: what the claim of its options asks.
pub const CONTROL_GROUP_HIERARCHY: &str = "/sys/fs/cgroup";

/// The file system the control group hierarchy is, as the mount table
/// names its type.
pub const CONTROL_GROUP_FILE_SYSTEM: &str = "cgroup2";

/// Whether a virtual console is drawn on the screen: the framebuffer
/// console is the driver of one of them and bound to it, as
/// `/sys/class/vtconsole` says -- `name` is the driver's, `(M) frame buffer
/// device` for fbcon (the mark is `vt.c`'s for a driver registered after
/// the kernel's first, built in or not), and `bind` 1 where it draws the
/// consoles. Each that does is said. Its one argument is the root the
/// tree is read under, none on the machine, a directory of a test's own in
/// its oracle.
const CONSOLE_ON_THE_SCREEN: &str = "set -- \"${1-}\"/sys/class/vtconsole/vtcon*; \
     [ -r \"$1/name\" ] || exit 2; drawn=0; for console; do \
     read -r driver < \"$console/name\" || exit 2; read -r bound < \"$console/bind\" || exit 2; \
     case $bound:$driver in 1:*'frame buffer'*) echo \"$console: $driver draws the virtual \
     consoles on the screen\"; drawn=1;; esac; done; exit $drawn";

/// The directories GIO reads a `mimeapps.list` from on a machine, as the
/// MIME applications associations specification gives them: the
/// administrator's and the distribution's.
const DEFAULTS_READ_FROM: [&str; 3] = [
    "/etc/xdg",
    "/usr/local/share/applications",
    "/usr/share/applications",
];

/// The applications directory a breaker hides: where Chromium's entry and
/// every other browser's Debian package puts its own.
const APPLICATIONS: &str = "/usr/share/applications";

/// The machine's fonts, which the PDF engine draws a font a document does
/// not embed from (decision 0254 section 5), and a breaker hides.
const FONTS: &str = "/usr/share/fonts";

/// The partition the system was read from, as atomos-init names it for
/// systemd (`atomos_init::slot::VOLATILE_ROOT`): the image's squashfs, read
/// past dm-verity when mounted from it.
const VOLATILE_ROOT: &str = "/run/systemd/volatile-root";

/// Whether a project's own files lay a list of defaults GIO reads: a
/// `mimeapps.list` -- or a desktop's own `<desktop>-mimeapps.list` -- in a
/// directory it reads, or a tree copied into one.
fn lays_its_own_defaults(files: &[FileCopy]) -> bool {
    files.iter().any(|file| {
        let to = std::path::Path::new(&file.to.value);
        let named = to
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name == "mimeapps.list" || name.ends_with("-mimeapps.list"));
        let into_read = |path: &std::path::Path| {
            DEFAULTS_READ_FROM
                .iter()
                .any(|dir| path == std::path::Path::new(dir))
        };
        (named && to.parent().is_some_and(into_read)) || into_read(to)
    })
}

/// What a desktop session's machine claims.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let Some(desktop) = &config.desktop else {
        return Vec::new();
    };
    let origin = || Origin::placed("desktop", desktop);
    let mut out: Vec<Expectation> = pages()
        .into_iter()
        .map(|page| {
            let path = format!("{MANUAL}/{page}");
            // Removed: what a missing page is, and what Help then says.
            let aside = format!("/run/atomos-broken-{}", page.replace('/', "-"));
            Expectation {
                breaker: Breaker::Commands {
                    breaks: format!("mv {path} {aside}"),
                    mends: format!("mv {aside} {path}"),
                    outcome: Outcome::Otherwise,
                },
                id: format!("desktop:manual/{page}"),
                level: Level::Two,
                origin: origin(),
                check: Check::ManualPage { path },
            }
        })
        .collect();
    out.push(opens_in_nothing(config, origin()));
    // The fonts hidden under an empty directory, for as long as the breaker
    // holds: no script has a face.
    out.push(Expectation {
        breaker: Breaker::Commands {
            breaks: format!("mount -t tmpfs -o mode=0755 atomos-broken-fonts {FONTS}"),
            mends: format!("umount {FONTS}"),
            outcome: Outcome::Otherwise,
        },
        id: "desktop:fonts/scripts".to_owned(),
        level: Level::Three,
        origin: origin(),
        check: Check::FontScripts {
            directory: FONTS.to_owned(),
        },
    });
    out.push(fonts_mapped(origin()));
    out.push(no_kiosk_login(origin()));
    // What the Desktop root takes with the applications the block chooses.
    let carried = atomos_programs::desktop_of(desktop.value.chosen());
    // An application chosen is claimed at the line that chose it; the
    // Settings, which every desktop carries, at the block's. The session
    // opens for the block's first person.
    let chosen = || match (&desktop.value.applications, &desktop.value.without) {
        (Some(list), _) => Origin::placed("desktop.applications", list),
        (None, Some(list)) => Origin::placed("desktop.without", list),
        (None, None) => origin(),
    };
    let apps: Vec<(&atomos_programs::Program, Origin)> = carried
        .iter()
        .copied()
        .filter(|program| program.role == atomos_programs::Role::App)
        .map(|app| (app, if app.desktop { origin() } else { chosen() }))
        .collect();
    out.extend(desktop.value.users.iter().take(1).flat_map(|person| {
        apps.iter()
            .filter_map(move |(app, origin)| app_openable(&person.value, app, origin.clone()))
    }));
    out.push(session_runs(origin()));
    out.push(compositor_as_shipped(
        &format!("{SESSION}.service"),
        "desktop",
        origin(),
    ));
    out.push(undumpable_compositor(origin()));
    out.push(root_s_compositor(origin()));
    out.push(watched(origin()));
    out.extend(super::toolkit::claims(
        &config.locale.value,
        &carried,
        &Origin::placed("locale", &config.locale),
    ));
    out.push(console_off_the_screen(origin()));
    out.push(favoured_dynamic_modifications(origin()));
    // The media service's mounter, where the image carries it.
    out.extend(
        carried
            .contains(&&atomos_programs::HOTPLUG)
            .then(|| mounter_in_the_machine_s_namespace(origin())),
    );
    out
}

/// The console kept off the screen a session draws on: a word of the
/// kernel's command line, held as it booted.
fn console_off_the_screen(origin: Origin) -> Expectation {
    Expectation {
        breaker: Breaker::Unbreakable(
            Why::SetAtStart,
            "a word of the kernel's command line, read once as it boots: only another boot \
         changes it",
        ),
        id: "desktop:screen/console".to_owned(),
        level: Level::Two,
        origin,
        check: Check::CommandSucceeds {
            argv: ["sh", "-c", CONSOLE_ON_THE_SCREEN, "sh"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
        },
    }
}

/// The media service's mounter holds the baseline but for what would give
/// it a mount namespace of its own (`atomos_program_manifest::THE_MACHINES`,
/// the table the unit module writes its unit from), and has no private
/// mounts or network, which would give it one too: as `systemctl show`
/// reads its unit, so that a mount it makes is the machine's, for Files
/// (the coordinator's ruling of 2026-12-30). Broken by `ProtectSystem=`
/// dropped in, which would keep every mount it makes from the machine.
fn mounter_in_the_machine_s_namespace(origin: Origin) -> Expectation {
    let unit = super::hardening::MOUNTER_UNIT;
    let mut shown: Vec<(&str, &str)> =
        super::baseline_as_systemd_shows(atomos_program_manifest::THE_MACHINES).collect();
    shown.extend([("PrivateMounts", "no"), ("PrivateNetwork", "no")]);
    let properties: Vec<&str> = shown.iter().map(|(property, _)| *property).collect();
    // A property set to nothing -- `TemporaryFileSystem=` lifted -- left out
    // on both sides: whether `systemctl show` prints it empty or not at all
    // is systemd's to choose, and either says nothing is set.
    let expected: Vec<String> = shown
        .iter()
        .filter(|(_, value)| !value.is_empty())
        .map(|(property, value)| format!("'{property}={value}'"))
        .collect();
    Expectation {
        breaker: super::dropped_in(unit, Section::Service, "ProtectSystem=strict\n"),
        id: "desktop:media/mounter_in_the_machine_s_namespace".to_owned(),
        level: Level::Two,
        origin,
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                // Sorted on both sides: systemd prints them in an order of
                // its own.
                format!(
                    "[ \"$(systemctl show --property={} {unit} | grep -v '=$' | sort)\" = \
                     \"$(printf '%s\\n' {} | sort)\" ]",
                    properties.join(","),
                    expected.join(" ")
                ),
            ],
        },
    }
}

/// The cgroup2 hierarchy favours dynamic modifications
/// ([`FAVOURED_DYNAMIC_MODIFICATIONS`]): the option the kernel shows among
/// the own options of the hierarchy seen at its place, in the mount table
/// of the process that asks -- not a word anywhere in the table, which a
/// volume's place or label could hold. Unbreakable: the word sets
/// the kernel's default for every mount and remount of the hierarchy, and
/// no option of the hierarchy's clears it.
fn favoured_dynamic_modifications(origin: Origin) -> Expectation {
    Expectation {
        breaker: Breaker::Unbreakable(
            Why::SetAtStart,
            "a word of the kernel's command line, read once as it boots: every later mount and \
             remount of the hierarchy carries it, and only another boot changes it",
        ),
        id: "desktop:cgroup/favordynmods".to_owned(),
        level: Level::Two,
        origin,
        check: Check::MountOption {
            point: CONTROL_GROUP_HIERARCHY.to_owned(),
            kind: CONTROL_GROUP_FILE_SYSTEM.to_owned(),
            option: FAVOURED_MOUNT_OPTION.to_owned(),
        },
    }
}

/// The browser's program moved aside: an entry GIO passes over, so that
/// the type opens in nothing.
fn opens_in_nothing(config: &Config, origin: Origin) -> Expectation {
    Expectation {
        // Every application's entry hidden, the browser's among them,
        // whichever the defaults name: the type opens in nothing.
        breaker: Breaker::Commands {
            breaks: format!(
                "mount -t tmpfs -o mode=0755 atomos-broken-applications {APPLICATIONS}"
            ),
            mends: format!("umount {APPLICATIONS}"),
            outcome: Outcome::Otherwise,
        },
        id: "desktop:opens/text/html".to_owned(),
        level: Level::Three,
        origin,
        check: Check::DefaultApplication {
            media_type: "text/html".to_owned(),
            entry: (!lays_its_own_defaults(&config.files)).then(|| BROWSER.to_owned()),
        },
    }
}

/// The session's unit is active: the person logged in on the first
/// console, and the compositor in the session. Broken by stopping it, which
/// logs the person out, and mended by starting it again.
fn session_runs(origin: Origin) -> Expectation {
    let unit = format!("{SESSION}.service");
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!("systemctl stop {unit}"),
            mends: format!("systemctl start {unit}"),
            outcome: Outcome::Otherwise,
        },
        id: "desktop:session".to_owned(),
        level: Level::Three,
        origin,
        check: Check::UnitActive { unit },
    }
}

/// `app`, which the session carries, is a unit of `person`'s service
/// manager that loads: there to be started by the session bus when it is
/// opened, as no app runs before it is used (rulebook R22.63), asked of the
/// manager as systemd's manual has root ask a person's
/// (`--user --machine=<person>@.host`). Not whether it runs: the person may
/// have opened it or not. Broken by masking the unit for as long as the
/// machine runs, stopping it where it runs, so that it cannot be opened;
/// mended by taking the mask away, nothing started. None for a program with
/// no identifier, which no app is.
fn app_openable(
    person: &str,
    app: &atomos_programs::Program,
    origin: Origin,
) -> Option<Expectation> {
    let unit = format!("app-{}.service", app.identifier?);
    let manager = format!("--machine={person}@.host");
    Some(Expectation {
        breaker: Breaker::Commands {
            breaks: format!("systemctl --user {manager} mask --runtime --now {unit}"),
            mends: format!("systemctl --user {manager} unmask --runtime {unit}"),
            outcome: Outcome::Otherwise,
        },
        id: format!("desktop:app/{}", crate::schema::desktop::name(app)),
        level: Level::Three,
        origin,
        check: Check::CommandOutputContains {
            argv: [
                "systemctl",
                "--user",
                manager.as_str(),
                "show",
                "--property=LoadState",
                unit.as_str(),
            ]
            .map(str::to_owned)
            .to_vec(),
            needle: "LoadState=loaded".to_owned(),
        },
    })
}

/// What starts the compositor with what a test asks of it: its argument
/// `--check-every-frame`, the one word a test gives it first. Its debug
/// detail -- each frame's record, the diagnosis of ends and frames, the
/// attribution of frames -- is no argument: it follows the image's
/// `diagnostics` block (decision 0352).
const ASKED: &str = "--check-every-frame";

/// `unit`, which starts the compositor, starts it as it ships: with no
/// `--check-every-frame` -- the check of every frame, which only a test
/// image's drop-in asks for (the coordinator's ruling Q1, 2026-12-27: no
/// signal, and no argument but a test's, changes what a shipped program
/// does). The image's own units are held to none of a test's words at its
/// build (`atomos-modules`' desktop tests).
/// Claimed as `<module>:compositor/as-shipped`, from `origin`. Broken by a
/// drop-in that asks for the check, which systemd reads as it is laid
/// ([`super::dropped_in`]): what systemd starts next changes, the running
/// compositor does not.
pub(super) fn compositor_as_shipped(unit: &str, module: &str, origin: Origin) -> Expectation {
    Expectation {
        breaker: super::dropped_in(
            unit,
            Section::Service,
            &format!(
                "ExecStart=\nExecStart={} {ASKED}",
                atomos_programs::COMPOSITOR.path
            ),
        ),
        id: format!("{module}:compositor/as-shipped"),
        level: Level::Two,
        origin,
        check: Check::CommandOutputExcludes {
            argv: vec![
                "systemctl".to_owned(),
                "show".to_owned(),
                "--property=ExecStart".to_owned(),
                unit.to_owned(),
            ],
            needle: ASKED.to_owned(),
        },
    }
}

/// The compositor's program as the build lays it: executable and not
/// readable by those who run it, so that the kernel starts the session's
/// compositor undumpable. Broken by a readable copy laid over it, for as
/// long as the breaker holds: the next compositor started is dumpable,
/// and refuses the record it is handed.
fn undumpable_compositor(origin: Origin) -> Expectation {
    let path = atomos_programs::COMPOSITOR.path;
    let readable = "/run/atomos-broken-compositor";
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "cp {path} {readable} && chmod 0755 {readable} && mount --bind {readable} {path}"
            ),
            mends: format!("umount {path} && rm {readable}"),
            outcome: Outcome::Otherwise,
        },
        id: "desktop:compositor/undumpable".to_owned(),
        level: Level::Two,
        origin,
        check: Check::FileMode {
            path: path.to_owned(),
            bits: atomos_programs::COMPOSITOR.mode(),
        },
    }
}

/// The compositor's program owned by root: the mode alone keeps it from
/// its person's reading only where the person is not its owner, for an
/// owner reads by the owner's bits. Broken by a copy of the same mode
/// another user owns laid over it, for as long as the breaker holds: the
/// mode's claim holds under it, this one fails.
fn root_s_compositor(origin: Origin) -> Expectation {
    let path = atomos_programs::COMPOSITOR.path;
    let another_s = "/run/atomos-broken-compositor-owner";
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "cp {path} {another_s} && chmod {:04o} {another_s} && chown nobody {another_s} \
                 && mount --bind {another_s} {path}",
                atomos_programs::COMPOSITOR.mode()
            ),
            mends: format!("umount {path} && rm {another_s}"),
            outcome: Outcome::Otherwise,
        },
        id: "desktop:compositor/owner".to_owned(),
        level: Level::Two,
        origin,
        check: Check::FileOwner {
            path: path.to_owned(),
            owner: "root".to_owned(),
        },
    }
}

/// That the atomos Desktop's compositor, run by `unit`, is watched -- a
/// person's session's and a graphical kiosk's alike, one program with one
/// loop: systemd ends it once its loop has said nothing for
/// [`COMPOSITOR_WATCHDOG`] while it works -- stopped by a signal, or caught
/// in a turn -- rather than leaving the screen frozen, and the unit's own
/// `Restart=` acts on it. Asked of the run, as systemd handed it its time
/// (`RunWatched`), never of `systemctl show --property=WatchdogUSec`, which
/// says nought while the compositor rests. Broken by a drop-in that turns
/// the watchdog off, and the unit started again over it, as over the
/// drop-in's removal: systemd fixes a run's watchdog time as the run starts
/// (the reload alone left the claim holding in the broken run, seen on the
/// desktop's machine, 2026-12-27).
///
/// [`COMPOSITOR_WATCHDOG`]: crate::schema::desktop::COMPOSITOR_WATCHDOG
pub(super) fn compositor_watched(unit: &str, id: &str, origin: Origin) -> Expectation {
    use crate::schema::desktop::COMPOSITOR_WATCHDOG;
    // Whole seconds, as the schema holds it.
    const MICROS: u64 = COMPOSITOR_WATCHDOG.as_secs() * 1_000_000;
    let restarted = format!("systemctl restart {unit}");
    Expectation {
        breaker: super::dropped_in_sections(
            unit,
            &[(Section::Service, "WatchdogSec=0\n")],
            Some((&restarted, &restarted)),
        ),
        id: id.to_owned(),
        level: Level::Three,
        origin,
        check: Check::RunWatched {
            unit: unit.to_owned(),
            micros: MICROS,
        },
    }
}

/// `desktop:fonts/mapped` (decision 0393, SC-20): the image's fonts mapped
/// as the user interface library maps them, and a file another than root
/// may write or a squashfs reached another way read (`atomos-testd
/// mapping`). Its breaker lays a face of a file system in memory over the
/// fonts, for as long as it holds: the first face is no file of the
/// verified layer, and is read, not mapped -- and the only one, none left
/// to copy up.
fn fonts_mapped(origin: Origin) -> Expectation {
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "mount -t tmpfs -o mode=0755 atomos-broken-fonts {FONTS} && \
                 printf 'glyphs\\n' > {FONTS}/face.ttf"
            ),
            mends: format!("umount {FONTS}"),
            outcome: Outcome::Otherwise,
        },
        id: "desktop:fonts/mapped".to_owned(),
        level: Level::Three,
        origin,
        check: Check::CommandSucceeds {
            argv: [super::reading::TESTD, "mapping", FONTS, VOLATILE_ROOT]
                .into_iter()
                .map(str::to_owned)
                .collect(),
        },
    }
}

/// systemd knows no kiosk unit on a desktop's machine. Broken by adding
/// one, a unit that does nothing, where systemd reads units first
/// ([`AddedUnit`]), for as long as the breaker holds.
fn no_kiosk_login(origin: Origin) -> Expectation {
    let unit = format!("{}.service", crate::schema::kiosk::UNIT);
    let added = AddedUnit::new(&unit);
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "{} && systemctl daemon-reload",
                added.laid(&[(Section::Service, "ExecStart=/bin/true")])
            ),
            mends: format!("rm {} && systemctl daemon-reload", added.file()),
            outcome: Outcome::Otherwise,
        },
        id: "desktop:no-kiosk".to_owned(),
        level: Level::Two,
        origin,
        check: Check::CommandOutputContains {
            argv: vec![
                "systemctl".to_owned(),
                "show".to_owned(),
                "--property=LoadState".to_owned(),
                unit,
            ],
            needle: "LoadState=not-found".to_owned(),
        },
    }
}

/// That the session's compositor is watched
/// ([`compositor_watched`]).
fn watched(origin: Origin) -> Expectation {
    compositor_watched(&format!("{SESSION}.service"), "desktop:watched", origin)
}
