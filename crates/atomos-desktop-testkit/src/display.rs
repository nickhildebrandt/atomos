// SPDX-License-Identifier: Apache-2.0

//! The headless display a test of a window draws on: Weston's headless
//! backend, a Wayland compositor that shows nothing and needs no GPU, and a
//! session bus of its own beside it, both in a runtime directory that is the
//! test's alone and removed when the display is dropped.
//!
//! A window is drawn by GTK itself, with its Cairo renderer, into memory it
//! shares with the compositor; the compositor's own renderer is Weston's
//! no-op one, since what a test compares is what GTK drew. The bus is the
//! test's so that an app registers its name, and answers a second instance,
//! where no running session sees it: an app under test on the developer's
//! own bus would be the instance a second start reaches.
//!
//! The harness is the one crate of the atomos Desktop that starts programs,
//! these two at the paths Debian installs them, with an argument list and an
//! environment written whole -- as `atomos-testkit` starts QEMU (§3). Each
//! is started under util-linux's `setpriv --pdeathsig KILL`, so that a
//! harness killed past its deadline leaves no compositor or bus running
//! behind it, and is killed when the harness lets go of it in any other way.

use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use atomos_testkit::timeout::Timeout;
use tempfile::TempDir;

/// The compositor, where `weston` installs it.
pub const WESTON: &str = "/usr/bin/weston";

/// The bus daemon, where `dbus-daemon` installs it.
pub const DBUS_DAEMON: &str = "/usr/bin/dbus-daemon";

/// util-linux's `setpriv`, which every program the harness starts is
/// started under: it asks the kernel to kill the program when the thread
/// that started it ends (`PR_SET_PDEATHSIG`), then becomes the program.
pub const SETPRIV: &str = "/usr/bin/setpriv";

/// The directory of the fonts every test draws with, where
/// `fonts-dejavu-core` installs them: one family, so that a reference
/// picture is the same on every machine whatever else it has installed.
pub const FONTS: &str = "/usr/share/fonts/truetype/dejavu";

/// The faces of that directory a test draws with: `fonts-dejavu-core`'s,
/// and no other. `fonts-dejavu-extra` and `fonts-dejavu-mono` install theirs
/// into the same directory, and a machine with them drew an italic `x` from
/// the oblique face where one without them drew it upright.
pub const FACES: [&str; 4] = [
    "DejaVuSans.ttf",
    "DejaVuSans-Bold.ttf",
    "DejaVuSerif.ttf",
    "DejaVuSerif-Bold.ttf",
];

/// The messages category of the C library's own `C.UTF-8` locale, where
/// Debian's `libc-bin` installs it.
pub const MESSAGES: &str = "/usr/lib/locale/C.utf8/LC_MESSAGES/SYS_LC_MESSAGES";

/// The locale a test's messages are in: `qaa`, the first of the language
/// codes ISO 639-2 reserves for local use, which no catalogue of the
/// machine's is for. The C library translates nothing in the `C` and
/// `C.UTF-8` locales; in this one it translates exactly what a test
/// compiles for it, and GTK's own messages stay as GTK writes them.
pub const LOCALE: &str = "qaa";

/// The system's data directory: what a test's process sees of it is
/// [`Display::data`].
pub const SYSTEM_DATA: &str = "/usr/share";

/// What of [`SYSTEM_DATA`] a test's process does not see: the programs
/// installed, whose desktop entries would let a test start the machine's
/// own browser or file manager.
pub const HIDDEN_DATA: [&str; 1] = ["applications"];

/// The name of the display's Wayland socket in its runtime directory.
const SOCKET: &str = "wayland-atomos";

/// The name of the bus's socket in the runtime directory.
const BUS: &str = "bus";

/// How often the harness looks for a socket it waits for.
const POLL: Duration = Duration::from_millis(10);

/// What went wrong starting the display.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The runtime directory, or a file in it, could not be made.
    #[error("the display's runtime directory could not be made")]
    Directory(#[source] io::Error),
    /// A program could not be started.
    #[error("{program} could not be started: install it (ci/host-setup.sh)")]
    Start {
        /// The program.
        program: &'static str,
        /// Why.
        #[source]
        source: io::Error,
    },
    /// A program ended before its socket appeared.
    #[error("{program} ended before it listened, {status}; its log is {log}")]
    Ended {
        /// The program.
        program: &'static str,
        /// How it ended.
        status: std::process::ExitStatus,
        /// Where it wrote what it said.
        log: PathBuf,
    },
    /// A program's socket did not appear in time.
    #[error("{program} did not listen within {waited:?}; its log is {log}")]
    Silent {
        /// The program.
        program: &'static str,
        /// How long the harness waited.
        waited: Duration,
        /// Where it wrote what it said.
        log: PathBuf,
    },
    /// Whether a program was still running could not be asked.
    #[error("whether a program of the display still runs could not be asked")]
    Wait(#[source] io::Error),
}

/// A running headless display and its session bus.
#[derive(Debug)]
pub struct Display {
    compositor: Running,
    bus: Running,
    runtime: TempDir,
}

/// A program the harness started, killed and reaped when it is dropped --
/// on every path, an error's among them.
#[derive(Debug)]
pub(crate) struct Running(pub(crate) Child);

impl Drop for Running {
    fn drop(&mut self) {
        // Already ended is as good as killed, and a drop has nobody to tell
        // that it was.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// `program`, to be started under [`SETPRIV`] so that it dies with the
/// thread that starts it.
pub(crate) fn orphanless(program: impl AsRef<std::ffi::OsStr>) -> Command {
    let mut command = Command::new(SETPRIV);
    command.args(["--pdeathsig", "KILL", "--"]).arg(program);
    command
}

impl Display {
    /// Starts the compositor and the bus, and returns once both listen.
    ///
    /// # Errors
    ///
    /// When the directory cannot be made, a program cannot be started, or
    /// it ends or stays silent before it listens.
    pub fn start() -> Result<Self, Error> {
        // Under the system's temporary directory, not CARGO_TARGET_TMPDIR
        // (§5d rule 31): Weston and the bus daemon bind their sockets by
        // path, and a socket's path is cut at 108 bytes.
        let runtime = tempfile::Builder::new()
            .prefix("atomos-display-")
            .tempdir()
            .map_err(Error::Directory)?;
        for directory in ["home", "config", "data", "cache", "state", "fontconfig"] {
            std::fs::create_dir(runtime.path().join(directory)).map_err(Error::Directory)?;
        }
        // The locale is the C library's C.UTF-8 in everything but its
        // name, whose messages category is all a locale of messages needs.
        let messages = runtime
            .path()
            .join("locale")
            .join(LOCALE)
            .join("LC_MESSAGES");
        std::fs::create_dir_all(&messages).map_err(Error::Directory)?;
        std::fs::copy(MESSAGES, messages.join("SYS_LC_MESSAGES")).map_err(Error::Directory)?;
        shared(Path::new(SYSTEM_DATA), &runtime.path().join("share")).map_err(Error::Directory)?;
        std::fs::write(
            runtime.path().join("fonts.conf"),
            fonts(&runtime.path().join("fontconfig")),
        )
        .map_err(Error::Directory)?;
        let compositor = started(
            WESTON,
            orphanless(WESTON)
                .args([
                    "--backend=headless",
                    "--renderer=noop",
                    "--no-config",
                    "--idle-time=0",
                    "--width=1280",
                    "--height=1024",
                ])
                .arg(format!("--socket={SOCKET}"))
                .env_clear()
                .env("XDG_RUNTIME_DIR", runtime.path()),
            &runtime.path().join("weston.log"),
        )?;
        let mut display = Self {
            compositor,
            bus: started(
                DBUS_DAEMON,
                orphanless(DBUS_DAEMON)
                    .args(["--session", "--nofork", "--nopidfile", "--nosyslog"])
                    .arg(format!(
                        "--address=unix:path={}",
                        runtime.path().join(BUS).display()
                    ))
                    .env_clear()
                    .env("XDG_RUNTIME_DIR", runtime.path()),
                &runtime.path().join("bus.log"),
            )?,
            runtime,
        };
        let deadline = Instant::now() + Timeout::Start.duration();
        let socket = display.runtime.path().join(SOCKET);
        let log = display.runtime.path().join("weston.log");
        listening(WESTON, &mut display.compositor.0, &socket, &log, deadline)?;
        let socket = display.runtime.path().join(BUS);
        let log = display.runtime.path().join("bus.log");
        listening(DBUS_DAEMON, &mut display.bus.0, &socket, &log, deadline)?;
        Ok(display)
    }

    /// The system's data directory as a test's process sees it: every entry
    /// of [`SYSTEM_DATA`] but [`HIDDEN_DATA`] -- the icon and sound
    /// themes, the MIME database, the schemas -- and no program the machine
    /// has installed.
    #[must_use]
    pub fn data(&self) -> PathBuf {
        self.runtime.path().join("share")
    }

    /// The environment of a process that draws on the display, whole: no
    /// variable of the machine's own session reaches it.
    #[must_use]
    pub fn environment(&self) -> Vec<(OsString, OsString)> {
        let runtime = self.runtime.path();
        let under = |name: &str| runtime.join(name).into_os_string();
        let mut bus = OsString::from("unix:path=");
        bus.push(runtime.join(BUS));
        [
            ("XDG_RUNTIME_DIR", runtime.as_os_str().to_owned()),
            ("WAYLAND_DISPLAY", SOCKET.into()),
            ("DBUS_SESSION_BUS_ADDRESS", bus),
            ("GDK_BACKEND", "wayland".into()),
            // GTK's Cairo renderer draws the same pixels on every machine;
            // the GL and Vulkan ones depend on the GPU and its driver.
            ("GSK_RENDERER", "cairo".into()),
            // The settings GTK starts with, not the desktop's, and no
            // portal asked for them.
            ("GDK_DEBUG", "default-settings:no-portals".into()),
            // GTK's accessibility backend for tests: the tree is kept, and
            // no AT-SPI bus is looked for.
            ("GTK_A11Y", "test".into()),
            ("GSETTINGS_BACKEND", "memory".into()),
            ("GIO_USE_VFS", "local".into()),
            ("GIO_USE_VOLUME_MONITOR", "unix".into()),
            // C.UTF-8 for everything but messages, which are in the
            // test's own locale (LOCALE), found where LOCPATH says.
            ("LANG", "C.UTF-8".into()),
            ("LC_MESSAGES", LOCALE.into()),
            ("LOCPATH", under("locale")),
            ("HOME", under("home")),
            ("XDG_CONFIG_HOME", under("config")),
            ("XDG_DATA_HOME", under("data")),
            ("XDG_CACHE_HOME", under("cache")),
            ("XDG_STATE_HOME", under("state")),
            ("XDG_DATA_DIRS", self.data().into_os_string()),
            ("XDG_CONFIG_DIRS", "/etc/xdg".into()),
            ("FONTCONFIG_FILE", under("fonts.conf")),
        ]
        .into_iter()
        .map(|(name, value)| (OsString::from(name), value))
        .collect()
    }
}

/// Starts a program with its standard output and error into its log.
fn started(program: &'static str, command: &mut Command, log: &Path) -> Result<Running, Error> {
    let output = File::create(log).map_err(Error::Directory)?;
    let error = output.try_clone().map_err(Error::Directory)?;
    command
        .stdin(Stdio::null())
        .stdout(output)
        .stderr(error)
        .spawn()
        .map(Running)
        .map_err(|source| Error::Start { program, source })
}

/// Waits until a program's socket appears, or it ends, or the deadline
/// passes.
fn listening(
    program: &'static str,
    child: &mut Child,
    socket: &Path,
    log: &Path,
    deadline: Instant,
) -> Result<(), Error> {
    let began = Instant::now();
    loop {
        if socket.exists() {
            return Ok(());
        }
        if let Some(status) = child.try_wait().map_err(Error::Wait)? {
            return Err(Error::Ended {
                program,
                status,
                log: log.to_owned(),
            });
        }
        if Instant::now() >= deadline {
            return Err(Error::Silent {
                program,
                waited: began.elapsed(),
                log: log.to_owned(),
            });
        }
        thread::sleep(POLL);
    }
}

/// The fontconfig configuration the display's processes read: the one
/// family's core faces ([`FACES`]) and no other, its three generic names, an
/// italic slanted from the upright face as fontconfig's own
/// `90-synthetic.conf` slants it, and no hinting, so that a glyph is the
/// same shape at every size on every machine.
fn fonts(cache: &Path) -> String {
    let mut accepted = String::new();
    for face in FACES {
        let _ = write!(accepted, "<glob>{FONTS}/{face}</glob>");
    }
    format!(
        r#"<?xml version="1.0"?>
<!DOCTYPE fontconfig SYSTEM "urn:fontconfig:fonts.dtd">
<fontconfig>
  <dir>{FONTS}</dir>
  <cachedir>{cache}</cachedir>
  <selectfont>
    <rejectfont><glob>{FONTS}/*</glob></rejectfont>
    <acceptfont>{accepted}</acceptfont>
  </selectfont>
  <alias binding="same"><family>sans-serif</family><prefer><family>DejaVu Sans</family></prefer></alias>
  <alias binding="same"><family>serif</family><prefer><family>DejaVu Serif</family></prefer></alias>
  <alias binding="same"><family>monospace</family><prefer><family>DejaVu Sans Mono</family></prefer></alias>
  <match target="pattern"><test qual="all" name="family" compare="not_eq"><string>DejaVu Sans Mono</string></test><test qual="all" name="family" compare="not_eq"><string>DejaVu Serif</string></test><edit name="family" mode="append_last"><string>DejaVu Sans</string></edit></match>
  <match target="font">
    <test name="slant" compare="eq"><const>roman</const></test>
    <test target="pattern" name="slant" compare="not_eq"><const>roman</const></test>
    <edit name="matrix" mode="assign"><times><name>matrix</name><matrix><double>1</double><double>0.2</double><double>0</double><double>1</double></matrix></times></edit>
    <edit name="slant" mode="assign"><const>oblique</const></edit>
    <edit name="embeddedbitmap" mode="assign"><bool>false</bool></edit>
  </match>
  <match target="font">
    <edit name="hinting" mode="assign"><bool>false</bool></edit>
    <edit name="antialias" mode="assign"><bool>true</bool></edit>
    <edit name="rgba" mode="assign"><const>none</const></edit>
  </match>
</fontconfig>
"#,
        cache = cache.display()
    )
}

/// Makes `view` a directory of links to every entry of `system` but
/// [`HIDDEN_DATA`].
fn shared(system: &Path, view: &Path) -> io::Result<()> {
    std::fs::create_dir(view)?;
    for entry in std::fs::read_dir(system)? {
        let name = entry?.file_name();
        if !HIDDEN_DATA.iter().any(|hidden| name == *hidden) {
            std::os::unix::fs::symlink(system.join(&name), view.join(&name))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::process::Command;
    use std::time::Instant;

    use atomos_testkit::timeout::Timeout;

    use super::{Error, fonts, listening, orphanless, started};

    /// A directory of the test's own (§5d rule 31).
    fn directory() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("display-")
            .tempdir()
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)))
    }

    #[test]
    fn a_program_that_is_not_installed_cannot_be_started() {
        let directory = directory();
        let refused = started(
            "absent",
            &mut Command::new("/usr/bin/atomos-absent"),
            &directory.path().join("absent.log"),
        )
        .map(|_| ())
        .expect_err("no such program");
        assert_eq!(
            atomos_journal::said(&refused),
            "absent could not be started: install it (ci/host-setup.sh): No such file or directory (os error 2)"
        );
        let unwritable = started(
            "true",
            &mut Command::new("/usr/bin/true"),
            &directory.path().join("missing/true.log"),
        )
        .map(|_| ())
        .expect_err("no directory for the log");
        assert!(matches!(unwritable, Error::Directory(_)), "{unwritable:?}");
    }

    #[test]
    fn a_program_that_ends_before_it_listens_is_said_with_its_log() {
        let directory = directory();
        let log = directory.path().join("true.log");
        let mut child = started("true", &mut orphanless("/usr/bin/true"), &log)
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
        let deadline = Instant::now() + Timeout::Start.duration();
        let ended = listening(
            "true",
            &mut child.0,
            &directory.path().join("socket"),
            &log,
            deadline,
        )
        .expect_err("it never listens");
        assert!(matches!(ended, Error::Ended { .. }), "{ended:?}");
        assert!(atomos_journal::said(&ended).ends_with(&format!("its log is {}", log.display())));
    }

    #[test]
    fn a_program_silent_past_the_deadline_is_said_so() {
        let directory = directory();
        let log = directory.path().join("sleep.log");
        let mut child = started("sleep", orphanless("/usr/bin/sleep").arg("600"), &log)
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
        let silent = listening(
            "sleep",
            &mut child.0,
            &directory.path().join("socket"),
            &log,
            Instant::now(),
        )
        .expect_err("the deadline has passed");
        assert!(matches!(silent, Error::Silent { .. }), "{silent:?}");
    }

    #[test]
    fn a_socket_that_is_there_is_listened_on() {
        let directory = directory();
        let log = directory.path().join("sleep.log");
        let socket = directory.path().join("socket");
        std::fs::write(&socket, "")
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
        let mut child = started("sleep", orphanless("/usr/bin/sleep").arg("600"), &log)
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
        let heard = listening("sleep", &mut child.0, &socket, &log, Instant::now());
        drop(child);
        heard.unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    }

    #[test]
    fn a_dropped_program_is_killed_and_reaped() {
        let directory = directory();
        let log = directory.path().join("sleep.log");
        let child = started("sleep", orphanless("/usr/bin/sleep").arg("600"), &log)
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
        let process = Path::new("/proc").join(child.0.id().to_string());
        assert!(process.exists(), "{}", process.display());
        drop(child);
        assert!(!process.exists(), "{} outlived its drop", process.display());
    }

    #[test]
    fn a_program_is_started_under_setpriv_to_die_with_its_starter() {
        let command = orphanless("/usr/bin/weston");
        assert_eq!(command.get_program(), "/usr/bin/setpriv");
        let arguments: Vec<_> = command.get_args().collect();
        assert_eq!(arguments, ["--pdeathsig", "KILL", "--", "/usr/bin/weston"]);
    }

    #[test]
    fn the_fonts_are_the_one_family_and_its_cache_the_display_s() {
        let written = fonts(Path::new("/run/display/fontconfig"));
        assert!(
            written.contains("<dir>/usr/share/fonts/truetype/dejavu</dir>"),
            "{written}"
        );
        assert!(
            written.contains("<cachedir>/run/display/fontconfig</cachedir>"),
            "{written}"
        );
        assert!(written.contains("<bool>false</bool>"), "{written}");
        assert!(
            written.contains(
                "<acceptfont><glob>/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf</glob>"
            ),
            "{written}"
        );
        assert!(
            written.contains("<rejectfont><glob>/usr/share/fonts/truetype/dejavu/*</glob>"),
            "{written}"
        );
    }
}
