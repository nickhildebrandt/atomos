// SPDX-License-Identifier: Apache-2.0

//! Debian's programs an oracle test asks (§7), as an image installs them,
//! laid over the machine's own ([decision 0077]).
//!
//! The packages are pinned in `ci/oracles/packages.lock` and laid out by
//! `cargo xtask build oracles`; the mechanism stage lays them out and names
//! the directory to the tests in [`ENVIRONMENT`]. A test lays that
//! directory's `usr` and `etc` over the machine's, as the first thing a
//! script does as root of a user and mount namespace of its own
//! ([`laid_over`]), and runs the programs there: Unbound and Kea are the
//! image's, at the image's version, on a machine that installed neither --
//! and the machine's own are untouched, outside the namespace and in it,
//! where whatever the environment does not hold is still the machine's.
//! The accounts and groups its packages make -- the image's, which a
//! ruleset or a configuration names -- are added after the machine's own
//! ([`ACCOUNTS`]).
//! What a test lays above the environment -- the files an image writes for
//! those programs -- goes into the same overlay ([`laid_over_with`]): an
//! overlay laid over another is refused once the stack is deeper than the
//! kernel's limit, which a machine whose root is an overlay reaches at once.
//!
//! A daemon started there is started in the sandbox its unit gives it as far
//! as a unit's words are a kernel's filter ([`confined`]): the address
//! families it may open, `RestrictAddressFamilies=`, as the seccomp filter
//! systemd installs for them. A family its unit leaves out is otherwise
//! found missing on the first machine that boots the image.
//!
//! [decision 0077]: ../../../docs/decisions/0077-oracles-from-pinned-debian-packages.md

use std::ffi::{OsStr, OsString};
use std::path::Path;
use std::process::Command;

use atomos_program_manifest::AddressFamily;

/// The variable that names the laid-out environment to a test.
pub const ENVIRONMENT: &str = "ATOMOS_ORACLES";

/// Where, in the environment, `cargo xtask build oracles` writes the accounts
/// and the groups its packages make, as lines of `/etc/passwd` and
/// `/etc/group`: Unbound's, which the router's ruleset names by `meta
/// skuid`, and nft refuses to load where no account has the name. They are
/// added after the machine's own in the namespace ([`laid_over`]) rather
/// than laid over them: an overlay lays a file whole, and an `/etc/passwd`
/// of the environment's would take the person who runs the test, whom a
/// program is started as, out of it. A name the machine has keeps the
/// machine's line, which the C library answers first.
pub const ACCOUNTS: &str = "accounts";

/// What a script run as root of a user and mount namespace of its own does
/// first: the environment's `/usr` and `/etc` laid over the machine's, each
/// an overlay whose upper layer is the environment's, and the environment's
/// [`ACCOUNTS`] added after the accounts and groups that leaves.
///
/// # Panics
///
/// Where [`ENVIRONMENT`] names no directory, or one whose path an overlay's
/// options cannot say: an oracle test is run by the mechanism stage, which
/// lays the environment out and names it, or by hand after
/// `cargo xtask build oracles`, whose answer is the directory to name.
#[must_use]
pub fn laid_over() -> String {
    laid_over_with(&[])
}

/// [`laid_over`], with `layers` above the environment, the topmost first:
/// one overlay over `/usr` and one over `/etc`, each carrying every layer
/// that has that directory, the environment's, and the machine's own
/// lowest. Each mount is a command of its own that ends the script where it
/// fails, so that a refused overlay is reported where it is refused rather
/// than by the first program that misses what it would have laid. Then
/// `/etc/passwd` and `/etc/group` as the overlay has them -- a layer's
/// where one has them -- with the environment's [`ACCOUNTS`] after them,
/// written into a file system of the namespace's own and bound over them.
///
/// # Panics
///
/// As [`laid_over`], and where a layer's path is one an overlay's options
/// cannot say.
#[must_use]
pub fn laid_over_with(layers: &[&Path]) -> String {
    script(std::env::var_os(ENVIRONMENT).as_deref(), layers)
}

/// The command line that runs `program` of the environment as [`words`]
/// does, so that it dies with the thread that starts it: a daemon a test
/// keeps while it runs, as [`atomos_testkit::run::orphanless`] keeps the machine's.
/// The environment's `setpriv` asks the kernel for that once the namespaces
/// are made and the person mapped back, and then becomes the program -- the
/// request made before would not survive the namespaces: the kernel forgets
/// it once a process's capabilities shrink. [`pinned_orphanless`]
/// starts it.
///
/// # Panics
///
/// As [`words`].
#[must_use]
pub fn kept_words(program: &str) -> Vec<OsString> {
    kept(
        std::env::var_os(ENVIRONMENT).as_deref(),
        program,
        (
            atomos_syscall::process::getuid().as_raw(),
            atomos_syscall::process::getgid().as_raw(),
        ),
    )
}

/// [`kept_words`], of the environment `named` names, for
/// the person `(user, group)`.
fn kept(named: Option<&OsStr>, program: &str, person: (u32, u32)) -> Vec<OsString> {
    let program = held_program(environment(named), program);
    let mut words = named_words(named, "setpriv", person);
    words.extend(["--pdeathsig", "KILL", "--", &program].map(OsString::from));
    words
}

/// The command line that runs `program` of the environment as the person
/// who runs the test, in a user and mount namespace of its own whose `/usr`
/// and `/etc` are the environment's laid over the machine's
/// ([`laid_over`]); a test's arguments follow it. The program an image
/// installs is the one asked, at the version the image installs it -- and
/// whatever it starts in turn is the environment's, where the environment
/// holds it, and the machine's otherwise. `program` is a name the
/// environment's `/usr/bin` or `/usr/sbin` holds, or a path beneath its
/// root. [`pinned`] starts it.
///
/// The namespace is made as its root, who alone may mount the overlays,
/// and the program is then started in a user namespace beneath it that
/// maps the person back to who they are: it reads and writes as the test
/// does, and holds no privilege the test does not.
///
/// # Panics
///
/// As [`laid_over`]; and where the environment does not hold `program`:
/// the machine's would be asked in its place, which is what the
/// environment is there to prevent.
#[must_use]
pub fn words(program: &str) -> Vec<OsString> {
    named_words(
        std::env::var_os(ENVIRONMENT).as_deref(),
        program,
        (
            atomos_syscall::process::getuid().as_raw(),
            atomos_syscall::process::getgid().as_raw(),
        ),
    )
}

/// [`words`], of the environment `named` names, for the person
/// `(user, group)`.
fn named_words(named: Option<&OsStr>, program: &str, (user, group): (u32, u32)) -> Vec<OsString> {
    let program = held_program(environment(named), program);
    [
        "unshare".to_owned(),
        "--user".to_owned(),
        "--map-root-user".to_owned(),
        "--mount".to_owned(),
        "sh".to_owned(),
        "-c".to_owned(),
        format!(
            "{}; exec unshare --user --map-user={user} --map-group={group} -- \"$@\"",
            script(named, &[])
        ),
        "sh".to_owned(),
        program,
    ]
    .into_iter()
    .map(OsString::from)
    .collect()
}

/// `program` of the pinned environment an oracle asks, Debian's as an
/// image installs it ([decision 0077]), as a command a test gives its
/// arguments, its environment and its streams and starts: the command line
/// [`words`] says, started as [`atomos_testkit::run::command`] starts every
/// program.
///
/// [decision 0077]: ../../../docs/decisions/0077-oracles-from-pinned-debian-packages.md
///
/// # Panics
///
/// As [`words`].
#[must_use]
pub fn pinned(program: &str) -> Command {
    started(words(program))
}

/// [`pinned`], to be started so that it dies with the thread that starts
/// it, as [`atomos_testkit::run::orphanless`] starts the machine's: the command line
/// [`kept_words`] says.
///
/// # Panics
///
/// As [`words`].
#[must_use]
pub fn pinned_orphanless(program: &str) -> Command {
    started(kept_words(program))
}

/// The command of `words`' first, given the others, as
/// [`atomos_testkit::run::command`] starts every program.
fn started(words: Vec<OsString>) -> Command {
    let mut words = words.into_iter();
    let mut started = atomos_testkit::run::command(words.next().unwrap_or_default());
    started.args(words);
    started
}

/// Where the file or the directory at `path` of the environment -- an
/// absolute path, as an image has it -- was laid out, for a test that reads
/// it rather than starts it: the stub a build puts an image's kernel in, as
/// the image's boot loader package installs it, or the link files the
/// image's udev ships.
///
/// # Panics
///
/// As [`laid_over`]; and where the environment holds nothing at `path`.
#[must_use]
pub fn path(path: &str) -> std::path::PathBuf {
    held(std::env::var_os(ENVIRONMENT).as_deref(), path)
}

/// [`path`], of the environment `named` names.
fn held(named: Option<&OsStr>, path: &str) -> std::path::PathBuf {
    let laid = Path::new(environment(named)).join(path.trim_start_matches('/'));
    assert!(
        path.starts_with('/') && laid.exists(),
        "{path} is not in the environment {ENVIRONMENT} names: name its package in \
         ci/oracles/packages, and run `cargo xtask oracle update`"
    );
    laid
}

/// The absolute path of `program` in the environment laid out at `root`,
/// which the overlay makes the environment's: the path given, beneath
/// `/usr` -- or beneath `/bin`, `/sbin` or `/lib`, which Debian's merged
/// `/usr` makes the same --, or the name in its `/usr/bin` or else its
/// `/usr/sbin` -- never a
/// name looked up on the `PATH`, which can name a directory the overlay does
/// not cover first (`/usr/local/bin`, a person's own). Refused where the
/// environment does not hold it.
fn held_program(root: &str, program: &str) -> String {
    let merged = ["/bin/", "/sbin/", "/lib/"]
        .iter()
        .any(|directory| program.starts_with(directory));
    let held = if program.starts_with("/usr/") {
        Some(program.to_owned())
    } else if merged {
        Some(format!("/usr{program}"))
    } else if program.contains('/') {
        None
    } else {
        ["/usr/bin", "/usr/sbin"]
            .iter()
            .map(|directory| format!("{directory}/{program}"))
            .find(|path| Path::new(root).join(path.trim_start_matches('/')).is_file())
    };
    held.filter(|path| Path::new(root).join(path.trim_start_matches('/')).is_file())
        .unwrap_or_else(|| {
            panic!(
                "{program} is not in the environment {ENVIRONMENT} names, {root}: name its \
                 package in ci/oracles/packages, and run `cargo xtask oracle update`"
            )
        })
}

/// The root of the environment `named` names: a directory that holds its
/// `usr` and its [`ACCOUNTS`] -- one laid out before they were is laid out
/// again --, whose path an overlay's options can say.
fn environment(named: Option<&OsStr>) -> &str {
    let root = named
        .and_then(OsStr::to_str)
        .filter(|root| {
            let root = Path::new(root);
            root.join("usr").is_dir()
                && ["passwd", "group"]
                    .iter()
                    .all(|file| root.join(ACCOUNTS).join(file).is_file())
        })
        .unwrap_or_else(|| {
            panic!(
                "{ENVIRONMENT} names no environment laid out: an oracle test runs Debian's \
                 programs as `cargo xtask build oracles` lays them out, and is run by \
                 `cargo xtask test mechanism`, or with {ENVIRONMENT} set to the directory that \
                 command answers"
            )
        });
    sayable(&format!("{ENVIRONMENT} names"), root);
    root
}

/// [`laid_over`], of the environment laid out at `root` rather than the one
/// [`ENVIRONMENT`] names: a harness's own stand-in environment, which its
/// tests lay over the machine's as an oracle's is.
///
/// # Panics
///
/// As [`laid_over`].
pub(crate) fn laid_over_at(root: &Path) -> String {
    script(Some(root.as_os_str()), &[])
}

/// [`laid_over_with`], of the environment `named` names.
fn script(named: Option<&OsStr>, layers: &[&Path]) -> String {
    let root = environment(named);
    let layers: Vec<(&Path, &str)> = layers
        .iter()
        .map(|layer| {
            let said = layer.to_str().unwrap_or_default();
            sayable("a layer is", said);
            (*layer, said)
        })
        .collect();
    let overlays = ["usr", "etc"].iter().map(|top| {
        let lower: Vec<String> = layers
            .iter()
            .filter(|(layer, _)| layer.join(top).is_dir())
            .map(|(_, said)| format!("{said}/{top}"))
            .chain([format!("{root}/{top}"), format!("/{top}")])
            .collect();
        format!(
            "mount -t overlay overlay -o lowerdir={} /{top} || exit 1",
            lower.join(":")
        )
    });
    // Read before the file system goes over /mnt, which may hold the
    // environment or a layer; written into it, and bound over the files.
    let files = ["passwd", "group"];
    let read = files
        .iter()
        .map(|file| format!("atomos_{file}=$(cat /etc/{file} {root}/{ACCOUNTS}/{file}) || exit 1"));
    let written = files
        .iter()
        .map(|file| format!("printf '%s\\n' \"$atomos_{file}\" > /mnt/{file} || exit 1"));
    let bound = files
        .iter()
        .map(|file| format!("mount --bind /mnt/{file} /etc/{file} || exit 1"));
    overlays
        .chain(read)
        .chain(["mount -t tmpfs -o size=1m tmpfs /mnt || exit 1".to_owned()])
        .chain(written)
        .chain(bound)
        .chain([
            "umount -l /mnt || exit 1".to_owned(),
            "unset atomos_passwd atomos_group".to_owned(),
        ])
        .collect::<Vec<_>>()
        .join("; ")
}

/// Refuse a path an overlay's options cannot say: they are separated by
/// commas and its layers by colons, and the script is the shell's -- a path
/// with any of them, or with a quote or a space, or none at all, is one the
/// mount cannot be told.
fn sayable(what: &str, path: &str) {
    assert!(
        !path.is_empty()
            && path
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/._-+".contains(&b)),
        "{what} {path:?}, a path an overlay's options cannot say"
    );
}

/// The audit architecture of x86-64 (`AUDIT_ARCH_X86_64`), the one the
/// images are built for.
const X86_64: u32 = 0xC000_003E;

/// `socket(2)`'s number on x86-64.
const SOCKET: u32 = 41;

/// Where the x32 system calls start, numbered over x86-64's under the same
/// audit architecture.
const X32: u32 = 0x4000_0000;

/// `EAFNOSUPPORT`, what systemd's filter answers a family it leaves out with.
const EAFNOSUPPORT: u32 = 97;

/// What a seccomp filter returns for a call it allows.
const ALLOW: u32 = 0x7FFF_0000;
/// What it returns for a call it refuses, the error number or'ed into it.
const ERRNO: u32 = 0x0005_0000;
/// What it returns to have the process killed.
const KILL: u32 = 0x8000_0000;

/// The classic BPF instruction that loads a word of `seccomp_data`
/// (`BPF_LD | BPF_W | BPF_ABS`).
const LOAD: u16 = 0x20;
/// The jump on equal (`BPF_JMP | BPF_JEQ | BPF_K`).
const JUMP_EQUAL: u16 = 0x15;
/// The jump on greater or equal (`BPF_JMP | BPF_JGE | BPF_K`).
const JUMP_GREATER_EQUAL: u16 = 0x35;
/// The return of a constant (`BPF_RET | BPF_K`).
const RETURN: u16 = 0x06;

/// Where `seccomp_data` holds the system call's number.
const NUMBER: u32 = 0;
/// Where it holds the architecture.
const ARCHITECTURE: u32 = 4;
/// Where it holds the first argument, whose low half is first on x86-64.
const FIRST_ARGUMENT: u32 = 16;

/// The seccomp filter systemd installs for `RestrictAddressFamilies=` with
/// `families` (an allow list): `socket(2)` of a family outside it refused
/// with `EAFNOSUPPORT`, every other call allowed, and any architecture but
/// x86-64's -- x32's calls under it among them -- killed, as the baseline's
/// `SystemCallArchitectures=native` does. A `sock_fprog`'s instructions, as
/// `bwrap --seccomp` reads them.
///
/// # Panics
///
/// Where a family is not one atomos's units name
/// ([`AddressFamily::ALL`]).
#[must_use]
pub fn address_families(families: &[&str]) -> Vec<u8> {
    let mut program = vec![
        (LOAD, 0, 0, ARCHITECTURE),
        (JUMP_EQUAL, 1, 0, X86_64),
        (RETURN, 0, 0, KILL),
        (LOAD, 0, 0, NUMBER),
        (JUMP_GREATER_EQUAL, 0, 1, X32),
        (RETURN, 0, 0, KILL),
        // Any call but socket(2) allowed.
        (JUMP_EQUAL, 1, 0, SOCKET),
        (RETURN, 0, 0, ALLOW),
        (LOAD, 0, 0, FIRST_ARGUMENT),
    ];
    // Each family the unit names allowed, by the return after its test.
    for family in families {
        // By the one list the unit writer names them from (decision 0323).
        let number = AddressFamily::named(family)
            .unwrap_or_else(|| panic!("{family} is not an address family this filter knows"))
            .number();
        program.extend([(JUMP_EQUAL, 0, 1, number), (RETURN, 0, 0, ALLOW)]);
    }
    program.push((RETURN, 0, 0, ERRNO | EAFNOSUPPORT));
    program
        .into_iter()
        .flat_map(|(code, then, otherwise, operand)| {
            let mut instruction = code.to_le_bytes().to_vec();
            instruction.extend([then, otherwise]);
            instruction.extend(operand.to_le_bytes());
            instruction
        })
        .collect()
}

/// A command started in the sandbox of a unit that says
/// `RestrictAddressFamilies=` with `families`: the [`address_families`]
/// filter written to `filter`, and the words a script puts before the
/// command -- bubblewrap, pinned in the environment, loading it over every
/// mount and namespace the script already has, as root of it with every
/// capability it has, and ended where bubblewrap is: a script that stops
/// the daemon by the process it started stops the daemon.
///
/// # Panics
///
/// As [`address_families`]; where `filter` cannot be written, or is a path
/// the script cannot say.
#[must_use]
pub fn confined(families: &[&str], filter: &Path) -> String {
    let said = filter.to_str().unwrap_or_default();
    sayable("the filter is", said);
    std::fs::write(filter, address_families(families)).unwrap_or_else(|error| {
        panic!(
            "the filter cannot be written to {said}: {}",
            atomos_error::said(&error)
        )
    });
    format!("3< {said} bwrap --dev-bind / / --cap-add ALL --die-with-parent --seccomp 3 --")
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::path::Path;
    use std::time::Duration;

    use atomos_testkit::processes::ended_within;
    use atomos_testkit::run::Kept;

    use super::{
        ACCOUNTS, AddressFamily, ENVIRONMENT, address_families, confined, held, held_program, kept,
        kept_words, laid_over, laid_over_with, named_words, path, pinned, pinned_orphanless,
        script, started, words,
    };

    #[test]
    #[ignore = "an oracle: needs the pinned sh and sleep, and unshare, and the mechanism stage runs it"]
    fn a_program_of_the_pinned_environment_is_given_its_buses_and_a_kept_one_ends_with_its_keeper()
    {
        // Verifies: decision 0077 -- the environment's program started as
        // every program a test starts, and a daemon a test keeps ended when
        // its keeper drops it, through the two user namespaces it runs in.
        // Technique: equivalence with the machine's own start (the buses),
        // and the kept process's end asked of its pidfd after the drop.
        let said = pinned("sh")
            .args(["-c", "printf %s \"$DBUS_SYSTEM_BUS_ADDRESS\""])
            .output()
            .expect("unshare runs");
        assert!(said.status.success(), "{said:?}");
        let given = atomos_testkit::run::command("sh")
            .get_envs()
            .find(|(name, _)| *name == atomos_testkit::run::SYSTEM_BUS)
            .and_then(|(_, value)| value)
            .map(|value| value.to_string_lossy().into_owned());
        assert_eq!(
            Some(String::from_utf8_lossy(&said.stdout).into_owned()),
            given,
            "the system bus a pinned program is given"
        );
        let mut kept = Kept::of(pinned_orphanless("sh"), ["-c", "echo kept; exec sleep 600"])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let mut line = String::new();
        std::io::BufRead::read_line(
            &mut std::io::BufReader::new(kept.said().expect("its output")),
            &mut line,
        )
        .expect("said");
        assert_eq!(line, "kept\n");
        let pid = kept.id();
        assert_eq!(
            ended_within(pid, Duration::ZERO),
            Ok(false),
            "kept while it is held"
        );
        drop(kept);
        assert_eq!(
            ended_within(pid, Duration::ZERO),
            Ok(true),
            "ended with its keeper"
        );
    }

    #[test]
    fn a_program_the_environment_cannot_hold_is_refused_never_started_from_the_machine() {
        // Verifies: decision 0077 -- what the environment does not hold is
        // never asked of the machine in its place, by any of the ways a
        // test starts one; laid out or not where the tests run, the start
        // is refused, saying how the environment is had. Technique: error
        // guessing over the three starts.
        const ABSENT: &str = "atomos-no-program-of-debian-s";
        let refused = |start: &(dyn Fn() + std::panic::RefUnwindSafe)| {
            let payload = std::panic::catch_unwind(start).expect_err("refused");
            let said = payload
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| {
                    payload
                        .downcast_ref::<&str>()
                        .map(|said| (*said).to_owned())
                })
                .unwrap_or_default();
            assert!(
                said.contains("names no environment laid out")
                    || said.contains("is not in the environment"),
                "{said}"
            );
        };
        refused(&|| drop(pinned(ABSENT)));
        refused(&|| drop(pinned_orphanless(ABSENT)));
        refused(&|| drop(Kept::of(pinned_orphanless(ABSENT), ["now"])));
    }

    #[test]
    fn a_pinned_command_starts_its_first_word_given_the_others_as_every_program_is() {
        // What `pinned` and `pinned_orphanless` start, whether or not the
        // environment is laid out where the tests run: the command line's
        // first word with the others its arguments, and the buses every
        // program a test starts is given.
        let words = ["unshare", "--user", "sh"].map(std::ffi::OsString::from);
        let started = started(words.to_vec());
        assert_eq!(started.get_program(), "unshare");
        assert_eq!(started.get_args().collect::<Vec<_>>(), ["--user", "sh"]);
        assert_eq!(
            started.get_envs().collect::<Vec<_>>(),
            atomos_testkit::run::command("unshare")
                .get_envs()
                .collect::<Vec<_>>()
        );
    }

    /// An environment laid out, as far as [`script`] looks: its `usr`,
    /// and its accounts and groups.
    fn environment() -> tempfile::TempDir {
        let laid = tempfile::tempdir().expect("a directory of the test's own");
        std::fs::create_dir(laid.path().join("usr")).expect("made");
        std::fs::create_dir(laid.path().join(ACCOUNTS)).expect("made");
        for file in ["passwd", "group"] {
            std::fs::write(laid.path().join(ACCOUNTS).join(file), "").expect("written");
        }
        laid
    }

    /// What follows the overlays of every script: the environment's
    /// accounts and groups after the ones the overlay leaves, in a file
    /// system of the namespace's own, bound over them -- and that file
    /// system's mount point given back.
    fn added(root: &str) -> String {
        format!(
            "; atomos_passwd=$(cat /etc/passwd {root}/accounts/passwd) || exit 1; \
             atomos_group=$(cat /etc/group {root}/accounts/group) || exit 1; mount -t tmpfs -o \
             size=1m tmpfs /mnt || exit 1; printf '%s\\n' \"$atomos_passwd\" > /mnt/passwd || \
             exit 1; printf '%s\\n' \"$atomos_group\" > /mnt/group || exit 1; mount --bind \
             /mnt/passwd /etc/passwd || exit 1; mount --bind /mnt/group /etc/group || exit 1; \
             umount -l /mnt || exit 1; unset atomos_passwd atomos_group"
        )
    }

    #[test]
    fn the_environment_s_usr_and_etc_are_laid_over_the_machine_s() {
        let laid = environment();
        let root = laid.path().to_str().expect("a plain path");
        assert_eq!(
            script(Some(OsStr::new(root)), &[]),
            format!(
                "mount -t overlay overlay -o lowerdir={root}/usr:/usr /usr || exit 1; mount -t \
                 overlay overlay -o lowerdir={root}/etc:/etc /etc || exit 1{}",
                added(root)
            )
        );
    }

    #[test]
    fn a_layer_above_the_environment_is_one_more_lower_layer_of_the_same_overlay() {
        // One overlay a directory, however many layers: an overlay over an
        // overlay is refused past the kernel's depth, which a machine whose
        // root is an overlay reaches with the second. The topmost first,
        // and each mount ending the script where it is refused.
        let laid = environment();
        let root = laid.path().to_str().expect("a plain path");
        let extra = tempfile::tempdir().expect("a directory of the test's own");
        for top in ["usr", "etc"] {
            std::fs::create_dir(extra.path().join(top)).expect("made");
        }
        let above = extra.path().to_str().expect("a plain path");
        let said = script(Some(OsStr::new(root)), &[extra.path()]);
        assert_eq!(
            said,
            format!(
                "mount -t overlay overlay -o lowerdir={above}/usr:{root}/usr:/usr /usr || exit 1; \
                 mount -t overlay overlay -o lowerdir={above}/etc:{root}/etc:/etc /etc || exit 1{}",
                added(root)
            )
        );
        assert_eq!(said.matches(" /etc ").count(), 1, "{said}");
    }

    #[test]
    fn a_layer_without_a_directory_is_left_out_of_that_directory_s_overlay() {
        let laid = environment();
        let root = laid.path().to_str().expect("a plain path");
        let extra = tempfile::tempdir().expect("a directory of the test's own");
        std::fs::create_dir(extra.path().join("etc")).expect("made");
        let above = extra.path().to_str().expect("a plain path");
        assert_eq!(
            script(Some(OsStr::new(root)), &[extra.path()]),
            format!(
                "mount -t overlay overlay -o lowerdir={root}/usr:/usr /usr || exit 1; mount -t \
                 overlay overlay -o lowerdir={above}/etc:{root}/etc:/etc /etc || exit 1{}",
                added(root)
            )
        );
    }

    #[test]
    fn the_environment_laid_over_is_the_one_the_variable_names() {
        // Set or not, as whoever runs the tests has it: the same script, or
        // the same refusal -- with layers above it or none.
        let named = std::env::var_os(ENVIRONMENT);
        assert_eq!(
            std::panic::catch_unwind(laid_over).ok(),
            std::panic::catch_unwind(|| script(named.as_deref(), &[])).ok()
        );
        let extra = tempfile::tempdir().expect("a directory of the test's own");
        assert_eq!(
            std::panic::catch_unwind(|| laid_over_with(&[extra.path()])).ok(),
            std::panic::catch_unwind(|| script(named.as_deref(), &[extra.path()])).ok()
        );
    }

    /// `words`, each said as a string.
    fn plain(words: &[std::ffi::OsString]) -> Vec<String> {
        words
            .iter()
            .map(|word| word.to_str().expect("a plain word").to_owned())
            .collect()
    }

    #[test]
    fn a_pinned_program_runs_as_its_person_over_the_environment_laid_over_the_machine_s() {
        let laid = environment();
        let root = laid.path().to_str().expect("a plain path");
        for (directory, program) in [("usr/bin", "journalctl"), ("usr/sbin", "sshd")] {
            std::fs::create_dir_all(laid.path().join(directory)).expect("made");
            std::fs::write(laid.path().join(directory).join(program), "").expect("written");
        }
        std::fs::create_dir_all(laid.path().join("usr/lib/systemd")).expect("made");
        std::fs::write(laid.path().join("usr/lib/systemd/systemd-journald"), "").expect("written");
        let overlays = script(Some(OsStr::new(root)), &[]);
        // A name is started by the path the environment holds it at, never
        // looked up on a PATH whose first directories the overlay leaves
        // the machine's.
        for (program, path) in [
            ("journalctl", "/usr/bin/journalctl"),
            ("sshd", "/usr/sbin/sshd"),
            (
                "/usr/lib/systemd/systemd-journald",
                "/usr/lib/systemd/systemd-journald",
            ),
        ] {
            assert_eq!(
                plain(&named_words(Some(OsStr::new(root)), program, (1000, 1001))),
                [
                    "unshare",
                    "--user",
                    "--map-root-user",
                    "--mount",
                    "sh",
                    "-c",
                    &format!(
                        "{overlays}; exec unshare --user --map-user=1000 --map-group=1001 -- \
                         \"$@\""
                    ),
                    "sh",
                    path,
                ],
                "{program}"
            );
        }
    }

    #[test]
    fn a_kept_daemon_asks_to_die_with_its_test_once_it_is_the_person_again() {
        let laid = environment();
        let root = laid.path().to_str().expect("a plain path");
        std::fs::create_dir_all(laid.path().join("usr/bin")).expect("made");
        std::fs::create_dir_all(laid.path().join("usr/sbin")).expect("made");
        std::fs::write(laid.path().join("usr/bin/setpriv"), "").expect("written");
        std::fs::write(laid.path().join("usr/sbin/sshd"), "").expect("written");
        let mut expected = plain(&named_words(Some(OsStr::new(root)), "setpriv", (7, 8)));
        expected.extend(["--pdeathsig", "KILL", "--", "/usr/sbin/sshd"].map(str::to_owned));
        assert_eq!(
            plain(&kept(Some(OsStr::new(root)), "/usr/sbin/sshd", (7, 8))),
            expected
        );
        let named = std::env::var_os(ENVIRONMENT);
        let person = (
            atomos_syscall::process::getuid().as_raw(),
            atomos_syscall::process::getgid().as_raw(),
        );
        assert_eq!(
            std::panic::catch_unwind(|| plain(&kept_words("sh"))).ok(),
            std::panic::catch_unwind(|| plain(&kept(named.as_deref(), "sh", person))).ok()
        );
    }

    #[test]
    #[should_panic(expected = "/usr/sbin/sshd is not in the environment ATOMOS_ORACLES names")]
    fn a_kept_daemon_the_environment_does_not_hold_is_never_the_machine_s_instead() {
        let laid = environment();
        std::fs::create_dir_all(laid.path().join("usr/bin")).expect("made");
        std::fs::write(laid.path().join("usr/bin/setpriv"), "").expect("written");
        let _ = kept(Some(laid.path().as_os_str()), "/usr/sbin/sshd", (7, 8));
    }

    #[test]
    #[should_panic(expected = "tpm2_getcap is not in the environment ATOMOS_ORACLES names")]
    fn a_program_the_environment_does_not_hold_is_never_the_machine_s_instead() {
        let laid = environment();
        let _ = named_words(Some(laid.path().as_os_str()), "tpm2_getcap", (1000, 1000));
    }

    #[test]
    fn a_file_or_a_directory_of_the_environment_is_read_where_it_was_laid_out() {
        let laid = environment();
        let stub = laid
            .path()
            .join("usr/lib/systemd/boot/efi/linuxx64.efi.stub");
        std::fs::create_dir_all(stub.parent().expect("its directory")).expect("made");
        std::fs::write(&stub, "MZ").expect("written");
        assert_eq!(
            held(
                Some(laid.path().as_os_str()),
                "/usr/lib/systemd/boot/efi/linuxx64.efi.stub"
            ),
            stub
        );
        assert_eq!(
            held(Some(laid.path().as_os_str()), "/usr/lib/systemd/boot"),
            laid.path().join("usr/lib/systemd/boot")
        );
        let named = std::env::var_os(ENVIRONMENT);
        assert_eq!(
            std::panic::catch_unwind(|| path("/usr/bin/sh")).ok(),
            std::panic::catch_unwind(|| held(named.as_deref(), "/usr/bin/sh")).ok()
        );
    }

    #[test]
    #[should_panic(
        expected = "/usr/lib/systemd/boot/efi/linuxx64.efi.stub is not in the environment ATOMOS_ORACLES names"
    )]
    fn a_file_the_environment_does_not_hold_is_never_the_machine_s_instead() {
        let laid = environment();
        let _ = held(
            Some(laid.path().as_os_str()),
            "/usr/lib/systemd/boot/efi/linuxx64.efi.stub",
        );
    }

    #[test]
    fn a_name_in_both_of_the_environment_s_directories_is_its_usr_bin_s() {
        let laid = environment();
        for directory in ["usr/bin", "usr/sbin"] {
            std::fs::create_dir_all(laid.path().join(directory)).expect("made");
            std::fs::write(laid.path().join(directory).join("ip"), "").expect("written");
        }
        let root = laid.path().to_str().expect("a plain path");
        assert_eq!(held_program(root, "ip"), "/usr/bin/ip");
    }

    #[test]
    #[should_panic(expected = "bin/sh is not in the environment")]
    fn a_program_is_named_by_its_name_or_its_path_beneath_usr() {
        let laid = environment();
        std::fs::create_dir_all(laid.path().join("usr/bin")).expect("made");
        std::fs::write(laid.path().join("usr/bin/sh"), "").expect("written");
        std::fs::create_dir_all(laid.path().join("opt")).expect("made");
        std::fs::write(laid.path().join("opt/sh"), "").expect("written");
        let root = laid.path().to_str().expect("a plain path");
        // /bin is /usr/bin, as Debian merges them.
        assert_eq!(held_program(root, "/bin/sh"), "/usr/bin/sh");
        // Outside /usr the overlay does not reach: the machine's would run.
        let outside = std::panic::catch_unwind(|| held_program(root, "/opt/sh"));
        assert!(outside.is_err(), "/opt/sh is outside the overlay");
        let _ = held_program(root, "bin/sh");
    }

    #[test]
    #[should_panic(expected = "usr/bin/sh is not in the environment")]
    fn a_file_is_named_by_its_absolute_path() {
        let laid = environment();
        std::fs::create_dir_all(laid.path().join("usr/bin")).expect("made");
        std::fs::write(laid.path().join("usr/bin/sh"), "").expect("written");
        let _ = held(Some(laid.path().as_os_str()), "usr/bin/sh");
    }

    #[test]
    #[should_panic(expected = "ATOMOS_ORACLES names no environment laid out")]
    fn a_pinned_program_without_the_environment_says_how_it_is_laid_out() {
        let _ = named_words(None, "journalctl", (1000, 1000));
    }

    #[test]
    fn the_pinned_program_is_of_the_environment_the_variable_names() {
        let named = std::env::var_os(ENVIRONMENT);
        let person = (
            atomos_syscall::process::getuid().as_raw(),
            atomos_syscall::process::getgid().as_raw(),
        );
        let pinned =
            std::panic::catch_unwind(|| plain(&named_words(named.as_deref(), "sh", person))).ok();
        assert_eq!(
            std::panic::catch_unwind(|| plain(&words("sh"))).ok(),
            pinned
        );
    }

    #[test]
    #[should_panic(expected = "ATOMOS_ORACLES names no environment laid out")]
    fn a_test_without_the_environment_says_how_it_is_laid_out() {
        let _ = script(None, &[]);
    }

    #[test]
    #[should_panic(expected = "ATOMOS_ORACLES names no environment laid out")]
    fn a_directory_without_its_usr_is_no_environment() {
        let empty = tempfile::tempdir().expect("a directory of the test's own");
        let _ = script(Some(empty.path().as_os_str()), &[]);
    }

    #[test]
    #[should_panic(expected = "ATOMOS_ORACLES names no environment laid out")]
    fn an_environment_laid_out_before_its_accounts_were_is_laid_out_again() {
        // Its usr alone, or its accounts without its groups: either is
        // told to be laid out again, rather than a file found missing
        // inside the namespace.
        let laid = environment();
        std::fs::remove_file(laid.path().join(ACCOUNTS).join("group")).expect("removed");
        let _ = script(Some(laid.path().as_os_str()), &[]);
    }

    #[test]
    #[should_panic(expected = "a path an overlay's options cannot say")]
    fn a_path_an_overlay_cannot_be_told_is_refused() {
        let laid = tempfile::tempdir().expect("a directory of the test's own");
        let odd = laid.path().join("a,b");
        std::fs::create_dir_all(odd.join("usr")).expect("made");
        std::fs::create_dir_all(odd.join(ACCOUNTS)).expect("made");
        for file in ["passwd", "group"] {
            std::fs::write(odd.join(ACCOUNTS).join(file), "").expect("written");
        }
        let _ = script(Some(odd.as_os_str()), &[]);
    }

    #[test]
    #[should_panic(expected = "a layer is \"/a:b\", a path an overlay's options cannot say")]
    fn a_layer_an_overlay_cannot_be_told_is_refused() {
        let laid = environment();
        let _ = script(Some(laid.path().as_os_str()), &[Path::new("/a:b")]);
    }

    /// What the seccomp filter `program` returns for system call `number`
    /// of architecture `architecture`, first argument `argument`: classic
    /// BPF, run as the kernel runs the instructions the filter is made of.
    fn ran(program: &[u8], architecture: u32, number: u32, argument: u32) -> u32 {
        let (words, rest) = program.as_chunks::<8>();
        assert!(rest.is_empty(), "whole instructions");
        let instructions: Vec<(u16, u8, u8, u32)> = words
            .iter()
            .map(|word| {
                (
                    u16::from_le_bytes([word[0], word[1]]),
                    word[2],
                    word[3],
                    u32::from_le_bytes([word[4], word[5], word[6], word[7]]),
                )
            })
            .collect();
        let (mut at, mut loaded) = (0, 0);
        loop {
            let (code, then, otherwise, operand) = instructions[at];
            let jump = |taken: bool| at + 1 + usize::from(if taken { then } else { otherwise });
            at = match code {
                0x20 => {
                    loaded = match operand {
                        0 => number,
                        4 => architecture,
                        16 => argument,
                        other => panic!("an offset the filter never reads: {other}"),
                    };
                    at + 1
                }
                0x15 => jump(loaded == operand),
                0x35 => jump(loaded >= operand),
                0x06 => return operand,
                other => panic!("an instruction the filter never has: {other:#x}"),
            };
        }
    }

    #[test]
    fn a_unit_s_address_families_are_the_filter_systemd_installs_for_them() {
        let filter = address_families(&["AF_UNIX", "AF_INET", "AF_NETLINK"]);
        // Refused with EAFNOSUPPORT, 97.
        let (x86_64, socket, allowed, refused, killed) =
            (0xC000_003E, 41, 0x7FFF_0000, 0x0005_0061, 0x8000_0000);
        // socket(2) of a family the unit names, and of one it leaves out.
        assert_eq!(ran(&filter, x86_64, socket, 1), allowed);
        assert_eq!(ran(&filter, x86_64, socket, 2), allowed);
        assert_eq!(ran(&filter, x86_64, socket, 16), allowed);
        assert_eq!(ran(&filter, x86_64, socket, 10), refused, "AF_INET6");
        assert_eq!(ran(&filter, x86_64, socket, 17), refused, "AF_PACKET");
        // Every other call, whatever its first argument.
        assert_eq!(ran(&filter, x86_64, 0, 17), allowed, "read(2)");
        // Another architecture's calls, and x32's under x86-64's.
        assert_eq!(ran(&filter, 0x4000_0003, socket, 1), killed, "i386");
        assert_eq!(ran(&filter, x86_64, 0x4000_0000 | socket, 1), killed);
        // And a unit that names none opens no socket at all.
        assert_eq!(ran(&address_families(&[]), x86_64, socket, 1), refused);
        // Every family atomos's units name is one the filter knows.
        let every = AddressFamily::ALL.map(AddressFamily::word);
        let all = address_families(&every);
        for family in AddressFamily::ALL {
            let number = family.number();
            assert_eq!(ran(&all, x86_64, socket, number), allowed, "{family:?}");
        }
    }

    #[test]
    #[should_panic(expected = "AF_APPLETALK is not an address family this filter knows")]
    fn a_family_the_filter_does_not_know_is_refused() {
        let _ = address_families(&["AF_UNIX", "AF_APPLETALK"]);
    }

    #[test]
    fn a_confined_command_is_started_by_bubblewrap_loading_the_unit_s_filter() {
        let at = tempfile::tempdir().expect("a directory of the test's own");
        let filter = at.path().join("unbound.bpf");
        let said = filter.to_str().expect("a plain path");
        assert_eq!(
            confined(&["AF_UNIX", "AF_NETLINK"], &filter),
            format!(
                "3< {said} bwrap --dev-bind / / --cap-add ALL --die-with-parent --seccomp 3 --"
            )
        );
        assert_eq!(
            std::fs::read(&filter).expect("written"),
            address_families(&["AF_UNIX", "AF_NETLINK"])
        );
    }

    #[test]
    #[should_panic(expected = "the filter cannot be written to")]
    fn a_filter_that_cannot_be_written_is_said() {
        let at = tempfile::tempdir().expect("a directory of the test's own");
        let _ = confined(&["AF_UNIX"], &at.path().join("missing/unbound.bpf"));
    }

    #[test]
    #[should_panic(expected = "the filter is \"/a b\", a path an overlay's options cannot say")]
    fn a_filter_the_script_cannot_say_is_refused() {
        let _ = confined(&["AF_UNIX"], Path::new("/a b"));
    }

    /// The lock list the environment is laid out from.
    const LOCK: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../ci/oracles/packages.lock"
    );

    /// How a program says the version of its package.
    #[derive(Debug, Clone, Copy)]
    enum Said {
        /// Whole, as the lock list pins it, its epoch aside.
        Whole,
        /// Its upstream release: without its epoch and its Debian revision.
        Upstream,
        /// Its Debian revision, after `Debian-`, as OpenSSH says it: its
        /// upstream release is the one Debian's patches name.
        Revision,
    }

    /// Each pinned package whose programs an oracle asks, one of its
    /// programs, how that program is asked for its version, and how it
    /// says it.
    const ASKED: &[(&str, &str, &[&str], Said)] = &[
        ("systemd", "systemd-analyze", &["--version"], Said::Whole),
        ("libc-bin", "localedef", &["--version"], Said::Whole),
        ("tpm2-tools", "tpm2_getcap", &["--version"], Said::Upstream),
        ("openssh-client", "ssh", &["-V"], Said::Revision),
        ("openssh-server", "/usr/sbin/sshd", &["-V"], Said::Revision),
        ("kmod", "/usr/sbin/modprobe", &["--version"], Said::Upstream),
        ("wireguard-tools", "wg", &["--version"], Said::Upstream),
        ("iputils-ping", "ping", &["-V"], Said::Upstream),
        ("kbd", "loadkeys", &["-V"], Said::Upstream),
        ("bash", "bash", &["--version"], Said::Upstream),
        ("chromium", "chromium", &["--version"], Said::Upstream),
        (
            "libglib2.0-bin",
            "gsettings",
            &["--version"],
            Said::Upstream,
        ),
        ("dbus-daemon", "dbus-daemon", &["--version"], Said::Upstream),
        ("python3.13", "python3", &["--version"], Said::Upstream),
        // fsck.fat says its version only before it reads a volume.
        (
            "dosfstools",
            "/usr/sbin/fsck.fat",
            &["-n", "/dev/null"],
            Said::Upstream,
        ),
        ("mtools", "mtype", &["--version"], Said::Upstream),
        ("fdisk", "/usr/sbin/sfdisk", &["--version"], Said::Upstream),
        ("btrfs-progs", "btrfs", &["--version"], Said::Upstream),
        (
            "cryptsetup-bin",
            "/usr/sbin/veritysetup",
            &["--version"],
            Said::Upstream,
        ),
        ("coreutils", "ls", &["--version"], Said::Upstream),
        ("grep", "grep", &["--version"], Said::Upstream),
        ("sed", "sed", &["--version"], Said::Upstream),
        ("findutils", "find", &["--version"], Said::Upstream),
        ("util-linux", "unshare", &["--version"], Said::Upstream),
        ("openssl", "openssl", &["version"], Said::Upstream),
        ("iproute2", "ip", &["-V"], Said::Upstream),
        ("nftables", "/usr/sbin/nft", &["--version"], Said::Upstream),
    ];

    /// The files of an image an oracle asks that say no version -- programs,
    /// a module GLib loads, a link file udev reads: each read in the
    /// namespace, where the environment's has to be the one found at its
    /// path.
    const UNSAID: &[&str] = &[
        "/usr/bin/ckbcomp",
        "/usr/sbin/update-ca-certificates",
        "/usr/sbin/pwck",
        "/usr/sbin/locale-gen",
        "/usr/bin/dbus-send",
        "/usr/lib/x86_64-linux-gnu/gio/modules/libdconfsettings.so",
        "/usr/lib/systemd/network/99-default.link",
        // dash, the `sh` every converted claim runs; base-files' release
        // and base-passwd's list, which the claims of accounts read.
        "/usr/bin/dash",
        "/usr/lib/os-release",
        "/usr/share/base-passwd/passwd.master",
    ];

    /// Whether `said` names `version` whole: neither a digit nor a dot
    /// before it, and nothing after it that would make it another version
    /// -- `4.2` is not said by `4.2.1`, `14.2` or `4.2-1`.
    fn says(said: &str, version: &str) -> bool {
        said.match_indices(version).any(|(at, _)| {
            let before = said[..at].chars().next_back();
            let after = said[at + version.len()..].chars().next();
            !before.is_some_and(|c| c.is_ascii_digit() || c == '.')
                && !after.is_some_and(|c| c.is_ascii_alphanumeric() || ".+~-".contains(c))
        })
    }

    /// The version `lock` pins `package` at, as a program says it `said`.
    fn pinned_as(lock: &str, package: &str, said: Said) -> String {
        let version = lock
            .lines()
            .find_map(|line| {
                let mut words = line.split(' ');
                (words.next() == Some("package") && words.next() == Some(package))
                    .then(|| words.next())
                    .flatten()
            })
            .unwrap_or_else(|| panic!("{package} is not in {LOCK}"));
        let whole = version.split_once(':').map_or(version, |(_, rest)| rest);
        let (upstream, revision) = whole.rsplit_once('-').unwrap_or((whole, ""));
        match said {
            Said::Whole => whole.to_owned(),
            Said::Upstream => upstream.to_owned(),
            Said::Revision => format!("Debian-{revision}"),
        }
    }

    #[test]
    #[ignore = "an oracle: needs the pinned environment, and the mechanism stage runs it"]
    fn the_pinned_programs_report_the_versions_the_lock_list_pins() {
        let lock = std::fs::read_to_string(LOCK).expect("the lock list");
        for (package, program, arguments, form) in ASKED {
            let out = pinned(program)
                .args(*arguments)
                .output()
                .expect("unshare runs");
            let said = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            let pinned = pinned_as(&lock, package, *form);
            assert!(
                says(&said, &pinned),
                "{program} of {package} does not say {pinned}, the version {LOCK} pins:\n{said}"
            );
        }
        // tzdata's table says the release it is of on its first line.
        let table = std::fs::read_to_string(super::path("/usr/share/zoneinfo/tzdata.zi"))
            .expect("laid out");
        let pinned = pinned_as(&lock, "tzdata", Said::Upstream);
        assert_eq!(
            table.lines().next(),
            Some(format!("# version {pinned}").as_str()),
            "tzdata's table is not of {pinned}, the release {LOCK} pins"
        );
        for path in UNSAID {
            let out = super::pinned("cat")
                .arg(path)
                .output()
                .expect("unshare runs");
            assert!(out.status.success(), "{path}: {out:?}");
            assert!(
                out.stdout == std::fs::read(super::path(path)).expect("laid out"),
                "{path} in the namespace is not the environment's"
            );
        }
        // And the accounts and groups the packages make, after the
        // machine's own: every line the machine has is still there, first,
        // and Unbound's account, which the router's ruleset names, is
        // answered by name.
        for file in ["passwd", "group"] {
            let out = super::pinned("cat")
                .arg(format!("/etc/{file}"))
                .output()
                .expect("unshare runs");
            let machine = std::fs::read(format!("/etc/{file}")).expect("the machine's");
            let laid =
                std::fs::read(super::path(&format!("/{ACCOUNTS}/{file}"))).expect("laid out");
            assert!(
                out.status.success() && out.stdout == [machine, laid].concat(),
                "/etc/{file} in the namespace is not the machine's with the environment's after it"
            );
        }
        let unbound = super::pinned("getent")
            .args(["passwd", "unbound"])
            .output()
            .expect("unshare runs");
        assert!(
            unbound.status.success() && unbound.stdout.starts_with(b"unbound:x:"),
            "the environment's accounts are not answered by name: {unbound:?}"
        );
        // And `awk`, the alternative the lay step makes as mawk's script
        // does: the environment's mawk, whatever the machine's names.
        let awk = super::pinned("cat")
            .arg("/usr/bin/awk")
            .output()
            .expect("unshare runs");
        assert!(
            awk.status.success()
                && awk.stdout == std::fs::read(super::path("/usr/bin/mawk")).expect("laid out"),
            "awk in the namespace is not the environment's mawk"
        );
        // And the stub a build puts an image's kernel in, read where it was
        // laid out: it names the systemd it was built with.
        let stub = std::fs::read(super::path("/usr/lib/systemd/boot/efi/linuxx64.efi.stub"))
            .expect("laid out");
        let pinned = pinned_as(&lock, "systemd-boot-efi", Said::Whole);
        assert!(
            stub.windows(pinned.len())
                .any(|window| window == pinned.as_bytes()),
            "the stub does not name {pinned}, the version {LOCK} pins"
        );
    }

    #[test]
    fn a_version_is_said_whole_or_not_at_all() {
        assert!(says("fsck.fat 4.2 (2021-01-31)", "4.2"));
        assert!(says("btrfs-progs v6.14\n", "6.14"));
        assert!(says("ip utility, iproute2-6.15.0, libbpf 1.5.0", "6.15.0"));
        assert!(says(
            "OpenSSH_10.0p2 Debian-7+deb13u4, OpenSSL",
            "Debian-7+deb13u4"
        ));
        assert!(says("systemd 257 (257.9-1~deb13u1)", "257.9-1~deb13u1"));
        assert!(says("4.2.1 and then 4.2", "4.2"));
        for said in [
            "4.2.1", "14.2", "4.2-1", "4.2rc1", "1.4.2", "4.2+dfsg", "4.2~rc",
        ] {
            assert!(!says(said, "4.2"), "{said}");
        }
        assert!(!says("OpenSSH_10.0p2 Debian-7+deb13u4", "Debian-7"));
    }

    #[test]
    fn the_version_pinned_is_said_without_its_epoch_and_its_debian_revision() {
        let lock = "package openssh-client 1:10.0p1-7 amd64 0 0 x oracles\n\
                    package tpm2-tools 5.7-1 amd64 0 0 x oracles\n\
                    package wireguard-tools 1.0.20210914-1.1 amd64 0 0 x oracles\n\
                    package dns-root-data 2025080400~deb13u1 all 0 0 x oracles\n";
        assert_eq!(pinned_as(lock, "openssh-client", Said::Upstream), "10.0p1");
        assert_eq!(
            pinned_as(lock, "openssh-client", Said::Revision),
            "Debian-7"
        );
        assert_eq!(pinned_as(lock, "openssh-client", Said::Whole), "10.0p1-7");
        assert_eq!(pinned_as(lock, "tpm2-tools", Said::Upstream), "5.7");
        assert_eq!(
            pinned_as(lock, "wireguard-tools", Said::Upstream),
            "1.0.20210914"
        );
        assert_eq!(
            pinned_as(lock, "dns-root-data", Said::Upstream),
            "2025080400~deb13u1"
        );
    }

    #[test]
    #[should_panic(expected = "kbd is not in")]
    fn a_package_the_lock_list_does_not_pin_is_said() {
        let _ = pinned_as(
            "package tpm2-tools 5.7-1 amd64 0 0 x oracles\n",
            "kbd",
            Said::Whole,
        );
    }
}
