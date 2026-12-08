// SPDX-License-Identifier: Apache-2.0

//! Running somebody else's program against the image, and getting the image
//! back.
//!
//! This test binary is **both halves**: run with the sentinel it becomes the
//! inside of a sandbox, and run without it, it is the test. That is what the
//! shipped binary does too — only our own code runs between `unshare` and
//! `chroot` — and it is why this file has a `main` of its own rather than the
//! usual harness.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Mutex;

use atomos_engine::sandbox::{self, Sandbox};
use atomos_modulekit::Rootfs;
use atomos_modulekit::rootfs::{Content, Entry, Owner};

/// What this binary answers to when it is the inside rather than the test.
const SENTINEL: &str = "__sandbox";

/// A static shell to run inside the image. Every test here needs *something*
/// from the image to execute, and a static binary is the only kind that works
/// in a tree with nothing else in it.
const SHELL: &str = "/usr/bin/busybox";

/// A test, given the directory it may work in.
type Test = fn(&Path);

/// Every test, by what it shows.
const TESTS: &[(&str, Test)] = &[
    (
        "credentials a program sets are the ones it and its children read back",
        credentials_read_back,
    ),
    ("what goes in is what the program sees", goes_in),
    ("what the program did comes back", comes_back),
    (
        "a program that becomes somebody else makes what it makes as them",
        somebody_else,
    ),
    (
        "a pipe outside the tree is given away like a file",
        a_pipe_given_away,
    ),
    (
        "who a process is when its parent becomes somebody else, and what it may do",
        before_and_after,
    ),
    (
        "/proc/self is the asking program's, not the sandbox's",
        its_own_self,
    ),
    (
        "a program in a root of its own is answered from there",
        a_root_of_its_own,
    ),
    (
        "what the programs make has Debian's modes, whatever the builder's umask",
        whatever_the_umask,
    ),
    (
        "the kernel's code a namespace's root would reach is refused, threads are not",
        no_further_reach,
    ),
    ("the machine it ran on does not", not_the_machine),
    ("nor does its name", not_the_machine_s_name),
    (
        "the programs reach no network: the build fetches for them",
        reaches_no_network,
    ),
    ("a program asked a question answers it", answers),
    (
        "a build without the cache keeps its packages from run to run, and takes them away",
        its_own_packages_last_the_build,
    ),
    (
        "what is left that an image cannot carry is refused after the programs ran",
        left_a_pipe,
    ),
    ("a program that fails is a step that fails", refused),
    (
        "an app is built in an environment of its own, and only its artifact comes back",
        builds_an_app,
    ),
    (
        "a program that fails leaves no tree nobody could remove",
        fails_and_leaves_nothing,
    ),
    ("several programs run in order", in_order),
    (
        "what only root can set survives the round trip",
        what_only_root_can_set,
    ),
    (
        "a program that is not there is said to be not there",
        not_there,
    ),
    ("a machine that can run it says it is ready", ready),
    ("two builds at once keep their trees apart", side_by_side),
    (
        "what a killed build left is cleared, and a live one is not",
        left_behind,
    ),
    (
        "one build's programs at a time run against the package cache",
        one_at_a_time,
    ),
    (
        "a build that waits for the package cache says so",
        waits_and_says_so,
    ),
    (
        "apt's downloads are nowhere in the image, with a cache or without",
        downloads_nowhere,
    ),
    (
        "an argument the way in cannot carry is refused before anything runs",
        unsayable,
    ),
    (
        "the programs see their own processes and nothing of the machine's",
        processes_of_its_own,
    ),
    (
        "a few devices, and the machine's /sys only to read",
        devices_of_its_own,
    ),
    (
        "a mount point that is a link in the image is refused",
        a_link_where_a_mount_goes,
    ),
    (
        "the tree kept from run to run is the image at every run",
        kept_is_the_image,
    ),
    (
        "what comes back is what changed and nothing else",
        only_what_changed,
    ),
    (
        "a run that fails changes nothing, and the next starts from the image",
        a_failed_run_changes_nothing,
    ),
    (
        "a link in the tree never leads what the sandbox does out of it",
        no_link_leads_out,
    ),
    (
        "a link left where the package cache was leads nothing out",
        the_cache_is_handed_back_where_it_is,
    ),
    (
        "everything under /sys is read-only, and no terminal is the programs'",
        nothing_to_write_to_outside,
    ),
    (
        "a program past its stage's limit is ended, and named by package and script",
        ended_past_its_limit,
    ),
];

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().collect();
    if arguments.get(1).map(String::as_str) == Some(SENTINEL) {
        return inside(&arguments);
    }

    // `skipped: ` is the shape the pipeline reports as a named skip: a test
    // binary with no harness has no other way to say it did not run.
    if !Path::new(SHELL).exists() {
        println!("skipped: {SHELL} is not installed, and the sandbox needs something to run");
        return ExitCode::SUCCESS;
    }
    // What a sandbox says of its own is logged, from a thread of its own, so
    // whatever listens has to listen everywhere.
    tracing::subscriber::set_global_default(Heard).expect("the only listener");

    let mut failed = 0;
    let mut passed = 0;
    for (name, test) in TESTS {
        let work = workspace(name);
        let outcome = std::panic::catch_unwind(|| test(&work));
        let _ = std::fs::remove_dir_all(&work);
        if outcome.is_ok() {
            println!("ok: {name}");
            passed += 1;
        } else {
            println!("FAILED: {name}");
            failed += 1;
        }
    }

    // The line the pipeline counts, in the shape the harness would have
    // printed it: a test binary that reports nothing is a test binary whose
    // tests can quietly stop running.
    let verdict = if failed == 0 { "ok" } else { "FAILED" };
    println!("test result: {verdict}. {passed} passed; {failed} failed;");
    if failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// The inside half: what the shipped binary does under its hidden argument.
fn inside(arguments: &[String]) -> ExitCode {
    let work = PathBuf::from(&arguments[2]);
    match sandbox::inside(&work, &arguments[3..]) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{}", atomos_modulekit::said(&error));
            ExitCode::FAILURE
        }
    }
}

fn workspace(name: &str) -> PathBuf {
    // One directory whatever the name says: "/sys" in one made two, and the
    // outer one stayed behind.
    let name: String = name
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() {
                character
            } else {
                '-'
            }
        })
        .collect();
    let dir = std::env::temp_dir().join(format!("atomos-sandbox-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("a workspace");
    dir
}

/// An image with a shell in it, a file somebody else owns, and nothing else.
fn image() -> Rootfs {
    let mut image = Rootfs::new();
    let shell = std::fs::read(SHELL).expect("a shell to put in the image");

    image
        .put("/usr/bin/busybox", Entry::file(shell, 0o755))
        .expect("written");
    image.link("/bin/sh", "/usr/bin/busybox").expect("linked");
    image
        .write("/etc/hostname", b"sandboxed\n", 0o644)
        .expect("written");
    image
        .put(
            "/etc/owned-by-somebody",
            Entry::file("theirs\n", 0o600).owned_by(Owner::user(42, 42)),
        )
        .expect("written");
    // A setuid binary and a file with an attribute on it: the two things a
    // build cannot put on a file it writes, and the two the sandbox has to hand
    // back unchanged.
    image
        .put(
            "/usr/bin/elevates",
            Entry::file("ELF", 0o4755).owned_by(Owner::ROOT),
        )
        .expect("written");
    image
        .put(
            "/usr/bin/labelled",
            Entry::file("ELF", 0o755).with_xattr("user.atomos", [1, 2, 3]),
        )
        .expect("written");
    image
}

fn run(work: &Path, script: &str) -> Result<Rootfs, sandbox::Error> {
    let sandbox = Sandbox::with_helper(
        work,
        std::env::current_exe().expect("this binary"),
        SENTINEL,
    )
    .expect("a sandbox of its own");
    let commands = vec![vec![
        "/usr/bin/busybox".to_owned(),
        "sh".to_owned(),
        "-c".to_owned(),
        script.to_owned(),
    ]];
    let environment: BTreeMap<String, String> =
        [("PATH".to_owned(), "/usr/bin:/bin".to_owned())].into();

    sandbox.ran(image(), &commands, &environment)
}

// --- the tests ---------------------------------------------------------

/// What a program sets of its capabilities is what it and what it runs read
/// back, as the kernel keeps them: an inheritable one root holds, an ambient
/// one only where it is inheritable too, lowered one by one, and gone once
/// root becomes somebody else. And under the sandbox's
/// `no_new_privs`, a set-user-ID or set-group-ID program makes nobody anybody
/// else, as the kernel ignores the bits there.
fn credentials_read_back(work: &Path) {
    let produced = run(
        work,
        "echo 'u:x:42:43::/:/bin/sh' > /etc/passwd
         echo 'g:x:43:' > /etc/group
         mkdir /said
         busybox setpriv --dump > /said/root
         busybox setpriv --inh-caps=+chown busybox setpriv --dump > /said/inheritable
         busybox setpriv --inh-caps=+chown --ambient-caps=+chown busybox setpriv --dump \\
             > /said/ambient
         busybox setpriv --ambient-caps=+chown busybox true 2> /said/not-inheritable
         busybox setpriv --inh-caps=+chown,+kill --ambient-caps=+chown,+kill busybox setpriv \\
             --ambient-caps=-kill busybox setpriv --dump > /said/lowered
         busybox setpriv --inh-caps=+chown --ambient-caps=+chown su -s /bin/sh u -c \\
             'busybox setpriv --dump' > /said/switched
         busybox setpriv --nnp busybox setpriv --dump > /said/nnp
         cp /usr/bin/busybox /busybox-suid
         chmod 4755 /busybox-suid
         su -s /bin/sh u -c '/busybox-suid setpriv --dump' > /said/setuid
         cp /usr/bin/busybox /busybox-sgid
         chown 0:7 /busybox-sgid
         chmod 2755 /busybox-sgid
         su -s /bin/sh u -c '/busybox-sgid id' > /said/setgid
         true",
    )
    .unwrap_or_else(|error| panic!("{error}"));
    let said = |name: &str| {
        String::from_utf8_lossy(produced.read(&format!("/said/{name}")).expect("written"))
            .into_owned()
    };
    let root = said("root");
    for line in ["uid: 0", "euid: 0", "gid: 0", "egid: 0"] {
        assert!(root.lines().any(|seen| seen == line), "{line}: {root}");
    }
    assert!(root.contains("Inheritable capabilities: [none]"), "{root}");
    let inheritable = said("inheritable");
    assert!(
        inheritable.contains("Inheritable capabilities: chown"),
        "{inheritable}"
    );
    assert!(
        inheritable.contains("Ambient capabilities: [none]"),
        "{inheritable}"
    );
    let ambient = said("ambient");
    assert!(ambient.contains("Ambient capabilities: chown"), "{ambient}");
    let refused = said("not-inheritable");
    assert!(
        refused.contains("cap_ambient_raise: Operation not permitted"),
        "{refused}"
    );
    let setuid = said("setuid");
    assert!(setuid.contains("no_new_privs: 1"), "{setuid}");
    assert!(setuid.lines().any(|seen| seen == "euid: 42"), "{setuid}");
    // Lowered, one ambient capability goes and the inheritable stays.
    let lowered = said("lowered");
    assert!(
        lowered.contains("Inheritable capabilities: chown,kill"),
        "{lowered}"
    );
    assert!(
        lowered.contains("Ambient capabilities: chown\n"),
        "{lowered}"
    );
    // Root becoming somebody else loses the ambient ones, and keeps the
    // inheritable ones through what it runs next.
    let switched = said("switched");
    assert!(
        switched.lines().any(|seen| seen == "euid: 42"),
        "{switched}"
    );
    assert!(
        switched.contains("Inheritable capabilities: chown"),
        "{switched}"
    );
    assert!(
        switched.contains("Ambient capabilities: [none]"),
        "{switched}"
    );
    // Asking for no_new_privs again, where it holds already, is no error.
    let nnp = said("nnp");
    assert!(nnp.contains("no_new_privs: 1"), "{nnp}");
    let setgid = said("setgid");
    assert_eq!(setgid.trim(), "uid=42(u) gid=43(g) groups=43(g)");
}

/// The image the program sees is the image that went in, ownership included —
/// which a build running unprivileged could not otherwise produce.
fn goes_in(work: &Path) {
    let produced = run(
        work,
        "set -e
         test \"$(cat /etc/hostname)\" = sandboxed
         test \"$(stat -c %u /etc/owned-by-somebody)\" = 42
         test \"$(stat -c %g /etc/owned-by-somebody)\" = 42
         test \"$(stat -c %a /etc/owned-by-somebody)\" = 600
         test \"$(id -u)\" = 0",
    )
    .unwrap_or_else(|error| panic!("{error}"));

    assert!(produced.exists("/etc/hostname"));
}

/// What the program did is what comes back, with the ownership it chose.
/// A build started from a shell with an unusual umask makes the same image as
/// any other: the programs inside run under Debian's.
fn whatever_the_umask(work: &Path) {
    let mode = rustix::fs::Mode::from_raw_mode;
    let before = rustix::process::umask(mode(0o077));
    let produced = run(
        work,
        "mkdir /made && touch /made/file && busybox stat -c %a / > /made/root",
    );
    rustix::process::umask(before);
    let produced = produced.unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(produced.entry("/made").expect("the directory").mode, 0o755);
    assert_eq!(produced.entry("/made/file").expect("the file").mode, 0o644);
    // And the root itself, which is no path of the image and which an account
    // a script drops to has to be able to enter.
    assert_eq!(produced.read("/made/root").expect("written"), b"755\n");
}

fn comes_back(work: &Path) {
    let produced = run(
        work,
        "set -e
         echo installed > /etc/marker
         mkdir -p /var/lib/thing
         chown 42:42 /var/lib/thing
         rm /etc/hostname",
    )
    .unwrap_or_else(|error| panic!("{error}"));

    assert_eq!(
        produced.read("/etc/marker").expect("the file it wrote"),
        b"installed\n"
    );
    assert_eq!(
        produced
            .entry("/var/lib/thing")
            .expect("the directory")
            .owner,
        Owner::user(42, 42),
        "ownership a build could not apply itself"
    );
    assert!(
        !produced.exists("/etc/hostname"),
        "and what it removed is gone"
    );
    assert!(
        produced.exists("/usr/bin/busybox"),
        "and what it did not touch is still there"
    );
}

/// `su` as the programs do it: what the account makes is the account's --
/// a directory, a file renamed into place the moment it is written, and what
/// a process it leaves running makes after it is gone, ended or killed, and
/// what it makes through a link that led nowhere -- and it is told it is the
/// account.
fn somebody_else(work: &Path) {
    let produced = run(
        work,
        "set -e
         echo 'u:x:42:43::/:/bin/sh' > /etc/passwd
         echo 'g:x:43:' > /etc/group
         mkdir /home
         chown 42:43 /home
         su -s /bin/sh u -c 'id -u > /home/id
             mkdir /home/made
             echo new > /home/new.tmp
             mv /home/new.tmp /home/new
             (sleep 0.5; touch /home/orphan) &
             exit 0'
         su -s /bin/sh u -c '(sleep 0.5; touch /home/killed) & kill -9 $$' || true
         ln -s /home/led /home/leading
         ln -s nowhere/x /home/astray
         su -s /bin/sh u -c 'echo led > /home/leading
             ! echo astray 2>/dev/null > /home/astray'
         sleep 2
         test \"$(stat -c %u:%g /home/killed)\" = 42:43
         test \"$(stat -c %u:%g /home/made)\" = 42:43
         test \"$(stat -c %u:%g /home/orphan)\" = 42:43
         ! su -s /bin/sh u -c 'chown 0 /home/made' 2>/dev/null
         test \"$(id -u)\" = 0",
    )
    .unwrap_or_else(|error| panic!("{error}"));

    for made in [
        "/home/id",
        "/home/made",
        "/home/new",
        "/home/orphan",
        "/home/killed",
        "/home/led",
    ] {
        assert_eq!(
            produced.entry(made).map(|entry| entry.owner),
            Some(Owner::user(42, 43)),
            "{made} is the account's"
        );
    }
    assert_eq!(produced.read("/home/id").expect("written"), b"42\n");
}

/// A process started before its parent became somebody else is still root;
/// a link given away keeps its owner where it is renamed to, one removed
/// takes its owner along, and one renamed over leaves its owner behind; a name that is no UTF-8 is a name; and somebody who
/// owns nothing takes nothing from root.
fn before_and_after(work: &Path) {
    let produced = run(
        work,
        "set -e
         echo 'u:x:42:43::/:/bin/sh' > /etc/passwd
         echo 'g:x:43:' > /etc/group
         mkdir /home
         chown 42:43 /home
         sh -c '(sleep 0.5; touch /home/early) & exec su -s /bin/sh u -c true'
         sleep 1.5
         test \"$(stat -c %u:%g /home/early)\" = 0:0
         test \"$(id -G)\" = 0
         ln -s x /home/link.new
         chown -h 42:43 /home/link.new
         mv /home/link.new /home/link
         test \"$(stat -c %u:%g /home/link)\" = 42:43
         ln -s y /home/again
         chown -h 42:43 /home/again
         rm /home/again
         ln -s z /home/again
         test \"$(stat -c %u:%g /home/again)\" = 0:0
         ln -s w /home/over
         chown -h 42:43 /home/over
         ln -s v /home/over.tmp
         mv /home/over.tmp /home/over
         test \"$(stat -c %u:%g /home/over)\" = 0:0
         su -s /bin/sh u -c 'touch \"$(printf /home/caf\\351)\"'
         test \"$(stat -c %u \"$(printf /home/caf\\351)\")\" = 42
         rm \"$(printf /home/caf\\351)\"
         ! su -s /bin/sh u -c 'chown 0 /usr/bin/elevates' 2>/dev/null
         test \"$(stat -c %a /usr/bin/elevates)\" = 4755",
    )
    .unwrap_or_else(|error| panic!("{error}"));

    for (path, owner) in [
        ("/home/early", Owner::ROOT),
        ("/home/link", Owner::user(42, 43)),
        ("/home/again", Owner::ROOT),
        ("/home/over", Owner::ROOT),
    ] {
        assert_eq!(
            produced.entry(path).map(|entry| entry.owner),
            Some(owner),
            "{path}"
        );
    }
}

/// A pipe cannot carry an owner on itself, as a file can: it is given away
/// all the same, where an image never has one.
fn a_pipe_given_away(work: &Path) {
    run(
        work,
        "set -e
         mkfifo /dev/shm/pipe
         chown 42:43 /dev/shm/pipe
         test \"$(stat -c %u:%g /dev/shm/pipe)\" = 42:43
         rm /dev/shm/pipe",
    )
    .unwrap_or_else(|error| panic!("{error}"));
}

/// `/proc/self/fd/0` asked about by a program is the program's standard
/// input -- the answering thread's own would be something else entirely.
fn its_own_self(work: &Path) {
    run(
        work,
        "set -e
         test \"$(stat -L -c %F /proc/self/fd/0 < /etc/hostname)\" = 'regular file'
         test \"$(echo | stat -L -c %F /proc/self/fd/0)\" = fifo
         test \"$(stat -c %u /proc/self/)\" = 0",
    )
    .unwrap_or_else(|error| panic!("{error}"));
}

/// A program that changed its root asks about paths in it -- an absolute
/// link there leads to its root's file, not the tree's, and one that ends
/// in a slash to a directory or nothing.
fn a_root_of_its_own(work: &Path) {
    let produced = run(
        work,
        "set -e
         mkdir -p /jail/bin
         cp /usr/bin/busybox /jail/bin/busybox
         echo jailed > /jail/x
         echo outside > /x
         ln -s /x /jail/l
         ln -s /x/ /jail/slashed
         chroot /jail /bin/busybox sh -c 'busybox chown 7:8 /x
             busybox stat -L -c %u:%g /l > /seen
             ! busybox stat -L /slashed 2>/refused'
         rm /jail/bin/busybox
         test \"$(cat /jail/seen)\" = 7:8
         test \"$(stat -c %u:%g /x)\" = 0:0",
    )
    .unwrap_or_else(|error| panic!("{error}"));

    assert_eq!(
        produced.entry("/jail/x").map(|entry| entry.owner),
        Some(Owner::user(7, 8))
    );
}

/// The setuid bit and the extended attribute come back on.
///
/// `chown(2)` clears set-user-ID and set-group-ID on every file it touches, and
/// the sandbox gives every file away — so a tree that went in with `su` setuid
/// came back with it 0755, on every build that installed a package, silently.
/// The inside applies the mode again after the ownership; this is what says so.
fn what_only_root_can_set(work: &Path) {
    let produced = run(
        work,
        "set -e
         test \"$(stat -c %a /usr/bin/elevates)\" = 4755
         test \"$(stat -c %u /usr/bin/elevates)\" = 0",
    )
    .unwrap_or_else(|error| panic!("{error}"));

    assert_eq!(
        produced
            .entry("/usr/bin/elevates")
            .expect("the binary")
            .mode,
        0o4755,
        "the program saw it setuid and so does the image that comes back"
    );
    assert_eq!(
        produced
            .entry("/usr/bin/labelled")
            .expect("the binary")
            .xattrs["user.atomos"],
        vec![1, 2, 3],
        "and an attribute only the inside could set is still there"
    );
}

/// A namespace's root reaches kernel code an unprivileged program cannot:
/// mounting, another namespace in the namespace. A maintainer script needs
/// neither, and is refused both, with `EPERM`, as in a container
/// (docs/build/sandbox-security.md, R6). A program that starts its threads
/// through `clone3` is answered `ENOSYS` and starts them through `clone`,
/// which still works: the `sh` here is not the only process.
fn no_further_reach(work: &Path) {
    let produced = run(
        work,
        "mkdir -p /mnt/t /said
         busybox mount -t tmpfs none /mnt/t 2>/said/mount; echo \"status $?\" >>/said/mount
         busybox unshare -U true 2>/said/user; echo \"status $?\" >>/said/user
         busybox unshare -n true 2>/said/network; echo \"status $?\" >>/said/network
         busybox unshare -m true 2>/said/mounts; echo \"status $?\" >>/said/mounts
         busybox sh -c 'echo started' >/said/started & wait",
    )
    .unwrap_or_else(|error| panic!("{error}"));

    // busybox's mount words EPERM (and EACCES) its own way; unshare says strerror.
    for (attempt, refusal) in [
        ("mount", "permission denied (are you root?)"),
        ("user", "Operation not permitted"),
        ("network", "Operation not permitted"),
        ("mounts", "Operation not permitted"),
    ] {
        let said = produced
            .read(&format!("/said/{attempt}"))
            .unwrap_or_else(|| panic!("/said/{attempt} written"));
        let said = String::from_utf8_lossy(said);
        assert!(
            !said.ends_with("status 0\n") && said.contains(refusal),
            "{attempt} is refused with EPERM; it said: {said}"
        );
    }
    assert_eq!(
        produced.read("/said/started").expect("written"),
        b"started\n",
        "a second process starts"
    );
}

/// The machine the sandbox ran on is not part of the image.
fn not_the_machine(work: &Path) {
    let produced = run(work, "test -e /proc/self && test -e /dev/null").expect("it ran");

    let mounted: BTreeSet<&String> = produced
        .entries()
        .keys()
        .filter(|path| {
            path.starts_with("proc/") || path.starts_with("sys/") || path.starts_with("dev/")
        })
        .collect();
    assert!(
        mounted.is_empty(),
        "the host's own filesystems came back in the image: {mounted:?}"
    );
    assert!(
        produced.exists("/proc") && produced.exists("/dev"),
        "but the mount points stay: a root filesystem needs somewhere to mount them"
    );
}

/// A program that asks the machine for its name is told the image's, not the
/// build machine's: a maintainer script writes what it is told into the image.
fn not_the_machine_s_name(work: &Path) {
    let produced = run(work, "hostname > /seen").expect("it ran");
    assert_eq!(
        produced.read("/seen").expect("written"),
        b"sandboxed\n",
        "the name in the image's /etc/hostname"
    );
}

/// A pipe left in the tree is refused when the tree is read back -- not waited
/// on, as reading it as a file would -- and the build says the programs ran.
fn left_a_pipe(work: &Path) {
    let error = run(work, "mkfifo /etc/a-pipe").expect_err("refused");
    let said = error.to_string();
    assert!(
        said.contains("ran, and the sandbox failed afterwards"),
        "the failure came after the programs, and says so: {said}"
    );
    assert!(
        said.contains("it said: ") && said.contains("/etc/a-pipe is a pipe"),
        "and why, in the sandbox's own words: {said}"
    );
}

/// An app's build (Q-252, Q-253): its source copied into an environment of
/// the base tree with its runtime in it -- here a script standing for Bun,
/// as the cache keeps a runtime it fetched once -- and what of the image the
/// runtime needs beside it, a library and its link; its build command run
/// there by a shell in a sandbox beside the build's own, and what it left at
/// its artifact handed back, and nothing else. A build that fails, and one
/// that leaves no artifact, are refused, saying which.
fn builds_an_app(work: &Path) {
    use atomos_engine::builds::Building;
    use atomos_modulekit::builds::{Builds as _, Request};

    let cache = atomos_engine::store::Cache::at(work.join("cache")).expect("a cache");
    let pin = bun_kept_in(&cache);
    let fetch = |_: &str, _: u64| -> Result<Vec<u8>, String> { Err("offline".to_owned()) };
    let beside = sandbox_in(&work.join("sandboxes"));
    let building = Building::new(&image(), &cache, &fetch, &beside);
    let (mut source, given) = (app_source().to_vec(), libatomic());
    source.push((
        "current".to_owned(),
        atomos_modulekit::sources::Source::Symlink {
            target: "lib".to_owned(),
        },
    ));
    let request = |command: &'static str, artifact: &'static str| Request {
        runtime: ("bun", &pin),
        source: &source,
        command,
        test: None,
        artifact,
        given: &given,
        prepare: None,
    };
    // As a step's module is handed it.
    let made = building
        .builds()
        .built(&request(
            "mkdir -p dist/assets\n\
             bun build index.ts > dist/index.js\n\
             readlink /usr/local/bin/bunx > dist/runtime-link\n\
             readlink current > dist/source-link\n\
             cp lib/a.ts dist/assets/\n\
             printf '%s %s %s' \"$HOME\" \"$CI\" \"$(pwd)\" > dist/env\n\
             cat /usr/lib/x86_64-linux-gnu/libatomic.so.1 > dist/given\n\
             chmod 755 dist/index.js\n\
             touch ../left-outside",
            "dist",
        ))
        .expect("built");
    let paths: Vec<&str> = made.iter().map(|(path, _)| path.as_str()).collect();
    assert_eq!(
        paths,
        [
            "assets",
            "assets/a.ts",
            "env",
            "given",
            "index.js",
            "runtime-link",
            "source-link"
        ]
    );
    let read = |path: &str| {
        let (_, entry) = made.iter().find(|(at, _)| at == path).expect("there");
        match &entry.content {
            Content::File(contents) => String::from_utf8_lossy(contents).into_owned(),
            other => panic!("{path}: {other:?}"),
        }
    };
    assert_eq!(read("index.js"), "bun build index.ts\n", "the runtime ran");
    assert_eq!(read("env"), "/root 1 /src");
    assert_eq!(
        read("given"),
        "the library\n",
        "what the runtime needs, by its link"
    );
    assert_eq!(read("assets/a.ts"), "export {}\n");
    // The runtime's links and the source's, each where it was.
    assert_eq!(read("runtime-link"), "bun\n");
    assert_eq!(read("source-link"), "lib\n");
    let (_, index) = made.iter().find(|(at, _)| at == "index.js").expect("there");
    assert_eq!(
        index.mode & 0o111,
        0o111,
        "what the build made executable says so"
    );
    // One file is handed back by its own name.
    let one = building
        .built(&request("mkdir out && echo hi > out/app.js", "out/app.js"))
        .expect("built");
    assert_eq!(
        one.iter()
            .map(|(path, _)| path.as_str())
            .collect::<Vec<_>>(),
        ["app.js"]
    );
    // A build that fails, and one that leaves nothing where it says.
    let failed = building
        .built(&request("exit 3", "dist"))
        .expect_err("failed");
    assert!(failed.starts_with("the build: "), "{failed}");
    let missing = building
        .built(&request("true", "dist"))
        .expect_err("nothing left");
    assert!(missing.contains("left no dist"), "{missing}");
    tested_after_the_build(&building, &pin);
    prepared_before_the_source(&building, &pin);
    linked_into_the_artifact(&building, &pin);
    runtimes_not_kept(&building);
}

/// A script standing for Bun, and a second name for it as Bun ships bunx,
/// kept in `cache` as a runtime fetched once is; and its pin.
fn bun_kept_in(cache: &atomos_engine::store::Cache) -> atomos_modulekit::material::Pinned {
    let digest = "a".repeat(64);
    cache
        .keep_runtime(
            "bun",
            &digest,
            &[
                ("bin".to_owned(), Entry::directory(0o755)),
                (
                    "bin/bun".to_owned(),
                    Entry::file(b"#!/bin/sh\necho bun $*\n".to_vec(), 0o755),
                ),
                (
                    "bin/bunx".to_owned(),
                    Entry {
                        content: Content::Symlink("bun".to_owned()),
                        ..Entry::file(Vec::new(), 0o777)
                    },
                ),
            ],
        )
        .expect("kept");
    atomos_modulekit::material::Pinned {
        version: "1.4.4".to_owned(),
        digest,
    }
}

/// A runtime atomos does not fetch is none; one that is not in the cache is
/// fetched, and offline is not there -- and with every runtime from the
/// cache or from nowhere, there is nothing the build could not keep.
fn runtimes_not_kept(building: &atomos_engine::builds::Building<'_>) {
    use atomos_modulekit::builds::Builds as _;
    use atomos_modulekit::material::Pinned;

    let elsewhere = Pinned {
        version: "1.4.5".to_owned(),
        digest: "b".repeat(64),
    };
    assert!(building.runtime("deno", &elsewhere).is_err());
    let unfetched = building.runtime("bun", &elsewhere).expect_err("offline");
    assert!(unfetched.contains("offline"), "{unfetched}");
    assert_eq!(building.unkept(), []);
}

/// An app's test, where the build is tested (Q-253): run after the build,
/// on what it left, without what it writes reaching the artifact; one that
/// fails is the build's failure, saying it was the test.
fn tested_after_the_build(
    building: &atomos_engine::builds::Building<'_>,
    pin: &atomos_modulekit::material::Pinned,
) {
    use atomos_modulekit::builds::{Builds as _, Request};

    let (source, given) = (app_source(), libatomic());
    let tested = |test: &'static str| {
        building.built(&Request {
            runtime: ("bun", pin),
            source: &source,
            command: "mkdir dist && echo built > dist/app.js",
            test: Some(test),
            artifact: "dist",
            given: &given,
            prepare: None,
        })
    };
    let passed =
        tested("grep -q built dist/app.js && echo tested > dist/app.js && touch dist/more")
            .expect("tested");
    assert_eq!(
        passed
            .iter()
            .map(|(path, _)| path.as_str())
            .collect::<Vec<_>>(),
        ["app.js"]
    );
    let Content::File(contents) = &passed[0].1.content else {
        panic!("a file");
    };
    assert_eq!(contents, b"built\n", "the artifact as the build left it");
    let failed = tested("echo two tests failed; exit 1").expect_err("failed");
    assert!(failed.starts_with("the test: "), "{failed}");
    assert!(failed.contains("two tests failed"), "{failed}");
}

/// What a module does to an environment before the source is in it (Q-212):
/// there for the build -- here a compiler of a script's -- and a preparation
/// that fails is the build's failure, saying it was the environment.
fn prepared_before_the_source(
    building: &atomos_engine::builds::Building<'_>,
    pin: &atomos_modulekit::material::Pinned,
) {
    use atomos_modulekit::builds::{Builds as _, Request};

    let (source, given) = (app_source(), libatomic());
    let request = |prepare: atomos_modulekit::builds::Prepare<'_>| {
        building.built(&Request {
            runtime: ("bun", pin),
            source: &source,
            command: "mkdir out && cc > out/compiled",
            test: None,
            artifact: "out",
            given: &given,
            prepare: Some(prepare),
        })
    };
    let compiler = |environment: &mut Rootfs| {
        let cc = Entry::file("#!/bin/sh\necho compiled\n", 0o755);
        let saw_the_source = environment.exists("/src");
        environment
            .put("/usr/bin/cc", cc)
            .map_err(|error| error.to_string())?;
        if saw_the_source {
            Err("the source was there before it".to_owned())
        } else {
            Ok(())
        }
    };
    let made = request(&compiler).expect("built with what was prepared");
    let Content::File(said) = &made[0].1.content else {
        panic!("a file");
    };
    assert_eq!(said, b"compiled\n");
    let refused = |_: &mut Rootfs| Err("no such package".to_owned());
    let failed = request(&refused).expect_err("not prepared");
    assert_eq!(failed, "the environment: no such package");
}

/// An artifact that is another name for a file -- cargo leaves its program
/// as a hard link to one under `deps/` -- is that file: by itself, or in a
/// folder, wherever the file it names is.
fn linked_into_the_artifact(
    building: &atomos_engine::builds::Building<'_>,
    pin: &atomos_modulekit::material::Pinned,
) {
    use atomos_modulekit::builds::{Builds as _, Request};

    let (source, given) = (app_source(), libatomic());
    let request = |artifact: &'static str| {
        building.built(&Request {
            runtime: ("bun", pin),
            source: &source,
            command: "mkdir -p deps out && echo program > deps/p && chmod 755 deps/p && ln deps/p \
                      out/p",
            test: None,
            artifact,
            given: &given,
            prepare: None,
        })
    };
    for artifact in ["out/p", "out"] {
        let made = request(artifact).expect("built");
        let (path, entry) = &made[0];
        assert_eq!(path, "p", "{artifact}");
        assert_eq!(
            entry.content,
            Content::File(b"program\n".to_vec()),
            "{artifact}"
        );
        assert_eq!(
            entry.mode & 0o111,
            0o111,
            "{artifact}: as executable as its file"
        );
    }
}

/// The source [`builds_an_app`] builds: a file, and a folder with one in it.
fn app_source() -> [(String, atomos_modulekit::sources::Source); 3] {
    use atomos_modulekit::sources::Source;
    [
        (
            "index.ts".to_owned(),
            Source::File {
                contents: b"console.log(1)\n".to_vec(),
                mode: 0o644,
            },
        ),
        ("lib".to_owned(), Source::Directory { mode: 0o755 }),
        (
            "lib/a.ts".to_owned(),
            Source::File {
                contents: b"export {}\n".to_vec(),
                mode: 0o644,
            },
        ),
    ]
}

/// What of the image a runtime needs, as a build is given it: a library
/// and its link -- and the folder they are in, which the environment has.
fn libatomic() -> [(String, Entry); 3] {
    [
        (
            "/usr/lib/x86_64-linux-gnu".to_owned(),
            Entry::directory(0o700),
        ),
        (
            "/usr/lib/x86_64-linux-gnu/libatomic.so.1.2.0".to_owned(),
            Entry::file("the library\n", 0o644),
        ),
        (
            "/usr/lib/x86_64-linux-gnu/libatomic.so.1".to_owned(),
            Entry {
                content: Content::Symlink("libatomic.so.1.2.0".to_owned()),
                ..Entry::file("", 0o777)
            },
        ),
    ]
}

/// A program that fails is a step that fails, and says which program -- and
/// what it said last, which is read rather than let through to the terminal.
fn refused(work: &Path) {
    let Err(error) = run(work, "echo checking; echo the disk is on fire >&2; exit 3") else {
        panic!("a program that fails should not produce an image");
    };
    let rendered = error.to_string();
    assert!(rendered.contains("busybox"), "{rendered}");
    // The status as the program ended, not the `3` the command itself holds.
    assert!(rendered.contains("exit status: 3"), "{rendered}");
    assert!(
        rendered.contains("the last the programs said:\n    checking\n    the disk is on fire"),
        "both its outputs, in the order it said them: {rendered}"
    );
    assert!(
        !rendered.contains("it said: "),
        "and nothing of the sandbox's, which would say the status again: {rendered}"
    );
}

/// A program that fails after it made files only the namespace's ids own
/// leaves nothing behind: the tree is emptied from inside, where those ids
/// exist, as it is when the program succeeds. A failed package step once left
/// one in every test's cache, which nothing outside could remove.
fn fails_and_leaves_nothing(work: &Path) {
    let failed = run(
        work,
        "mkdir -p /var/lib/theirs && echo x > /var/lib/theirs/file && \
         chown -R 42:42 /var/lib/theirs && exit 5",
    );
    assert!(failed.is_err(), "a program that fails is a step that fails");
    let left: Vec<String> = std::fs::read_dir(work)
        .expect("the sandbox's directory")
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name != "lock")
        .collect();
    assert!(left.is_empty(), "left behind: {left:?}");
}

/// Several programs in order, with the tree carried in and out once.
fn in_order(work: &Path) {
    let sandbox = Sandbox::with_helper(
        work,
        std::env::current_exe().expect("this binary"),
        SENTINEL,
    )
    .expect("a sandbox of its own");
    let step = |script: &str| {
        vec![
            "/usr/bin/busybox".to_owned(),
            "sh".to_owned(),
            "-c".to_owned(),
            script.to_owned(),
        ]
    };
    let environment: BTreeMap<String, String> =
        [("PATH".to_owned(), "/usr/bin:/bin".to_owned())].into();

    let produced = sandbox
        .ran(
            image(),
            &[step("echo one > /first"), step("cat /first > /second")],
            &environment,
        )
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(
        produced.read("/second").expect("what the second one wrote"),
        b"one\n",
        "the second program saw what the first one did"
    );

    // And the first failure is the answer: the rest do not run.
    // The second fails differently, so that had it run, the answer would
    // have been about it.
    let Err(error) = sandbox.ran(image(), &[step("exit 4"), step("exit 5")], &environment) else {
        panic!("a program that fails should stop the sequence");
    };
    let said = error.to_string();
    assert!(said.contains("exit status: 4"), "{said}");
    assert!(!said.contains('5'), "the second program ran: {said}");
}

/// An argument that is the separator would end its command early inside, and
/// the rest would run as a command of its own. Refused instead, naming the
/// program, before the tree is written out.
fn unsayable(work: &Path) {
    let mut commands = shell("echo first > /first");
    commands.push(vec![
        "/usr/bin/busybox".to_owned(),
        "echo".to_owned(),
        ";;".to_owned(),
    ]);
    let environment: BTreeMap<String, String> = BTreeMap::new();

    let Err(error) = sandbox_in(work).ran(image(), &commands, &environment) else {
        panic!("an argument that is the separator should be refused");
    };
    assert!(
        matches!(&error, sandbox::Error::Unsayable { program } if program == "/usr/bin/busybox"),
        "{error}"
    );
    assert!(error.to_string().contains("`;;`"), "{error}");
}

/// The programs run in a PID namespace of their own, under a `/proc` that is
/// theirs: no process of the build machine's -- the build among them -- is
/// there to be read, and no process's root leads anywhere but the tree. With
/// the machine's `/proc` bound in, `/proc/<the build>/root` was the machine's
/// whole filesystem.
fn processes_of_its_own(work: &Path) {
    // A file only the build machine has, at a path the tree does not.
    let marker = work.join("only-out-here");
    std::fs::write(&marker, b"the machine's").expect("a marker");
    let produced = run(
        work,
        &format!(
            "set -e
             ls /proc | grep -c '^[0-9]' > /processes
             for p in /proc/[0-9]*; do
               if test -e \"$p/root{}\"; then echo \"$p\"; fi
             done > /reached",
            marker.display()
        ),
    )
    .unwrap_or_else(|error| panic!("{error}"));

    let text = |path| String::from_utf8_lossy(produced.read(path).expect("written")).into_owned();
    let processes: u32 = text("/processes").trim().parse().expect("a count");
    assert!(
        processes < 8,
        "{processes} processes: the machine's are in sight"
    );
    assert_eq!(text("/reached"), "", "a process's root reached the machine");
}

/// `/dev` holds the ordinary devices and nothing that reaches the machine's
/// disks, terminals or shared memory -- the six consoles are names, so that
/// what a package writes about them is the same on every build machine;
/// `/sys` can be read and not written.
fn devices_of_its_own(work: &Path) {
    let produced = run(
        work,
        "set -e
         ls /dev > /devices
         test -f /dev/tty1 && ! test -c /dev/tty1
         grep ' /sys ' /proc/self/mounts > /sys-mount
         grep ' /dev' /proc/self/mountinfo > /dev-mounts
         if dd if=/dev/zero of=/dev/shm/big bs=1048576 count=65 2>/dev/null
         then echo unbounded > /shm; else echo bounded > /shm; fi
         rm -f /dev/shm/big
         if dd if=/dev/zero of=/dev/big bs=1048576 count=2 2>/dev/null
         then echo unbounded > /dev-bound; else echo bounded > /dev-bound; fi
         rm -f /dev/big",
    )
    .unwrap_or_else(|error| panic!("{error}"));
    // Neither is half the machine's memory (M15.11).
    let said = |path| String::from_utf8_lossy(produced.read(path).expect("written")).into_owned();
    assert_eq!(
        said("/shm").trim(),
        "bounded",
        "/dev/shm holds 64 MiB at most"
    );
    assert_eq!(
        said("/dev-bound").trim(),
        "bounded",
        "/dev holds a mebibyte at most"
    );

    let text = |path| String::from_utf8_lossy(produced.read(path).expect("written")).into_owned();
    let devices: Vec<String> = text("/devices").lines().map(str::to_owned).collect();
    assert_eq!(
        devices,
        [
            "fd", "full", "null", "ptmx", "pts", "random", "shm", "stderr", "stdin", "stdout",
            "tty", "tty1", "tty2", "tty3", "tty4", "tty5", "tty6", "urandom", "zero"
        ]
    );
    // Every mount at or below /dev is a file system of the sandbox's own or
    // one of the machine's devices, bound alone: nothing of the host's files
    // is writable from in there -- not even where an instrumented build's
    // record goes.
    for mount in text("/dev-mounts").lines() {
        let point = mount.split_whitespace().nth(4).unwrap_or_default();
        if point != "/dev" && !point.starts_with("/dev/") {
            continue;
        }
        let kind = mount
            .split_once(" - ")
            .and_then(|(_, after)| after.split_whitespace().next())
            .unwrap_or_default();
        assert!(
            matches!(kind, "tmpfs" | "devtmpfs" | "devpts"),
            "{point} is a {kind}: {mount}"
        );
        // A device is bound as its one node: the root of the host's devtmpfs
        // bound would be the whole of the host's /dev.
        let root = mount.split_whitespace().nth(3).unwrap_or_default();
        assert!(
            kind != "devtmpfs" || (root.len() > 1 && root[1..].find('/').is_none()),
            "{point} binds {root} of the host's /dev: {mount}"
        );
    }
    let sys = text("/sys-mount");
    assert!(
        sys.split_whitespace()
            .nth(3)
            .is_some_and(|options| options.split(',').any(|o| o == "ro")),
        "{sys}"
    );
}

/// §15.5: the programs have a network of their own with nothing in it -- not
/// the mirror, not the build machine. What they see of networks is the
/// loopback a new network namespace has, and nothing else: the build fetches
/// what they install from before they run.
fn reaches_no_network(work: &Path) {
    let produced = sandbox_in(work)
        .ran(image(), &shell("cat /proc/net/dev > /seen"), &path_only())
        .expect("it ran");
    let seen = String::from_utf8_lossy(produced.read("/seen").expect("written")).into_owned();
    // Two lines of headings, then one per interface: `lo: 0 0 …`.
    let interfaces: Vec<&str> = seen
        .lines()
        .skip(2)
        .filter_map(|line| line.split_once(':').map(|(name, _)| name.trim()))
        .collect();
    assert_eq!(interfaces, ["lo"], "{seen}");
}

/// What a program says on its standard output comes back as the answer --
/// each word as it was, a space and a quote in them -- and nothing of how it
/// was carried is left in the image.
fn answers(work: &Path) {
    let mut tree = image();
    let said = sandbox_in(work)
        .ask(
            &mut tree,
            &[
                SHELL.to_owned(),
                "echo".to_owned(),
                "two words".to_owned(),
                "it's \"quoted\" $HOME".to_owned(),
            ],
            &path_only(),
        )
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(
        String::from_utf8_lossy(&said),
        "two words it's \"quoted\" $HOME\n"
    );
    let left: Vec<&String> = tree
        .entries()
        .keys()
        .filter(|path| path.starts_with("var"))
        .collect();
    assert!(left.is_empty(), "{left:?}");
}

/// A build without the shared cache (`--fresh`) has a package directory of
/// its own for as long as it lasts: what one run left there, the next finds
/// -- the indexes and packages the build puts there before a run (§15.5) --
/// and none of it is in the image; it goes when the build does.
fn its_own_packages_last_the_build(work: &Path) {
    let sandbox = sandbox_in(work);
    let kept = atomos_modulekit::Sandbox::kept_packages(&sandbox).expect("a directory of its own");
    let first = sandbox
        .ran(
            image(),
            &shell("echo kept > /var/cache/apt/archives/one.deb"),
            &path_only(),
        )
        .expect("it ran");
    assert!(
        kept.join("archives/one.deb").exists(),
        "kept outside the tree"
    );
    let second = sandbox
        .ran(
            first,
            &shell("cat /var/cache/apt/archives/one.deb > /seen"),
            &path_only(),
        )
        .expect("it ran");
    assert_eq!(second.read("/seen"), Some(&b"kept\n"[..]));
    assert!(second.read("/var/cache/apt/archives/one.deb").is_none());
    drop(sandbox);
    assert!(!kept.exists(), "and gone with the build");
}

/// A tree whose `proc` is a link is refused before anything is mounted: from
/// out here, the mount would land wherever the link pointed.
fn a_link_where_a_mount_goes(work: &Path) {
    let mut tree = image();
    tree.link("/proc", "/etc").expect("linked");
    let sandbox = sandbox_in(work);
    let Err(error) = sandbox.ran(tree, &shell("true"), &BTreeMap::new()) else {
        panic!("a link where /proc is mounted should be refused");
    };
    // The inside says why on its standard error; the build that it stopped
    // before anything ran.
    assert!(
        error.to_string().contains("stopped before it ran"),
        "{error}"
    );
}

/// What a test wants of a run: the tree afterwards.
trait Ran {
    fn ran(
        &self,
        tree: Rootfs,
        commands: &[Vec<String>],
        environment: &BTreeMap<String, String>,
    ) -> Result<Rootfs, sandbox::Error>;
}

impl Ran for Sandbox {
    fn ran(
        &self,
        mut tree: Rootfs,
        commands: &[Vec<String>],
        environment: &BTreeMap<String, String>,
    ) -> Result<Rootfs, sandbox::Error> {
        self.run(&mut tree, commands, environment).map(|()| tree)
    }
}

/// A sandbox of its own in `work`, beside any others there.
fn sandbox_in(work: &Path) -> Sandbox {
    Sandbox::with_helper(
        work,
        std::env::current_exe().expect("this binary"),
        SENTINEL,
    )
    .expect("a sandbox of its own")
}

fn shell(script: &str) -> Vec<Vec<String>> {
    vec![vec![
        "/usr/bin/busybox".to_owned(),
        "sh".to_owned(),
        "-c".to_owned(),
        script.to_owned(),
    ]]
}

fn path_only() -> BTreeMap<String, String> {
    [("PATH".to_owned(), "/usr/bin:/bin".to_owned())].into()
}

/// Two builds in one directory, at once, each with a tree of its own (Q-077).
///
/// Before each build had its own, the second to start took the first's tree
/// away: both worked in the one directory, and each cleared it first.
fn side_by_side(work: &Path) {
    let run = |mine: &'static str, theirs: &'static str| {
        let sandbox = sandbox_in(work);
        // Long enough that the two overlap, whichever starts first.
        let script = format!("echo {mine} > /{mine} && sleep 1 && test ! -e /{theirs}");
        sandbox.ran(image(), &shell(&script), &path_only())
    };
    let (one, other) = std::thread::scope(|scope| {
        let one = scope.spawn(|| run("one", "other"));
        let other = scope.spawn(|| run("other", "one"));
        (one.join(), other.join())
    });
    let one = one
        .expect("a thread")
        .unwrap_or_else(|error| panic!("{error}"));
    let other = other
        .expect("a thread")
        .unwrap_or_else(|error| panic!("{error}"));
    assert!(
        one.exists("/one") && !one.exists("/other"),
        "each sees only its own work"
    );
    assert!(
        other.exists("/other") && !other.exists("/one"),
        "each sees only its own work"
    );
}

/// A build that was killed leaves a directory nobody holds; the next build
/// takes it away, including files only a namespace can remove, and leaves a
/// directory a live build holds where it is.
fn left_behind(work: &Path) {
    let live = sandbox_in(work);
    let live_directory = directories(work);
    assert_eq!(live_directory.len(), 1, "a sandbox makes one directory");

    // What a kill leaves: a directory with an unheld lock and a tree in it
    // that the person building cannot simply delete.
    let killed = work.join("killed-0");
    let stuck = killed.join("root").join("stuck");
    std::fs::create_dir_all(&stuck).expect("a directory");
    std::fs::write(stuck.join("file"), b"left").expect("a file");
    std::fs::write(killed.join("lock"), b"").expect("a lock nobody holds");
    set_mode(&stuck, 0o555);
    assert!(
        std::fs::remove_dir_all(&killed).is_err(),
        "the leftover must be one the build cannot just delete, or this proves less"
    );
    // And a file the layout before Q-077 left here.
    std::fs::write(work.join("manifest"), b"old").expect("a stray file");
    // And a directory whose lock cannot even be opened: whether a build holds
    // it is not known, and not knowing is no reason to delete it.
    let unknowable = work.join("unknowable-0");
    std::fs::create_dir_all(&unknowable).expect("a directory");
    std::fs::write(unknowable.join("lock"), b"").expect("a lock");
    set_mode(&unknowable.join("lock"), 0o000);

    let next = sandbox_in(work);
    assert!(!killed.exists(), "the killed build's directory is gone");
    assert!(!work.join("manifest").exists(), "and so is the stray file");
    assert!(
        live_directory.iter().all(|path| path.exists()),
        "the live build's directory is untouched"
    );
    assert!(
        unknowable.join("lock").exists(),
        "a directory whose lock could not be asked about is left alone"
    );
    set_mode(&unknowable.join("lock"), 0o600);
    std::fs::remove_dir_all(&unknowable).expect("removed by the test that made it");

    drop(live);
    drop(next);
    assert!(
        directories(work).is_empty(),
        "a sandbox takes its directory with it when it goes"
    );
}

/// Two builds sharing a package cache: their programs run one after the
/// other, and each build's tree still goes in and out on its own (Q-077).
fn one_at_a_time(work: &Path) {
    let packages = work.join("packages");
    std::fs::create_dir_all(&packages).expect("a package cache");
    let beside = work.join("sandboxes");
    // Each marks the shared cache as busy for a second, and fails if it
    // finds the other's mark.
    let script = "cd /var/cache/apt/archives && test ! -e busy && touch busy \
                  && sleep 1 && rm busy";
    let run = || {
        sandbox_in(&beside)
            .with_packages(&packages)
            .ran(image(), &shell(script), &path_only())
    };
    let (one, other) = std::thread::scope(|scope| {
        let one = scope.spawn(run);
        let other = scope.spawn(run);
        (one.join(), other.join())
    });
    one.expect("a thread")
        .unwrap_or_else(|error| panic!("{error}"));
    other
        .expect("a thread")
        .unwrap_or_else(|error| panic!("{error}"));
}

/// A build whose programs wait for another's to finish with the package cache
/// says so as what its step is doing -- the line a person watching sees under
/// the step -- rather than standing silent for as long as the other build
/// takes. Not as a warning: nothing is wrong (decision 0042).
fn waits_and_says_so(work: &Path) {
    let packages = work.join("packages");
    std::fs::create_dir_all(&packages).expect("a package cache");
    let beside = work.join("sandboxes");
    let run = |script: &str| {
        sandbox_in(&beside)
            .with_packages(&packages)
            .ran(image(), &shell(script), &path_only())
            .unwrap_or_else(|error| panic!("{error}"))
    };
    let started = packages.join("archives/started");
    std::thread::scope(|scope| {
        let first = scope.spawn(|| run("touch /var/cache/apt/archives/started && sleep 2"));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while !started.exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "the first build never started"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        run("true");
        first.join().expect("a thread");
    });
    let heard = HEARD.lock().expect("what was heard").clone();
    assert!(
        heard
            .iter()
            .any(|(level, line)| *level == tracing::Level::INFO
                && line.contains("another build is using the shared package cache")),
        "{heard:?}"
    );
}

/// Every line logged at `info` or louder, with its level, in the order it
/// was.
static HEARD: Mutex<Vec<(tracing::Level, String)>> = Mutex::new(Vec::new());

/// A listener for the log that keeps what it says at `info` and louder.
struct Heard;

impl tracing::Subscriber for Heard {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        *metadata.level() <= tracing::Level::INFO
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        use std::fmt::Write as _;
        let mut message = String::new();
        event.record(
            &mut |field: &tracing::field::Field, value: &dyn std::fmt::Debug| {
                if field.name() == "message" {
                    let _ = write!(message, "{value:?}");
                }
            },
        );
        HEARD
            .lock()
            .expect("what was heard")
            .push((*event.metadata().level(), message));
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

/// Q-103: what apt downloads goes where the cache would be, cached or not, and
/// the mount points the sandbox had to make for it go too -- so the image is
/// the same either way, and has none of it.
fn downloads_nowhere(work: &Path) {
    let packages = work.join("packages");
    let script = "echo deb > /var/cache/apt/archives/one.deb \
                  && mkdir /var/cache/apt/archives/partial /var/lib/apt/lists/partial \
                  && echo index > /var/lib/apt/lists/an_index";
    let cached = sandbox_in(&work.join("cached"))
        .with_packages(&packages)
        .ran(image(), &shell(script), &path_only())
        .unwrap_or_else(|error| panic!("{error}"));
    let fresh = sandbox_in(&work.join("fresh"))
        .ran(image(), &shell(script), &path_only())
        .unwrap_or_else(|error| panic!("{error}"));

    for tree in [&cached, &fresh] {
        let apt: Vec<&String> = tree
            .entries()
            .keys()
            .filter(|path| *path == "var" || path.starts_with("var/"))
            .collect();
        assert!(apt.is_empty(), "the image had no /var, and has {apt:?}");
    }
    assert_eq!(
        cached.entries().keys().collect::<Vec<_>>(),
        fresh.entries().keys().collect::<Vec<_>>(),
        "the same tree whether a cache was used"
    );
    assert!(
        packages.join("archives/one.deb").exists(),
        "the cached download is kept in the cache"
    );
}

fn directories(work: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(work)
        .expect("readable")
        .flatten()
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
        .map(|entry| entry.path())
        .collect()
}

fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("a mode");
}

/// A program the image does not have: the step says it could not be started,
/// not that the sandbox stopped before it tried.
fn not_there(work: &Path) {
    let Err(error) = sandbox_in(work).ran(
        image(),
        &[vec!["/usr/bin/not-in-this-image".to_owned()]],
        &path_only(),
    ) else {
        panic!("a program that is not there cannot have run");
    };
    let said = atomos_modulekit::said(&error);
    assert!(said.contains("/usr/bin/not-in-this-image"), "{said}");
    assert!(said.contains("could not be started"), "{said}");
    assert!(!said.contains("stopped before"), "{said}");
}

/// This machine runs the sandbox (the harness skips otherwise), so it says it
/// is ready -- and the sandbox a build has when it has none says it is not.
fn ready(work: &Path) {
    use atomos_modulekit::Sandbox as _;
    sandbox_in(work)
        .ready()
        .unwrap_or_else(|refusal| panic!("{refusal}"));
    let refusal = atomos_modulekit::sandbox::Refusing
        .ready()
        .expect_err("no sandbox is not ready");
    assert!(refusal.0.contains("installs packages"), "{refusal}");
}

/// Everything a program sees of the tree but `/proc`, `/sys` and `/dev`, in
/// path order -- each path's kind, mode and owner, a file's names and
/// contents, a link's target -- written to `/seen`, which it leaves out.
const LISTING: &str = "set -e
    cd /
    find . -xdev | grep -v -E '^\\./(proc|sys|dev|seen)(/|$)|^\\.$' | sort | while read -r p; do
      stat -c '%n %F %a %u %g' \"$p\"
      if [ -L \"$p\" ]; then readlink \"$p\"
      elif [ -f \"$p\" ]; then stat -c '%h' \"$p\"; md5sum < \"$p\"; fi
    done > /seen";

/// The tree kept from one run to the next is the image at every run (Q-117):
/// after programs changed it in every way a filesystem can be changed, and a
/// module changed it between two runs, what the next run's programs see is
/// what a sandbox that writes the image out whole shows them.
fn kept_is_the_image(work: &Path) {
    let sandbox = sandbox_in(&work.join("kept"));
    let mut tree = image();
    let a_name_of = |file: &str| Entry {
        content: Content::HardLink(file.to_owned()),
        ..Entry::file("", 0o644)
    };
    tree.put("/usr/lib/one", Entry::file("old\n", 0o644))
        .expect("written");
    tree.put("/usr/lib/two", a_name_of("usr/lib/one"))
        .expect("linked");
    for (path, contents) in [
        ("/srv/old/deep/file", "deep"),
        ("/srv/moved/x", "x"),
        ("/srv/replaced/inner", "inner"),
    ] {
        tree.write(path, contents.as_bytes(), 0o644)
            .expect("written");
    }

    sandbox
        .run(
            &mut tree,
            &shell(
                "set -e
                 echo new >> /usr/lib/one
                 rm /etc/hostname
                 rm -rf /srv/old && mkdir /srv/old && echo fresh > /srv/old/only
                 mv /srv/moved /srv/elsewhere
                 rm -rf /srv/replaced && echo now a file > /srv/replaced
                 chmod 0600 /etc/owned-by-somebody
                 chown 42:42 /usr/bin/labelled
                 mkdir -p /var/lib/made && ln /usr/bin/elevates /var/lib/made/again
                 ln -s ../../../usr/bin/busybox /var/lib/made/link",
            ),
            &path_only(),
        )
        .unwrap_or_else(|error| panic!("{error}"));

    // As the overlay showed the programs.
    assert_eq!(tree.read("/usr/lib/one").expect("a file"), b"old\nnew\n");
    assert_eq!(
        tree.read("/usr/lib/two").expect("a file of its own now"),
        b"old\n",
        "the name nobody wrote through keeps what the file held"
    );
    assert!(!tree.exists("/etc/hostname"));
    assert!(
        !tree.exists("/srv/old/deep"),
        "the directory made again is new"
    );
    assert_eq!(tree.read("/srv/old/only").expect("a file"), b"fresh\n");
    assert!(tree.exists("/srv/elsewhere/x") && !tree.exists("/srv/moved"));
    assert_eq!(tree.read("/srv/replaced").expect("a file"), b"now a file\n");
    assert!(!tree.exists("/srv/replaced/inner"));
    let somebody = tree.entry("/etc/owned-by-somebody").expect("there");
    assert_eq!(
        (somebody.mode, somebody.owner),
        (0o600, Owner::user(42, 42))
    );
    let labelled = tree.entry("/usr/bin/labelled").expect("there");
    assert_eq!(labelled.owner, Owner::user(42, 42));
    assert_eq!(labelled.xattrs["user.atomos"], [1, 2, 3]);
    assert_eq!(tree.entry("/usr/bin/elevates").expect("there").mode, 0o4755);
    assert_eq!(
        tree.entry("/var/lib/made/again").expect("there").content,
        Content::HardLink("usr/bin/elevates".to_owned())
    );

    // Between the two runs, as modules do.
    tree.write("/etc/motd", b"from a module\n", 0o644)
        .expect("written");
    tree.remove("/srv/elsewhere").expect("removed");
    tree.put(
        "/etc/owned-by-somebody",
        Entry::file("rewritten\n", 0o640).owned_by(Owner::user(42, 42)),
    )
    .expect("written");
    tree.put("/usr/lib/three", a_name_of("usr/lib/one"))
        .expect("linked");

    sandbox
        .run(&mut tree, &shell(LISTING), &path_only())
        .unwrap_or_else(|error| panic!("{error}"));
    let kept = tree.read("/seen").expect("a listing").to_vec();

    let mut whole = Rootfs::seeded(tree.entries().clone()).expect("the same image");
    sandbox_in(&work.join("whole"))
        .run(&mut whole, &shell(LISTING), &path_only())
        .unwrap_or_else(|error| panic!("{error}"));
    let seen = String::from_utf8_lossy(&kept);
    assert_eq!(
        seen,
        String::from_utf8_lossy(whole.read("/seen").expect("a listing")),
        "what the kept tree showed, against the image written out whole"
    );
    assert!(seen.contains("./etc/motd regular file"), "{seen}");
    assert!(!seen.contains("./srv/elsewhere"), "{seen}");

    // And the kept tree goes with the sandbox, owners that only exist in a
    // namespace and all.
    drop(sandbox);
    assert_eq!(directories(&work.join("kept")), Vec::<PathBuf>::new());
}

/// What comes back is what the programs changed, not the tree: a file they
/// appended to is the step's one change, though the overlay copied the
/// directory above it up too, and a run that changes nothing changes nothing.
fn only_what_changed(work: &Path) {
    let sandbox = sandbox_in(work);
    let mut tree = image();
    tree.take_changes();
    // The first run makes somewhere to mount /proc, /sys and /dev in an image
    // that has none, as a root filesystem needs; then it has.
    sandbox
        .run(&mut tree, &shell("true"), &path_only())
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(
        tree.take_changes().into_iter().collect::<Vec<_>>(),
        ["dev", "proc", "sys"]
    );
    sandbox
        .run(
            &mut tree,
            &shell("echo more >> /etc/hostname && cat /usr/bin/busybox > /dev/null"),
            &path_only(),
        )
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(
        tree.take_changes().into_iter().collect::<Vec<_>>(),
        ["etc/hostname"]
    );
    sandbox
        .run(
            &mut tree,
            &shell("cat /etc/hostname > /dev/null"),
            &path_only(),
        )
        .unwrap_or_else(|error| panic!("{error}"));
    assert!(tree.take_changes().is_empty());
}

/// A run that fails leaves the image as it was, and the run after it starts
/// from the image -- not from what the failed one left on disk, nor from the
/// owners it gave links. And a link the image already had, given away, is a
/// change like any other.
fn a_failed_run_changes_nothing(work: &Path) {
    let sandbox = sandbox_in(work);
    let mut tree = image();
    sandbox
        .run(
            &mut tree,
            &shell("echo one > /first && ln -s x /given && ln -s y /kept"),
            &path_only(),
        )
        .unwrap_or_else(|error| panic!("{error}"));
    tree.take_changes();

    sandbox
        .run(&mut tree, &shell("chown -h 42:43 /given"), &path_only())
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(
        tree.entry("/given").map(|entry| entry.owner),
        Some(Owner::user(42, 43)),
        "a link of the image given away"
    );
    tree.take_changes();

    let failed = sandbox.run(
        &mut tree,
        &shell(
            "echo two > /second && rm /first && chown -h 0:0 /given \\
             && chown -h 42:43 /kept && exit 3",
        ),
        &path_only(),
    );
    assert!(failed.is_err());
    assert!(tree.changes().is_empty(), "{:?}", tree.changes());
    assert!(tree.exists("/first"));

    sandbox
        .run(
            &mut tree,
            &shell(
                "test -e /first && test ! -e /second && echo three > /third \\
                 && test \"$(stat -c %u:%g /given)\" = 42:43 \\
                 && test \"$(stat -c %u:%g /kept)\" = 0:0",
            ),
            &path_only(),
        )
        .unwrap_or_else(|error| panic!("{error}"));
    assert!(tree.exists("/third"));
}

/// A directory beside the sandbox's, with a file in it that has to be there
/// afterwards, as it was: what a link out of the tree would reach.
fn outside(work: &Path) -> PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
    let outside = work.join("outside");
    std::fs::create_dir_all(&outside).expect("a directory outside");
    let precious = outside.join("precious");
    std::fs::write(&precious, b"stays").expect("a file outside");
    std::fs::set_permissions(&precious, std::fs::Permissions::from_mode(0o4755))
        .expect("setuid, which a chown would take away");
    outside
}

fn untouched(outside: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    let precious = outside.join("precious");
    assert_eq!(
        std::fs::read(&precious).expect("still there"),
        b"stays",
        "the file outside is gone"
    );
    assert_eq!(
        std::fs::metadata(&precious)
            .expect("still there")
            .permissions()
            .mode()
            & 0o7777,
        0o4755,
        "the file outside was given away"
    );
}

/// The process that reads back and folds in does not stand in the tree, so an
/// absolute link there would be the build machine's path. A program replacing
/// such a link with a directory, and a module doing the same between two runs,
/// reach nothing outside the tree.
fn no_link_leads_out(work: &Path) {
    let outside = outside(work);
    let sandbox = sandbox_in(&work.join("sandboxes"));
    let mut tree = image();
    tree.link("/var-run", outside.to_str().expect("text"))
        .expect("linked");
    tree.link("/elsewhere", outside.to_str().expect("text"))
        .expect("linked");
    sandbox
        .run(
            &mut tree,
            &shell("rm /var-run && mkdir /var-run && touch /var-run/new"),
            &path_only(),
        )
        .unwrap_or_else(|error| panic!("{error}"));
    untouched(&outside);
    assert!(tree.exists("/var-run/new"));

    // Between two runs, as a module would: the link a directory, a file in it
    // written and taken away again.
    tree.remove("/elsewhere").expect("removed");
    tree.directory("/elsewhere", 0o755, Owner::ROOT)
        .expect("made");
    tree.write("/elsewhere/precious", b"brief", 0o644)
        .expect("written");
    tree.remove("/elsewhere/precious").expect("removed");
    sandbox
        .run(&mut tree, &shell("test -d /elsewhere"), &path_only())
        .unwrap_or_else(|error| panic!("{error}"));
    untouched(&outside);
}

/// A program can take the package cache's bind away and leave a link in its
/// place; the cache is handed back where it is, and the link leads nowhere.
fn the_cache_is_handed_back_where_it_is(work: &Path) {
    let outside = outside(work);
    let packages = work.join("packages");
    let script = format!(
        "umount /var/cache/apt/archives; rm -rf /var/cache/apt/archives && \
         ln -s {} /var/cache/apt/archives",
        outside.display()
    );
    let ran = sandbox_in(&work.join("sandboxes"))
        .with_packages(&packages)
        .ran(image(), &shell(&script), &path_only());
    untouched(&outside);
    // Refused or not, the link reached nothing: what it says is the sandbox's.
    drop(ran);
}

/// `/sys` is read-only all the way down -- the cgroups the build runs in
/// among them -- and the programs have no terminal to reach a person through.
fn nothing_to_write_to_outside(work: &Path) {
    let produced = run(
        work,
        "set -e
         grep ' /sys' /proc/self/mounts | grep -v ' ro[, ]' > /writable || true
         if (echo x > /dev/tty) 2>/dev/null; then echo reached > /terminal; fi",
    )
    .unwrap_or_else(|error| panic!("{error}"));
    let writable = String::from_utf8_lossy(produced.read("/writable").expect("written"));
    assert_eq!(writable, "", "writable under /sys");
    assert!(!produced.exists("/terminal"), "a terminal was reached");
}

/// A maintainer script that hangs, run past its stage's limit: the watchdog
/// ends it, names the package and the script, and the sandbox runs the next
/// program as if the run had failed any other way (decision 0051).
fn ended_past_its_limit(work: &Path) {
    use atomos_engine::progress::Silent;
    use atomos_engine::watchdog::{self, Bound, Running};

    let sandbox = Sandbox::with_helper(
        work,
        std::env::current_exe().expect("this binary"),
        SENTINEL,
    )
    .expect("a sandbox of its own");
    let environment: BTreeMap<String, String> =
        [("PATH".to_owned(), "/usr/bin:/bin".to_owned())].into();
    let shell = |script: &str| {
        vec![vec![
            "/usr/bin/busybox".to_owned(),
            "sh".to_owned(),
            "-c".to_owned(),
            script.to_owned(),
        ]]
    };
    let hangs = shell(
        "mkdir -p /var/lib/dpkg/info
         printf '#!/bin/sh\\nbusybox sleep 600\\n' > /var/lib/dpkg/info/demo.postinst
         chmod 755 /var/lib/dpkg/info/demo.postinst
         /var/lib/dpkg/info/demo.postinst configure",
    );
    let mut image = image();
    let bounds = [Bound {
        what: "step \"Install demo\" (module demo)".to_owned(),
        limit: atomos_modulekit::Limit::seconds(3),
    }];
    let started = std::time::Instant::now();
    let (ran, overran) = watchdog::within(&bounds, (&Silent, &sandbox), None, |progress| {
        progress.began(0);
        sandbox.run(&mut image, &hangs, &environment)
    });
    let took = started.elapsed();
    assert!(ran.is_err(), "a run whose programs were killed fails");
    assert!(
        took < std::time::Duration::from_secs(60),
        "ended in {took:?}"
    );
    let overran = overran.expect("past its limit");
    assert_eq!(
        overran.running,
        Running::Script {
            package: "demo".to_owned(),
            script: "postinst".to_owned(),
            path: "/var/lib/dpkg/info/demo.postinst".to_owned(),
        },
        "{overran}"
    );
    assert!(
        !image.exists("/var/lib/dpkg/info/demo.postinst"),
        "a run that was ended changes nothing"
    );
    sandbox
        .run(&mut image, &shell("touch /after"), &environment)
        .unwrap_or_else(|error| panic!("the next run: {error}"));
    assert!(image.exists("/after"), "the next run runs");
}
