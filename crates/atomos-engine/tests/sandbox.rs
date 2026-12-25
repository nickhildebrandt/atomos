// SPDX-License-Identifier: Apache-2.0

//! Running somebody else's program against the image, and getting the image
//! back.
//!
//! This test binary is **both halves**: run with the sentinel it becomes the
//! inside of a sandbox, and run without it, it is the test. That is what the
//! shipped binary does too — only our own code runs between `unshare` and
//! `chroot` — and it is why this file has a `main` of its own rather than the
//! usual harness.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Mutex;

use atomos_engine::sandbox::{self, Sandbox};
use atomos_modulekit::facility::{Declared, Recipe, Source};
use atomos_modulekit::room::Room;
use atomos_modulekit::rootfs::{Entry, Owner, Rootfs};
use atomos_modulekit::sandbox::Cache;
use atomos_syscall_process::replacement::{Existing, Name, moved};

use kept::{outside, untouched};

/// A recipe's sandbox, the one-id shape of roadmap M24.6: its own
/// boundaries, beside the breakers both sandboxes run here.
#[path = "sandbox/recipe.rs"]
mod recipe;

/// A recipe's plan carried out: the one executor (roadmap M24.4).
#[path = "sandbox/realise.rs"]
mod realise;

/// The warden's own refusals: what it cannot take away, and a build that
/// could not give it its ids.
#[path = "sandbox/warden.rs"]
mod warden;

/// A module's step: the build facility's doors over the sandbox, under its
/// grant.
#[path = "sandbox/module.rs"]
mod module;

/// The tree kept from run to run: the image at every run, and nothing of
/// it leading out.
#[path = "sandbox/kept.rs"]
mod kept;

/// What a run's programs may write, held to their room (Q-308).
#[path = "sandbox/rooms.rs"]
mod rooms;

/// The probe of the host's sandbox, its steps each refused in turn.
#[path = "sandbox/probes.rs"]
mod probes;

/// What this binary answers to when it is the inside rather than the test.
const SENTINEL: &str = "__sandbox";

/// The same, for the inside whose outermost part puts another program in
/// place of the file it was started from before it starts the next part:
/// what an upgrade of atomos does to a build that runs.
const REPLACED: &str = "__sandbox_replaced";

/// What this binary answers to when it is a build, given its directory:
/// the file it was started from replaced, as an upgrade replaces it, and a
/// sandbox then made as the shipped program makes one ([`Sandbox::new`]).
const BUILD_REPLACED: &str = "__build_replaced";

/// What this binary answers to when it is a build that is killed, given the
/// directory of its sandboxes: [`killed_build`].
const KILLED: &str = "__build_killed";

/// What this binary answers to when it watches such a build to the end of
/// everything it started, given the same: [`witness`].
const WITNESS: &str = "__witness";

/// What this binary answers to when it probes a sandbox from a user
/// namespace of its own that maps only its user, given the directory of
/// its sandboxes: [`probes::unmapped_probe`].
const UNMAPPED: &str = "__probe_unmapped";

/// After [`UNMAPPED`]'s directory: the namespace's limit of user namespaces
/// set to none before the probe.
const LIMITED: &str = "limited";

/// What a program of systemd-networkd's package leaves in an image, made
/// as the package makes it: a directory of its account's, which the tree
/// kept from run to run keeps as an id of the range (QA, 2026-12-22, uid
/// 100997 under `root/base/run/systemd/netif`).
const OWNED_BY_THE_RANGE: &str = "busybox mkdir -p /run/systemd/netif/links \
     && echo up > /run/systemd/netif/state \
     && busybox chown -R 997:997 /run/systemd/netif \
     && busybox chmod 0755 /run/systemd/netif";

/// What the program put in place of this one says, as a file.
const ANOTHER_PROGRAM: &str = "#!/bin/sh\nexit 97\n";

/// A static shell to run inside the image. Every test here needs *something*
/// from the image to execute, and a static binary is the only kind that works
/// in a tree with nothing else in it.
const SHELL: &str = "/usr/bin/busybox";

/// How much a test's programs may write (Q-308): more than any of them
/// writes but the tests of the room itself, which give their own.
const ROOM: Room = Room::mebibytes(64, 4096);

/// A test, given the directory it may work in.
type Test = fn(&Path);

/// Every test, by what it shows.
const TESTS: &[(&str, Test)] = &[
    (
        "credentials a program sets are the ones it and its children read back",
        credentials_read_back,
    ),
    ("what goes in is what the program sees", goes_in),
    (
        "the cache builders see the tree at the times it ships with, and no other grant does",
        at_the_times_it_ships_with,
    ),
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
        "what a maintainer script gives an account it made is the account's, in the image \
         and on the build machine",
        an_account_a_script_made,
    ),
    (
        "an owner past the range of subordinate ids is refused, the programs' and a module's",
        past_the_range,
    ),
    (
        "where no_new_privs is set, a run is refused before anything is written, saying why",
        under_no_new_privs,
    ),
    (
        "who a process is when its parent becomes somebody else, and what it may do",
        before_and_after,
    ),
    (
        "a program in a root of its own gives owners there",
        a_root_of_its_own,
    ),
    (
        "what the programs make has Debian's modes, whatever the builder's umask",
        whatever_the_umask,
    ),
    (
        "what a namespace's root could reach of the kernel is withheld, processes are not, \
         in either sandbox",
        no_further_reach,
    ),
    ("the machine it ran on does not", not_the_machine),
    (
        "nor does its name, in either sandbox",
        not_the_machine_s_name,
    ),
    (
        "the programs reach no network, in either sandbox: the build fetches for them",
        reaches_no_network,
    ),
    (
        "a recipe builds under no_new_privs, in a namespace that maps the builder alone",
        recipe::a_recipe_under_no_new_privs,
    ),
    (
        "a recipe's program that gives a file to another id is refused by the kernel",
        recipe::a_recipe_gives_nothing_away,
    ),
    (
        "a recipe's root is read-only to its programs, and every mount in it nosuid and nodev",
        recipe::a_recipe_s_root_is_read_only,
    ),
    (
        "only a recipe's output directory comes back, every path root's, and nothing is left",
        recipe::only_the_output_comes_back,
    ),
    (
        "owners and modes come from the recipe's declarations, and no file comes back set-ID",
        recipe::owners_and_modes_are_declared,
    ),
    (
        "what a recipe's program closed to its owner is read back and taken away all the same",
        recipe::closed_to_its_owner,
    ),
    (
        "a recipe's root with a link where the sandbox mounts, two sources of one name, or a \
         pipe left in its output, is refused, and nothing of it is left",
        recipe::a_recipe_refuses_what_it_cannot_lay_or_carry,
    ),
    (
        "a recipe's output is read as it is: a link in it is never followed, and nothing in \
         it is another name of a file outside it",
        recipe::the_output_leads_nowhere,
    ),
    (
        "a recipe's plan is carried out in its sandbox, and its destination and carried \
         places come back",
        realise::a_plan_is_carried_out,
    ),
    (
        "the first step of a plan that fails ends it, and a link input's programs do not run",
        realise::a_failed_step_ends_the_plan,
    ),
    (
        "a plan handed two releases of one name is refused before anything runs",
        realise::two_releases_of_one_name_are_refused,
    ),
    (
        "a recipe of the closed list builds by its own commands, its output back and a failing \
         program refused by name",
        recipe::a_shipped_recipe_builds_by_its_own_commands,
    ),
    (
        "the programs' network is a loopback that is up",
        a_loopback_that_is_up,
    ),
    (
        "every program runs confined, its limits laid and its environment fixed",
        confined_limited_and_fixed,
    ),
    (
        "a call that reaches past the sandbox is answered as one the kernel does not have",
        answered_unsupported,
    ),
    ("no device is made in the tree", no_device_made),
    (
        "what a program leaves running ends with it and is said",
        left_running_ends_with_it,
    ),
    ("a program asked a question answers it", answers),
    (
        "what a build hands its programs lasts from run to run and goes with it, and its pool \
         stays",
        its_own_packages_last_the_build,
    ),
    (
        "what the build hands over from the pool is what the programs find, and the pool stays",
        handed_over_from_the_pool,
    ),
    (
        "what is left that an image cannot carry is refused after the programs ran",
        left_a_pipe,
    ),
    (
        "a program that fails is a step that fails",
        says_what_failed,
    ),
    (
        "a program that fails leaves no tree nobody could remove",
        fails_and_leaves_nothing,
    ),
    ("several programs run in order", in_order),
    (
        "a program replaced on disk while it runs the sandbox runs it to its end",
        replaced_while_it_runs,
    ),
    (
        "a build whose program was replaced before it made its sandbox runs it to its end",
        replaced_before_the_sandbox,
    ),
    (
        "what only root can set survives the round trip",
        what_only_root_can_set,
    ),
    (
        "a program that is not there is said to be not there",
        not_there,
    ),
    ("a machine that can run it says it is ready", ready),
    (
        "the probe reaches every step of a run and leaves nothing behind",
        probes::probed,
    ),
    (
        "every run measures the change times first, and one that cannot is refused there",
        probes::timestamps_every_run,
    ),
    (
        "the probe in a namespace that maps only its user names the mapping refused",
        probes::probed_unmapped,
    ),
    ("two builds at once keep their trees apart", side_by_side),
    (
        "what a killed build left is cleared, and a live one is not",
        left_behind,
    ),
    (
        "what a killed package run left stays under no_new_privs, said as a warning, the \
         recipe built all the same, and goes with the next sandbox that can map its ids",
        recipe::left_behind_under_no_new_privs,
    ),
    (
        "two builds sharing a package cache are each handed packages of their own, at once",
        each_its_own,
    ),
    (
        "what the programs leave with the packages is nowhere in the image, with a cache or \
         without",
        downloads_nowhere,
    ),
    (
        "a command reaches the programs on no command line of the sandbox's own, any word \
         carried",
        on_no_command_line,
    ),
    (
        "where every part of the sandbox carries a word of the command, each is found \
         carrying it",
        a_command_line_that_carries_is_found,
    ),
    (
        "a sandbox that ends before it has a namespace is heard of as it ends, saying how",
        stopped_before_its_namespace,
    ),
    (
        "the programs see their own processes and nothing of the machine's, in either sandbox",
        processes_of_its_own,
    ),
    (
        "a few devices, and an empty /sys of its own only to read, with nothing of the machine's \
         in it, in either sandbox",
        devices_of_its_own,
    ),
    (
        "a mount point that is a link in the image is refused",
        a_link_where_a_mount_goes,
    ),
    (
        "the tree kept from run to run is the image at every run",
        kept::kept_is_the_image,
    ),
    (
        "what comes back is what changed and nothing else",
        kept::only_what_changed,
    ),
    (
        "a run that fails changes nothing, and the next starts from the image",
        kept::a_failed_run_changes_nothing,
    ),
    (
        "a link in the tree never leads what the sandbox does out of it",
        kept::no_link_leads_out,
    ),
    (
        "a link left where the package cache was leads nothing out",
        kept::the_cache_is_handed_back_where_it_is,
    ),
    (
        "everything under /sys is read-only, and no terminal is the programs', in either sandbox",
        nothing_to_write_to_outside,
    ),
    (
        "a program past its stage's limit is ended, and named by package and script, or by its \
         command line in a recipe's sandbox",
        ended_past_its_limit,
    ),
    (
        "a module's step runs and builds in the same sandbox, under the grant the log names, and \
         hears its refusal as a module's",
        module::as_a_module_runs_it,
    ),
    (
        "a recipe a module builds goes through the facility's door into the sandbox behind the \
         trait, handed everything it was given, and said under its grant",
        module::a_recipe_is_built_behind_the_trait,
    ),
    (
        "a tree of the range's ids an earlier run left is taken away whole, and nothing a link \
         in it leads to",
        taken_away_whoever_owns_it,
    ),
    (
        "a build killed while its programs run leaves neither its tree nor a process behind",
        killed_leaves_nothing,
    ),
    (
        "a sandbox whose warden was killed leaves its directory, and the next build clears it",
        its_warden_killed,
    ),
    (
        "what even the sandbox's namespace cannot take away is refused saying why; under \
         no_new_privs the builder's own tree goes, and the range's is refused saying why",
        warden::not_taken_away,
    ),
    (
        "a warden its build could not give its ids takes nothing away, and says why",
        warden::not_given_its_ids,
    ),
    (
        "a run's first process whose starter was killed before it could end with it runs \
         nothing",
        a_first_process_left_runs_nothing,
    ),
    (
        "a run's programs write every byte of their room, and a run past its bound fails saying \
         so and changes nothing",
        rooms::held_to_its_bytes,
    ),
    (
        "a run's programs make every file of their room, and a run past its bound fails saying \
         so",
        rooms::held_to_its_files,
    ),
    (
        "a grant no step lent a room runs nothing, and a room past what the machine has free \
         neither",
        rooms::nothing_runs_without_a_room,
    ),
];

#[expect(
    clippy::print_stderr,
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().collect();
    if arguments.get(1).map(String::as_str) == Some(SENTINEL) {
        return common::sandbox_inside(&arguments);
    }
    if arguments.get(1).map(String::as_str) == Some(BUILD_REPLACED) {
        return built_replaced(Path::new(&arguments[2]));
    }
    if arguments.get(1).map(String::as_str) == Some(KILLED) {
        return killed_build(Path::new(&arguments[2]));
    }
    if arguments.get(1).map(String::as_str) == Some(WITNESS) {
        return witness(Path::new(&arguments[2]));
    }
    if arguments.get(1).map(String::as_str) == Some(UNMAPPED) {
        return probes::unmapped_probe(
            Path::new(&arguments[2]),
            arguments.get(3).map(String::as_str) == Some(LIMITED),
        );
    }
    if arguments.get(1).map(String::as_str) == Some(REPLACED) {
        // The outermost part alone, which has the work directory and no mark
        // after the sentinel: the parts it starts must still be this program.
        if arguments.len() == 3 {
            replace_this_program();
        }
        return common::sandbox_inside(&arguments);
    }

    // Without its shell the sandbox has nothing to run, and the tests could
    // prove nothing: a failure, never a skip -- ci/host-setup.sh installs it,
    // and a skip here passed the run on a machine set up wrong (CONTRIBUTING
    // §10, the review of 2026-12-21).
    if !Path::new(SHELL).exists() {
        eprintln!(
            "{SHELL} is not installed, and the sandbox needs something to run: run \
             ci/host-setup.sh"
        );
        return ExitCode::FAILURE;
    }
    let mut failed = 0;
    let mut passed = 0;
    for (name, test) in TESTS {
        let temporary = common::directory(name);
        // A directory in the test's own, so that what is kept beside it --
        // a sandbox's pool of packages, [`pool_of`] -- goes with the test.
        let work = temporary.path().join("work");
        std::fs::create_dir_all(&work).expect("the test's directory");
        // Each test's log its own, and shown with it where it failed.
        let log = atomos_testkit::heard::listen();
        let outcome = std::panic::catch_unwind(|| test(&work));
        if outcome.is_ok() {
            println!("ok: {name}");
            passed += 1;
        } else {
            println!("FAILED: {name}");
            print!("{log}");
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

/// An image with a shell in it, a file somebody else owns, and nothing else.
fn with_a_shell() -> Rootfs {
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
    // A binary only its owner and group may run and a file with an attribute
    // on it: what a build writes without, and what the sandbox has to hand
    // back unchanged.
    image
        .put(
            "/usr/bin/restricted",
            Entry::file("ELF", 0o750).owned_by(Owner::ROOT),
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
        pool_of(work),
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

    sandbox.ran(with_a_shell(), &commands, &environment)
}

/// The two sandboxes: the package path's, and a recipe's.
#[derive(Debug, Clone, Copy)]
enum Shape {
    Packages,
    Recipe,
}

/// Each sandbox, for a boundary both hold.
const SHAPES: [Shape; 2] = [Shape::Packages, Shape::Recipe];

/// What `script` makes in the sandbox of `shape`, as a tree: the package
/// path's whole tree, or a recipe's output directory -- the script writing
/// under `$OUT`, which is the root in the one and `/out` in the other, so
/// that a path in the tree is the same path in either. A recipe's root is
/// [`with_a_shell`]'s, read-only.
fn produced_in(shape: Shape, work: &Path, script: &str) -> Result<Rootfs, sandbox::Error> {
    match shape {
        Shape::Packages => {
            let mut environment = path_only();
            environment.insert("OUT".to_owned(), String::new());
            sandbox_in(work).ran(with_a_shell(), &shell(script), &environment)
        }
        Shape::Recipe => recipe_built(work, script, &BTreeMap::new()),
    }
}

/// A recipe built in a sandbox of its own in `work`: its root
/// [`with_a_shell`], one source, `script` its one command, `declared` its
/// owners and modes.
fn recipe_built(
    work: &Path,
    script: &str,
    declared: &BTreeMap<String, Declared>,
) -> Result<Rootfs, sandbox::Error> {
    let root = with_a_shell();
    let mut variables = path_only();
    variables.insert("OUT".to_owned(), "/out".to_owned());
    let recipe = Recipe {
        root: &root,
        sources: &[Source {
            name: "source.txt",
            contents: b"the source\n",
        }],
        declared,
    };
    sandbox_in(work).build(&recipe, &shell(script), &variables)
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
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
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
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));

    assert!(produced.exists("/etc/hostname"));
}

/// What the program did is what comes back, with the ownership it chose.
/// A build started from a shell with an unusual umask makes the same image as
/// any other: the programs inside run under Debian's.
fn whatever_the_umask(work: &Path) {
    let mode = atomos_syscall::fs::Mode::from_raw_mode;
    let before = atomos_syscall::process::umask(mode(0o077));
    let produced = run(
        work,
        "mkdir /made && touch /made/file && busybox stat -c %a / > /made/root",
    );
    let _set = atomos_syscall::process::umask(before);
    let produced = produced.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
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
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));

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
/// account. What is left running is held at a named pipe until its session
/// has ended, and waited for through another: in that order however slowly
/// either runs.
fn somebody_else(work: &Path) {
    let produced = run(
        work,
        "set -e
         echo 'u:x:42:43::/:/bin/sh' > /etc/passwd
         echo 'g:x:43:' > /etc/group
         mkdir /home
         chown 42:43 /home
         mkfifo -m 666 /home/ended /home/orphaned /home/killed-ended /home/killed-made
         su -s /bin/sh u -c 'id -u > /home/id
             mkdir /home/made
             echo new > /home/new.tmp
             mv /home/new.tmp /home/new
             (read -r go < /home/ended; touch /home/orphan; echo > /home/orphaned) &
             exit 0'
         echo > /home/ended
         read -r go < /home/orphaned
         su -s /bin/sh u -c '(read -r go < /home/killed-ended; touch /home/killed
             echo > /home/killed-made) & kill -9 $$' || true
         echo > /home/killed-ended
         read -r go < /home/killed-made
         rm /home/ended /home/orphaned /home/killed-ended /home/killed-made
         ln -s /home/led /home/leading
         ln -s nowhere/x /home/astray
         su -s /bin/sh u -c 'echo led > /home/leading
             ! echo astray 2>/dev/null > /home/astray'
         test \"$(stat -c %u:%g /home/killed)\" = 42:43
         test \"$(stat -c %u:%g /home/made)\" = 42:43
         test \"$(stat -c %u:%g /home/orphan)\" = 42:43
         ! su -s /bin/sh u -c 'chown 0 /home/made' 2>/dev/null
         test \"$(id -u)\" = 0",
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));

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
/// owns nothing takes nothing from root. The process started before is held
/// at a named pipe until the account writes to it, and waited for through
/// another: after its parent became somebody else, however slowly it runs.
fn before_and_after(work: &Path) {
    let produced = run(
        work,
        "set -e
         echo 'u:x:42:43::/:/bin/sh' > /etc/passwd
         echo 'g:x:43:' > /etc/group
         mkdir /home
         chown 42:43 /home
         mkfifo -m 666 /home/became /home/early-made
         sh -c '(read -r go < /home/became; touch /home/early; echo > /home/early-made) &
             exec su -s /bin/sh u -c \"echo > /home/became\"'
         read -r go < /home/early-made
         rm /home/became /home/early-made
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
         ! su -s /bin/sh u -c 'chown 0 /usr/bin/restricted' 2>/dev/null
         test \"$(stat -c %a /usr/bin/restricted)\" = 750",
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));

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

/// `ldconfig` as the cache builders' step runs it, standing in: what times
/// it sees of a directory, a file and a link the run leaves alone, and the
/// moment it was given -- into the linker's cache, the one path `ldconfig`
/// declares.
const SAYS_ITS_TIMES: &str = "#!/usr/bin/busybox sh
/usr/bin/busybox stat -c '%Y %n' /usr/bin /etc/hostname /bin/sh > /etc/ld.so.cache
echo \"$SOURCE_DATE_EPOCH\" >> /etc/ld.so.cache
";

/// The cache builders' programs see the tree at the times the image ships
/// with -- every path's modification at 0, a link's own too, as the
/// packer stamps them -- dated with the moment they are given; a grant
/// that is not theirs sees the files as they were laid out (CONTRIBUTING
/// §15.18).
#[expect(
    clippy::disallowed_methods,
    reason = "the test runs the cache builders' step through the sandbox behind the trait (§7a rule 17)"
)]
fn at_the_times_it_ships_with(work: &Path) {
    let sandbox = sandbox_in(work);
    let mut image = with_a_shell();
    image
        .write("/usr/sbin/ldconfig", SAYS_ITS_TIMES.as_bytes(), 0o755)
        .expect("written");
    image.write("/etc/ld.so.conf", b"", 0o644).expect("written");
    // Where the sandbox mounts its own, there as in every image: a mount
    // point it had to make would be a change none of the builders declares.
    for mounted in ["/dev", "/proc", "/sys"] {
        image
            .directory(mounted, 0o755, Owner::ROOT)
            .expect("a directory");
    }
    let ran = Cache::made(&sandbox, &mut image, Some(1_796_774_400))
        .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
    assert_eq!(ran, [Cache::Libraries]);
    let seen =
        String::from_utf8_lossy(image.read("/etc/ld.so.cache").unwrap_or_default()).into_owned();
    assert_eq!(seen, "0 /usr/bin\n0 /etc/hostname\n0 /bin/sh\n1796774400\n");

    let laid = sandbox
        .ran(
            with_a_shell(),
            &shell("busybox stat -c %Y /etc/hostname > /seen"),
            &path_only(),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let seen = String::from_utf8_lossy(laid.read("/seen").unwrap_or_default()).into_owned();
    assert_ne!(
        seen.trim(),
        "0",
        "a grant not the builders' saw the shipped times"
    );
}

/// A pipe is given away as a file is, where an image never has one: the
/// sandbox's own `/dev/shm`.
fn a_pipe_given_away(work: &Path) {
    run(
        work,
        "set -e
         mkfifo /dev/shm/pipe
         chown 42:43 /dev/shm/pipe
         test \"$(stat -c %u:%g /dev/shm/pipe)\" = 42:43
         rm /dev/shm/pipe",
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

/// What a package's maintainer script does when it makes a system account:
/// adds it, gives it a directory, writes there as it, and gives files to ids
/// at both ends of the range -- `daemon`'s 1 and `nobody`'s 65534. Each owner
/// is in the image as the script gave it, and on the build machine the kept
/// tree holds each under an id of the range of subordinate ids, the same
/// distance apart: the kernel kept them, nothing else did (decision 0055) --
/// and the account's directory is closed to the person building.
fn an_account_a_script_made(work: &Path) {
    use std::os::unix::fs::MetadataExt as _;

    let sandbox = sandbox_in(work);
    let mut tree = with_a_shell();
    sandbox
        .run(
            &mut tree,
            &shell(
                "set -e
                 mkdir -p /var/lib/dpkg/info
                 cat > /var/lib/dpkg/info/demo.postinst <<'POSTINST'
#!/bin/sh
set -e
echo 'demo:x:105:108:Demo:/nonexistent:/usr/sbin/nologin' >> /etc/passwd
echo 'demo:x:108:' >> /etc/group
mkdir -p /var/lib/demo /var/log/demo
chown demo:demo /var/lib/demo
chmod 0750 /var/lib/demo
chown -R 105:4 /var/log/demo
chmod 2750 /var/log/demo
su -s /bin/sh demo -c 'echo state > /var/lib/demo/state'
touch /var/nobodys /var/daemons
chown 65534:65534 /var/nobodys
chown 1:1 /var/daemons
POSTINST
                 chmod 755 /var/lib/dpkg/info/demo.postinst
                 /var/lib/dpkg/info/demo.postinst configure",
            ),
            (&path_only(), ROOM),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));

    for (path, owner, mode) in [
        ("/var/lib/demo", Owner::user(105, 108), 0o750),
        ("/var/lib/demo/state", Owner::user(105, 108), 0o644),
        ("/var/log/demo", Owner::user(105, 4), 0o2750),
        ("/var/nobodys", Owner::user(65534, 65534), 0o644),
        ("/var/daemons", Owner::user(1, 1), 0o644),
    ] {
        let entry = tree.entry(path).unwrap_or_else(|| panic!("{path}"));
        assert_eq!((entry.owner, entry.mode), (owner, mode), "{path}");
    }

    // On the build machine: root is the person building, every other id one
    // of their range -- in the tree on disk, which what the programs made
    // reaches before the next run.
    laid_on_disk(&sandbox, &mut tree);
    let Ok([kept]) = <[PathBuf; 1]>::try_from(directories(work)) else {
        panic!("one sandbox, one directory");
    };
    let host = |path: &str| {
        let metadata = std::fs::symlink_metadata(kept.join("root/base").join(path))
            .unwrap_or_else(|error| panic!("{path}: {}", atomos_error::said(&error)));
        (metadata.uid(), metadata.gid())
    };
    let me = (
        atomos_syscall::process::getuid().as_raw(),
        atomos_syscall::process::getgid().as_raw(),
    );
    assert_eq!(host("etc/hostname"), me, "root is the person building");
    let (daemon, daemons) = host("var/daemons");
    assert_ne!(daemon, me.0, "an account is not the person building");
    assert_eq!(host("var/lib/demo"), (daemon + 104, daemons + 107));
    assert_eq!(host("var/nobodys"), (daemon + 65533, daemons + 65533));
    // The sandbox's directory is the person building's alone: nobody else on
    // the machine reaches a set-user-ID file of the tree to run it as an id
    // of the range.
    assert_eq!(
        std::fs::metadata(&kept)
            .map(|metadata| metadata.mode() & 0o7777)
            .ok(),
        Some(0o700)
    );
    // And what an account keeps to itself, the person building cannot open
    // there: it is the account's, not theirs.
    assert_eq!(
        std::fs::read_dir(kept.join("root/base/var/lib/demo"))
            .map(|_| ())
            .map_err(|error| error.kind()),
        Err(std::io::ErrorKind::PermissionDenied)
    );
}

/// The namespace maps ids up to 65535 and no further: a program's `chown`
/// past them is refused by the kernel, `EINVAL`, and its step with it; an
/// owner a module gave a file past them refuses the run before any program
/// starts, naming the path.
fn past_the_range(work: &Path) {
    let Err(error) = run(work, "touch /far && chown 65536:0 /far") else {
        panic!("an owner past the range was given");
    };
    let said = error.to_string();
    assert!(said.contains("Invalid argument"), "{said}");

    let mut tree = with_a_shell();
    tree.put(
        "/etc/far",
        Entry::file("far\n", 0o644).owned_by(Owner::user(70_000, 70_000)),
    )
    .expect("written");
    let Err(error) = sandbox_in(work).ran(tree, &shell("true"), &path_only()) else {
        panic!("a module's owner past the range was given");
    };
    let said = atomos_error::said(&error);
    assert!(said.contains("stopped before it ran"), "{said}");
    assert!(said.contains("/etc/far: Invalid argument"), "{said}");
}

/// Where `no_new_privs` is set -- an agent's session, a container run with
/// `no-new-privileges` -- the set-user-ID `newuidmap` cannot map the
/// sandbox's ids. A run there is refused before the tree is written out,
/// naming the cause and what to do; and the sandbox is not ready, saying
/// the same with the requirement it is short of -- which a build holds
/// against its first package step the cache does not hold.
fn under_no_new_privs(work: &Path) {
    use atomos_modulekit::sandbox::Sandbox as _;

    let sandbox = sandbox_in(work);
    let (ran, ready) = std::thread::scope(|scope| {
        scope
            .spawn(atomos_testkit::heard::inherited(|| {
                atomos_syscall::thread::set_no_new_privs(true)
                    .expect("no_new_privs on this thread");
                let mut tree = with_a_shell();
                (
                    sandbox.run(&mut tree, &shell("true"), (&path_only(), ROOM)),
                    sandbox.ready(),
                )
            }))
            .join()
            .expect("a thread")
    });
    let refusal = ready.expect_err("not ready");
    assert!(
        refusal.0.starts_with(
            "build.subordinate-ids: step `ids` failed: the sandbox cannot run here: no_new_privs"
        ),
        "{}",
        atomos_error::said(&refusal)
    );
    let error = ran.expect_err("refused");
    assert!(
        matches!(
            error,
            sandbox::Error::Unready(sandbox::Unready::NoNewPrivileges)
        ),
        "{}",
        atomos_error::said(&error)
    );
    let said = error.to_string();
    assert!(
        said.contains("no_new_privs") && said.contains("no-new-privileges"),
        "{said}"
    );
    let Ok([kept]) = <[PathBuf; 1]>::try_from(directories(work)) else {
        panic!("one sandbox, one directory");
    };
    assert!(!kept.join("root").exists(), "nothing was written out");
}

/// A program that changed its root gives owners to paths in it -- an
/// absolute link there leads to its root's file, not the tree's, and one that
/// ends in a slash to a directory or nothing -- and the image keeps them.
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
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));

    assert_eq!(
        produced.entry("/jail/x").map(|entry| entry.owner),
        Some(Owner::user(7, 8))
    );
}

/// The mode and the extended attribute come back on, and what raises a
/// privilege does not come back at all.
///
/// The builder writes every file without its mode and the sandbox gives it
/// away; the inside applies the mode after the ownership. A file a program
/// makes set-user-ID or set-group-ID comes back without the bit (decision
/// 0325).
fn what_only_root_can_set(work: &Path) {
    let produced = run(
        work,
        "set -e
         test \"$(stat -c %a /usr/bin/restricted)\" = 750
         test \"$(stat -c %u /usr/bin/restricted)\" = 0
         cp /usr/bin/busybox /usr/bin/made-set-id
         chmod 6755 /usr/bin/made-set-id
         test \"$(stat -c %a /usr/bin/made-set-id)\" = 6755",
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));

    assert_eq!(
        produced
            .entry("/usr/bin/restricted")
            .expect("the binary")
            .mode,
        0o750,
        "the program saw its mode and so does the image that comes back"
    );
    assert_eq!(
        produced
            .entry("/usr/bin/made-set-id")
            .expect("the copy")
            .mode,
        0o755,
        "the program saw it set-ID, and the image is given it without the bits"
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
/// mounting, other namespaces, another user namespace in which it is root
/// again. A maintainer script needs none of them, and the kernel refuses each
/// (docs/build/sandbox-security.md, R6): mounting and the namespaces with
/// `EPERM`, `CAP_SYS_ADMIN` being out of the bounding set (or `EACCES`, where
/// `AppArmor` refuses first, as on Ubuntu); a user namespace,
/// which takes no capability, with `ENOSPC`, its namespace's limit being 0 --
/// which the programs cannot raise; and none of what is withheld comes back
/// by running a set-user-ID file. A second process starts all the same.
fn no_further_reach(work: &Path) {
    for shape in SHAPES {
        no_further_reach_in(shape, work);
    }
}

/// [`no_further_reach`], in the sandbox of `shape`.
fn no_further_reach_in(shape: Shape, work: &Path) {
    let produced = produced_in(
        shape,
        work,
        "mkdir -p $OUT/mnt/t $OUT/said
         busybox mount -t tmpfs none $OUT/mnt/t 2>$OUT/said/mount
         echo \"status $?\" >>$OUT/said/mount
         busybox unshare -U true 2>$OUT/said/user; echo \"status $?\" >>$OUT/said/user
         busybox unshare -n true 2>$OUT/said/network; echo \"status $?\" >>$OUT/said/network
         busybox unshare -m true 2>$OUT/said/mounts; echo \"status $?\" >>$OUT/said/mounts
         (echo 1 > /proc/sys/user/max_user_namespaces) 2>$OUT/said/limit
         echo \"status $?\" >>$OUT/said/limit
         grep -E '^(CapBnd|NoNewPrivs)' /proc/self/status > $OUT/said/status
         grep -E '^Cap(Inh|Prm|Eff)' /proc/$PPID/status > $OUT/said/starter
         busybox sh -c 'echo started' >$OUT/said/started & wait",
    )
    .unwrap_or_else(|error| panic!("{shape:?}: {}", atomos_error::said(&error)));

    // Each refusal by a privilege check is EPERM where the bounding set
    // refuses, or EACCES where a Linux security module stands before it:
    // Ubuntu's AppArmor, which restricts what a user namespace may do (since
    // 23.10), answers EACCES for the same refusal. Either is the kernel
    // refusing, and that is what is held -- for every attempt that a
    // privilege check refuses, not for one alone. unshare says strerror, and
    // so does the shell of a write refused; busybox's mount words EPERM its
    // own way, and EACCES as strerror after the mount it tried. A user
    // namespace is refused by its limit, which is checked before any
    // security module is asked: ENOSPC alone. And the limit itself is a file
    // of /proc/sys the namespace does not own, whose open the permission
    // check of proc's sysctl refuses before any capability is asked: EACCES
    // alone.
    let refused: &[&str] = &["Operation not permitted", "Permission denied"];
    let mounting: &[&str] = &[
        "permission denied (are you root?)",
        "failed: Permission denied",
    ];
    let unrefused: Vec<String> = [
        ("mount", mounting),
        ("user", &["No space left on device"][..]),
        ("network", refused),
        ("mounts", refused),
        ("limit", &["Permission denied"][..]),
    ]
    .into_iter()
    .filter_map(|(attempt, refusals)| {
        let said = produced
            .read(&format!("/said/{attempt}"))
            .unwrap_or_else(|| panic!("/said/{attempt} written"));
        let said = String::from_utf8_lossy(said);
        (said.ends_with("status 0\n") || !refusals.iter().any(|refusal| said.contains(refusal)))
            .then(|| format!("{attempt} is refused; it said: {said}"))
    })
    .collect();
    // Every attempt's answer at once: one that is not refused as held does
    // not hide the next.
    assert!(unrefused.is_empty(), "{}", unrefused.join("\n"));
    // CAP_SYS_ADMIN is bit 21, CAP_SYS_RESOURCE 24: out of the bounding set,
    // and CAP_CHOWN, bit 0, in it.
    let status =
        String::from_utf8_lossy(produced.read("/said/status").expect("written")).into_owned();
    let bounding = status
        .lines()
        .find_map(|line| line.strip_prefix("CapBnd:"))
        .and_then(|mask| u64::from_str_radix(mask.trim(), 16).ok())
        .unwrap_or_else(|| panic!("a bounding set: {status}"));
    assert_eq!(bounding & (1 << 21 | 1 << 24), 0, "{status}");
    assert_eq!(bounding & 1, 1, "{status}");
    assert!(status.contains("NoNewPrivs:\t1"), "{status}");
    // Nor does the process that starts the programs hold one of them: a
    // program that attached to it would find nothing more there than it has.
    let starter =
        String::from_utf8_lossy(produced.read("/said/starter").expect("written")).into_owned();
    let sets: Vec<u64> = starter
        .lines()
        .filter_map(|line| line.split_once(':'))
        .filter_map(|(_, mask)| u64::from_str_radix(mask.trim(), 16).ok())
        .collect();
    assert_eq!(sets.len(), 3, "{starter}");
    for set in sets {
        assert_eq!(set & (1 << 21 | 1 << 24), 0, "{starter}");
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
    for shape in SHAPES {
        let produced = produced_in(shape, work, "hostname > $OUT/seen").expect("it ran");
        assert_eq!(
            produced.read("/seen").expect("written"),
            b"sandboxed\n",
            "{shape:?}: the name in the image's /etc/hostname"
        );
    }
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

/// A program that fails is a step that fails, and says which program -- and
/// what it said last, which is read rather than let through to the terminal.
fn says_what_failed(work: &Path) {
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
        pool_of(work),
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
            with_a_shell(),
            &[step("echo one > /first"), step("cat /first > /second")],
            &environment,
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        produced.read("/second").expect("what the second one wrote"),
        b"one\n",
        "the second program saw what the first one did"
    );

    // And the first failure is the answer: the rest do not run.
    // The second fails differently, so that had it run, the answer would
    // have been about it.
    let Err(error) = sandbox.ran(
        with_a_shell(),
        &[step("exit 4"), step("exit 5")],
        &environment,
    ) else {
        panic!("a program that fails should stop the sequence");
    };
    let said = error.to_string();
    assert!(said.contains("exit status: 4"), "{said}");
    assert!(
        !said.contains("exit status: 5"),
        "the second program ran: {said}"
    );
}

/// What a command says reaches the programs on no command line of the
/// sandbox's own: every account on the machine reads those in `/proc`, and
/// a command may carry a secret. While a program runs, no part of the sandbox -- the
/// helper and the three processes it starts, and the sandbox's warden, each
/// this binary under the sentinel -- has any of its words among its arguments; the program alone
/// does, which shows that they were looked for where they would be. And
/// since no command line carries them, a word the way in once could not --
/// the marks the parts are told apart by -- is carried as any other.
fn on_no_command_line(work: &Path) {
    let seen = seen_while_held(work, &carried_in(work));
    assert!(
        seen.carrying.is_empty(),
        "a part of the sandbox carries a word of the command: {:?}",
        seen.carrying
    );
    assert_eq!(
        seen.parts, 5,
        "the helper, the three parts it starts and the warden, all seen"
    );
}

/// The breaker of [`on_no_command_line`]: where every part of the sandbox
/// does carry the word -- in the path of its directory, which is on each
/// one's command line -- each of the five is found carrying it.
fn a_command_line_that_carries_is_found(work: &Path) {
    let carried = carried_in(work);
    let seen = seen_while_held(&work.join(&carried), &carried);
    assert_eq!(seen.parts, 5, "{:?}", seen.carrying);
    assert_eq!(seen.carrying.len(), 5, "{:?}", seen.carrying);
}

/// A sandbox that ends before it says it has a namespace of its own is
/// heard of as it ends, not waited for against a clock, and said to have
/// stopped, with how it ended: one that never opened the named pipe it says
/// so through, and one that opened it and closed it saying nothing. One that
/// does say so is given its ids -- which a process already gone cannot be.
/// Its warden, started before it, the same: ended at once, gone once it
/// said so, and not there at all.
fn stopped_before_its_namespace(work: &Path) {
    // A run's parts as `script` makes them, and its warden this binary's
    // own, which the sandbox starts first: `ward` after the directory.
    let helper = |name: &str, script: &str| {
        let path = work.join(name);
        let warden = std::env::current_exe().expect("this binary");
        atomos_testkit::executable::write(
            &path,
            format!(
                "#!{SHELL} sh\n[ \"$3\" = ward ] && exec {} {SENTINEL} \"$2\" ward\n{script}\n",
                warden.display()
            ),
            0o755,
        );
        path
    };
    // And a warden as `script` makes it.
    let warden = |name: &str, script: &str| {
        let path = work.join(name);
        atomos_testkit::executable::write(&path, format!("#!{SHELL} sh\n{script}\n"), 0o755);
        path
    };
    for (helper, expected) in [
        (
            PathBuf::from(SHELL),
            "the sandbox's warden ended before it could be told to go on (exit status: 1)",
        ),
        (
            warden("unmapped", "printf u; exit 6"),
            "would not map this user's subordinate ids",
        ),
        (
            warden("refusing", "echo 'no warden here' >&2; exit 7"),
            "(exit status: 7): ",
        ),
        (
            work.join("not-installed"),
            "not-installed could not be started",
        ),
        (
            helper("silent", ": > \"$2/ready\"; exit 4"),
            "the sandbox stopped before it had a namespace of its own (exit status: 4)",
        ),
        (
            helper("gone", "echo u > \"$2/ready\"; exit 5"),
            "would not map this user's subordinate ids",
        ),
    ] {
        // `busybox false`, `false` where the sentinel goes: ended at once.
        let sandbox = Sandbox::with_helper(
            work.join("sandboxes"),
            work.join("packages"),
            &helper,
            "false",
        )
        .expect("a sandbox");
        let Err(error) = sandbox.ran(with_a_shell(), &shell("true"), &path_only()) else {
            panic!("{}: a sandbox with no namespace ran", helper.display());
        };
        let refusal = atomos_error::said(&error);
        assert!(
            refusal.contains(expected),
            "{}: {refusal}",
            helper.display()
        );
        if helper.ends_with("refusing") {
            assert!(refusal.contains("it said: no warden here"), "{refusal}");
        }
    }
}

/// The word [`on_no_command_line`] looks for, before what makes it this
/// run's.
const CARRIED: &str = "a-word-no-command-line-of-the-sandbox-carries";

/// The word a run in `work` carries: [`CARRIED`] and the name of the run's
/// own directory, which no other run in the same temporary directory has
/// while this one runs, and a run in another only by a chance of one in
/// 62^6 -- a second guard, behind finding the program by descent, against
/// taking a program another run holds for this one's. Each part's command
/// line names the directory, never [`CARRIED`] before it: the word stays
/// one no part carries but where its directory is made to.
fn carried_in(work: &Path) -> String {
    let name = work.file_name().expect("a directory of its own");
    format!("{CARRIED}-{}", name.to_string_lossy())
}

/// The name, in the programs' tree, of the pipe the program is held at.
const HELD: &str = "/held";

/// What was seen of the sandbox's processes while its program was held.
struct Seen {
    /// The parts of the sandbox running then.
    parts: usize,
    /// The command line of each part that carried the word, then or before.
    carrying: Vec<Vec<String>>,
}

/// Every process this test started read while a program carrying `carried`
/// runs in a sandbox in `work`.
///
/// Held, not timed: the program makes a pipe in its tree and waits to read
/// a line from it, and the line is written from out here only once every
/// process has been read -- so each part of the sandbox, which starts before
/// the program and ends after it, is running while it is read, however
/// loaded the machine. It is found among the processes this test started
/// ([`atomos_testkit::processes`]), never among the machine's, where
/// another run of this test holds a program of its own: by the word it
/// carries, and its pipe through its root in `/proc`, as any process of the
/// person building's can be.
fn seen_while_held(work: &Path, carried: &str) -> Seen {
    let sandbox = sandbox_in(work);
    let directory = work.display().to_string();
    let running = std::sync::atomic::AtomicBool::new(true);
    std::thread::scope(|scope| {
        let watching = scope.spawn(|| hold(&directory, carried, &running));
        let ran = sandbox.ran(
            with_a_shell(),
            &[vec![
                "/usr/bin/busybox".to_owned(),
                "sh".to_owned(),
                "-c".to_owned(),
                format!("mkfifo {HELD} && read -r go < {HELD} && rm {HELD} && echo \"$1\" > /said"),
                carried.to_owned(),
                ";;".to_owned(),
            ]],
            &path_only(),
        );
        running.store(false, std::sync::atomic::Ordering::Release);
        let watched = watching.join();
        // How the run ended says most, then why the watcher failed, if it did.
        let tree = ran.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let seen = watched.unwrap_or_else(|failed| std::panic::resume_unwind(failed));
        assert_eq!(
            tree.read("/said"),
            Some(b";;\n".as_slice()),
            "the mark, carried as any other word"
        );
        seen
    })
}

/// Read every process this test started until the program carrying
/// `carried` is held at its pipe, then once more, and let it go.
///
/// A program not yet there, or not yet at its pipe, is asked for again: the
/// program cannot end before this lets it, so nothing here waits against a
/// clock. A watcher that fails lets the program go too, as its end of the
/// pipe closes. A run that ends without the program having been held is a
/// failure, said by the run or by the missing pipe's having been read.
fn hold(directory: &str, carried: &str, running: &std::sync::atomic::AtomicBool) -> Seen {
    use std::io::Write as _;

    let mut carrying = Vec::new();
    let mut read = |processes: Vec<(u32, Vec<String>)>| {
        let (mut parts, mut program) = (0, None);
        for (process, words) in processes {
            let ours = words.get(1).map(String::as_str) == Some(SENTINEL)
                && words.get(2).is_some_and(|at| at.starts_with(directory));
            if ours {
                parts += 1;
                if words.iter().any(|word| word.contains(carried)) && !carrying.contains(&words) {
                    carrying.push(words);
                }
            } else if words.iter().any(|word| word == carried) {
                program = Some(process);
            }
        }
        (parts, program)
    };
    while running.load(std::sync::atomic::Ordering::Acquire) {
        if let (_, Some(program)) = read(processes()) {
            match atomos_syscall::fs::open(
                format!("/proc/{program}/root{HELD}"),
                atomos_syscall::fs::OFlags::WRONLY
                    | atomos_syscall::fs::OFlags::NONBLOCK
                    | atomos_syscall::fs::OFlags::CLOEXEC,
                atomos_syscall::fs::Mode::empty(),
            ) {
                Ok(pipe) => {
                    let (parts, still) = read(processes());
                    assert_eq!(still, Some(program), "the program, held, is running");
                    std::fs::File::from(pipe)
                        .write_all(b"go\n")
                        .expect("the program let go");
                    return Seen { parts, carrying };
                }
                // Not made yet, or nobody reading it yet.
                Err(atomos_syscall_process::Errno::NOENT | atomos_syscall_process::Errno::NXIO) => {
                }
                Err(error) => panic!("the program's pipe: {}", atomos_error::said(&error)),
            }
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the sandboxed program's held pipe, opened, looked \
                      for among the run's processes every 10 ms; the event it should wait on \
                      instead: the program's word that it holds, carried out of the sandbox on a \
                      pipe the test reads"
        )]
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!("the run ended without its program having been held");
}

/// Every process this test started, and theirs, and its command line, a
/// word each: the sandbox it runs and nothing of any other run's. Tests
/// here run one at a time, so no other test's sandbox is among them.
fn processes() -> Vec<(u32, Vec<String>)> {
    atomos_testkit::processes::descendants(std::process::id())
        .into_iter()
        .filter_map(|process| {
            let line = std::fs::read(format!("/proc/{process}/cmdline")).ok()?;
            let words = line
                .split(|byte| *byte == 0)
                .filter(|word| !word.is_empty())
                .map(|word| String::from_utf8_lossy(word).into_owned())
                .collect();
            Some((process, words))
        })
        .collect()
}

/// The programs run in a PID namespace of their own, under a `/proc` that is
/// theirs: no process of the build machine's -- the build among them -- is
/// there to be read, and no process's root leads anywhere but the tree. With
/// the machine's `/proc` bound in, `/proc/<the build>/root` was the machine's
/// whole filesystem. And of the sandbox's own parts only the programs'
/// process is there, the first of the namespace: without a namespace of
/// their own, the parts above it -- each with its capabilities, which is
/// all that keeps a program from their roots -- are in sight (technique:
/// a breaker per guard; oracle: the command lines `/proc` shows, which
/// anyone may read).
fn processes_of_its_own(work: &Path) {
    // A file only the build machine has, at a path the tree does not.
    let marker = work.join("only-out-here");
    std::fs::write(&marker, b"the machine's").expect("a marker");
    // The sentinel as a pattern that does not match the line of the `grep`
    // that looks for it.
    let (head, tail) = SENTINEL.split_at(SENTINEL.len() - 1);
    let sentinel = format!("{head}[{tail}]");
    for shape in SHAPES {
        let produced = produced_in(
            shape,
            work,
            &format!(
                "set -e
                 ls /proc | grep -c '^[0-9]' > $OUT/processes
                 for p in /proc/[0-9]*; do
                   if test -e \"$p/root{}\"; then echo \"$p\"; fi
                 done > $OUT/reached
                 for p in /proc/[0-9]*; do
                   tr '\\0' ' ' < $p/cmdline 2>/dev/null || true; echo
                 done | grep -c -- ' {sentinel} ' > $OUT/parts || true
                 tr '\\0' ' ' < /proc/1/cmdline > $OUT/first",
                marker.display()
            ),
        )
        .unwrap_or_else(|error| panic!("{shape:?}: {}", atomos_error::said(&error)));

        let text =
            |path| String::from_utf8_lossy(produced.read(path).expect("written")).into_owned();
        let processes: u32 = text("/processes").trim().parse().expect("a count");
        assert!(
            processes < 8,
            "{shape:?}: {processes} processes: the machine's are in sight"
        );
        assert_eq!(
            text("/reached"),
            "",
            "{shape:?}: a process's root reached the machine"
        );
        let first = text("/first");
        assert_eq!(
            text("/parts").trim(),
            "1",
            "{shape:?}: of the sandbox's parts only the programs' process is in sight, not \
             {first}"
        );
        assert!(
            first.ends_with(" ;; ;; ;; "),
            "{shape:?}: the first process of the programs' namespace is theirs: {first}"
        );
    }
}

/// `/dev` holds the ordinary devices and nothing that reaches the machine's
/// disks, terminals or shared memory -- the six consoles are names, so that
/// what a package writes about them is the same on every build machine;
/// `/sys` is an empty filesystem of the sandbox's own, which can be read
/// and not written: one mount, whatever the machine mounted inside its own
/// `/sys`, and nothing in it -- neither the machine's devices nor its
/// network's interfaces.
fn devices_of_its_own(work: &Path) {
    for shape in SHAPES {
        devices_of_its_own_in(shape, work);
    }
}

/// [`devices_of_its_own`], in the sandbox of `shape`.
fn devices_of_its_own_in(shape: Shape, work: &Path) {
    let produced = produced_in(
        shape,
        work,
        "set -e
         ls /dev > $OUT/devices
         test -f /dev/tty1 && ! test -c /dev/tty1
         grep ' /sys[ /]' /proc/self/mountinfo > $OUT/sys-mounts
         ls -A /sys > $OUT/sys-holds
         grep ' /dev' /proc/self/mountinfo > $OUT/dev-mounts
         if dd if=/dev/zero of=/dev/shm/big bs=1048576 count=65 2>/dev/null
         then echo unbounded > $OUT/shm; else echo bounded > $OUT/shm; fi
         rm -f /dev/shm/big
         if dd if=/dev/zero of=/dev/big bs=1048576 count=2 2>/dev/null
         then echo unbounded > $OUT/dev-bound; else echo bounded > $OUT/dev-bound; fi
         rm -f /dev/big",
    )
    .unwrap_or_else(|error| panic!("{shape:?}: {}", atomos_error::said(&error)));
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
    let sys = text("/sys-mounts");
    let [mount] = sys.lines().collect::<Vec<_>>()[..] else {
        panic!("one mount at or below /sys, and nothing of the machine's inside it:\n{sys}");
    };
    assert_eq!(
        mount
            .split_once(" - ")
            .and_then(|(_, after)| after.split_whitespace().next()),
        Some("tmpfs"),
        "{mount}"
    );
    let options: Vec<&str> = mount
        .split_whitespace()
        .nth(5)
        .unwrap_or_default()
        .split(',')
        .collect();
    for option in ["ro", "nosuid", "nodev", "noexec"] {
        assert!(options.contains(&option), "{option}: {mount}");
    }
    assert_eq!(
        text("/sys-holds"),
        "",
        "nothing of the machine's devices, nor of the sandbox's network"
    );
}

/// §15.5: the programs have a network of their own with nothing in it -- not
/// the mirror, not the build machine. What they see of networks is the
/// loopback a new network namespace has, and nothing else: the build fetches
/// what they install from before they run.
fn reaches_no_network(work: &Path) {
    for shape in SHAPES {
        let produced = produced_in(shape, work, "cat /proc/net/dev > $OUT/seen").expect("it ran");
        let seen = String::from_utf8_lossy(produced.read("/seen").expect("written")).into_owned();
        // Two lines of headings, then one per interface: `lo: 0 0 ...`.
        let interfaces: Vec<&str> = seen
            .lines()
            .skip(2)
            .filter_map(|line| line.split_once(':').map(|(name, _)| name.trim()))
            .collect();
        assert_eq!(interfaces, ["lo"], "{shape:?}: {seen}");
    }
}

/// Verifies: REQ-PERM-190. Technique: scenario. Oracle: rtnetlink(7),
/// as busybox's `ip` asks it -- the loopback alone, up, `127.0.0.1` on
/// it -- connect(2), `ENETUNREACH` for an address beyond it, and no
/// socket of the machine's system bus at its path.
fn a_loopback_that_is_up(work: &Path) {
    let produced = sandbox_in(work)
        .ran(
            with_a_shell(),
            &shell(
                "busybox ip -o link show > /links && busybox ip -o -4 address show lo > /addresses
                 busybox nc 192.0.2.1 80 < /dev/null 2> /addresses-beyond || true
                 test -S /run/dbus/system_bus_socket && echo there > /bus || echo none > /bus",
            ),
            &path_only(),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let links = String::from_utf8_lossy(produced.read("/links").expect("written")).into_owned();
    let cards: Vec<&str> = links
        .lines()
        .filter_map(|line| line.split(": ").nth(1))
        .collect();
    assert_eq!(cards, ["lo"], "{links}");
    assert!(links.contains(",UP"), "{links}");
    let addresses =
        String::from_utf8_lossy(produced.read("/addresses").expect("written")).into_owned();
    assert!(addresses.contains("inet 127.0.0.1/8"), "{addresses}");
    let beyond = produced.read("/addresses-beyond").expect("written");
    assert!(String::from_utf8_lossy(beyond).contains("unreachable"));
    assert_eq!(produced.read("/bus").expect("written"), b"none\n");
}

/// Verifies: REQ-PERM-187, REQ-PERM-189, REQ-PERM-191. Technique:
/// partition. Oracle: proc(5)'s `status` and `limits` -- no new
/// privileges, a filter, each limit soft and hard, or this machine's
/// hard limit where it is lower -- and the environment fixed over the
/// grant's `TZ`, which is gone.
fn confined_limited_and_fixed(work: &Path) {
    use atomos_syscall::process::{Resource, getrlimit};

    let mut environment = path_only();
    environment.insert("TZ".to_owned(), "Europe/Berlin".to_owned());
    let produced = sandbox_in(work)
        .ran(
            with_a_shell(),
            &shell(
                "grep -E '^(NoNewPrivs|Seccomp):' /proc/self/status > /status
                 cat /proc/self/limits > /limits
                 env > /environment",
            ),
            &environment,
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let read =
        |path: &str| String::from_utf8_lossy(produced.read(path).expect("written")).into_owned();
    let status = read("/status");
    assert!(status.contains("NoNewPrivs:\t1"), "{status}");
    // 2: a filter (SECCOMP_MODE_FILTER).
    assert!(status.contains("Seccomp:\t2"), "{status}");
    let limits = read("/limits");
    let limit = |name: &str| -> Vec<String> {
        limits
            .lines()
            .find(|line| line.starts_with(name))
            .map_or_else(Vec::new, |line| {
                line[name.len()..]
                    .split_whitespace()
                    .take(2)
                    .map(str::to_owned)
                    .collect()
            })
    };
    for (name, resource, wanted) in [
        ("Max data size", Resource::Data, 16 << 30),
        ("Max file size", Resource::FileSize, 16 << 30),
        ("Max processes", Resource::Processes, 8192),
        ("Max core file size", Resource::Core, 0),
    ] {
        let hard = getrlimit(resource).expect("read").maximum;
        let bound = hard.map_or(wanted, |hard| hard.min(wanted)).to_string();
        assert_eq!(limit(name), [bound.clone(), bound], "{limits}");
    }
    let environment: BTreeSet<String> = read("/environment").lines().map(str::to_owned).collect();
    for fixed in [
        "TZ=UTC",
        "LANG=C.UTF-8",
        "LC_ALL=C.UTF-8",
        "PATH=/usr/bin:/bin",
    ] {
        assert!(environment.contains(fixed), "{fixed}: {environment:?}");
    }
    assert!(!environment.contains("TZ=Europe/Berlin"), "{environment:?}");
}

/// Verifies: REQ-PERM-189. Technique: partition. Oracle: seccomp(2)'s
/// `SECCOMP_RET_ERRNO`: `ENOSYS` for `io_uring_setup`, `keyctl` and `bpf`,
/// socket(2)'s `EAFNOSUPPORT` for a packet socket and netlink(7)'s
/// `EPROTONOSUPPORT` for an audit socket; each program ends with its error.
fn answered_unsupported(work: &Path) {
    use std::fmt::Write as _;

    use atomos_testkit::machine_code::{UNSUPPORTED, calling};

    // (the program, its call, the call's arguments, its answer)
    let calls: [(&str, &str, [u32; 3], i32); 5] = [
        ("io_uring_setup", "io_uring_setup", [0; 3], UNSUPPORTED),
        ("keyctl", "keyctl", [0; 3], UNSUPPORTED),
        ("bpf", "bpf", [0; 3], UNSUPPORTED),
        ("packet", "socket", [17, 3, 0], 97),
        ("audit", "socket", [16, 3, 9], 93),
    ];
    let mut image = with_a_shell();
    let mut script = String::new();
    for (name, call, arguments, _) in calls {
        let call: atomos_syscall::seccomp::SystemCall = call.parse().expect("a call");
        image
            .put(
                &format!("/usr/bin/{name}"),
                Entry::file(calling(call.number(), arguments), 0o755),
            )
            .expect("written");
        writeln!(script, "/usr/bin/{name}; echo $? > /{name}").expect("a string takes it");
    }
    let produced = sandbox_in(work)
        .ran(image, &shell(&script), &path_only())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    for (name, _, _, answer) in calls {
        let said = produced.read(&format!("/{name}")).expect("written");
        assert_eq!(said, format!("{answer}\n").as_bytes(), "{name}");
    }
}

/// Verifies: REQ-PERM-188. Technique: fault-injection. Oracle:
/// landlock(7) answers `EACCES`, where the kernel's own check of the
/// namespace's root would answer `EPERM`.
fn no_device_made(work: &Path) {
    let produced = sandbox_in(work)
        .ran(
            with_a_shell(),
            &shell("busybox mknod /null c 1 3 2> /said; echo \"status $?\" >> /said"),
            &path_only(),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = String::from_utf8_lossy(produced.read("/said").expect("written")).into_owned();
    assert!(said.contains("Permission denied"), "{said}");
    assert!(said.ends_with("status 1\n"), "{said}");
}

/// Verifies: REQ-PERM-192. Technique: state-transition -- started, ended
/// with a child alive, ended. Oracle: the child's process is gone when
/// the second program looks, and one finding names the first and it.
///
/// The child is a shell that says its process ID through one FIFO and
/// waits on a second no one writes, its builtins making no process: the
/// first program ends after its child has said so.
fn left_running_ends_with_it(work: &Path) {
    let sandbox = sandbox_in(work);
    let mut commands = shell(
        "busybox mkfifo /there /held
         busybox sh -c 'echo $$ > /there; read held < /held' &
         read there < /there
         echo \"$there\" > /child",
    );
    commands.extend(shell(
        "busybox rm /there /held; child=$(busybox cat /child)
         test -n \"$child\" && test ! -e \"/proc/$child\" && echo gone > /left",
    ));
    let produced = sandbox
        .ran(with_a_shell(), &commands, &path_only())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        produced.read("/left").expect("written"),
        b"gone\n",
        "the second program found the first's child ended"
    );
    let left = sandbox.left_running();
    assert_eq!(left.len(), 1, "{left:?}");
    assert!(
        left[0].starts_with("/usr/bin/busybox left ")
            && left[0].contains("read held < /held")
            && left[0].ends_with(" running, which ended with it"),
        "{left:?}"
    );
}

/// What a program says on its standard output comes back as the answer --
/// each word as it was, a space and a quote in them -- and nothing of how it
/// was carried is left in the image.
fn answers(work: &Path) {
    let mut tree = with_a_shell();
    let said = sandbox_in(work)
        .ask(
            &mut tree,
            &[
                SHELL.to_owned(),
                "echo".to_owned(),
                "two words".to_owned(),
                "it's \"quoted\" $HOME".to_owned(),
            ],
            (&path_only(), ROOM),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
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

/// What a build hands its programs where the packages are handed over lasts
/// for as long as the build: what one run left there, the next finds -- the
/// packages the build puts there before a run (§15.5) -- and none of it is
/// in the image; it goes when the build does. The pool the sandbox was made
/// with is every build's, `--fresh` among them (Q-307), and stays.
fn its_own_packages_last_the_build(work: &Path) {
    use atomos_modulekit::sandbox::Sandbox as _;

    let sandbox = sandbox_in(work);
    let kept = sandbox.kept_packages().expect("the pool it was made with");
    assert_eq!(kept, pool_of(work));
    let archives = sandbox.archives().expect("archives of its own");
    let first = sandbox
        .ran(
            with_a_shell(),
            &shell("echo kept > /var/cache/atomos/packages/one.deb"),
            &path_only(),
        )
        .expect("it ran");
    assert!(archives.join("one.deb").exists(), "kept outside the tree");
    let second = sandbox
        .ran(
            first,
            &shell("cat /var/cache/atomos/packages/one.deb > /seen"),
            &path_only(),
        )
        .expect("it ran");
    assert_eq!(second.read("/seen"), Some(&b"kept\n"[..]));
    assert!(second.read("/var/cache/atomos/packages/one.deb").is_none());
    drop(sandbox);
    assert!(!archives.exists(), "and gone with the build");
    assert!(kept.is_dir(), "the pool every build shares stays");
}

/// The pool, through the sandbox a build really runs: a package an index
/// names is fetched once into the shared cache's pool, handed to the
/// programs where dpkg is given them, and read there; another build
/// finds it in the pool and fetches nothing, and once both are gone the
/// pool still holds it and no build's archives are left. Each build's program
/// writes over the package where it was handed it, as a maintainer script
/// could: the pool's file stays the package, so the other build is handed
/// the package and nothing is fetched again.
fn handed_over_from_the_pool(work: &Path) {
    use atomos_engine::run::{Supplied, Supplies};
    use atomos_modulekit::sandbox::{Sandbox as _, Wanted};

    const DEB: &[u8] = b"the package's bytes\n";
    let digest = hex::encode(atomos_cryptography::digest::sha256(DEB));
    let catalogue = atomos_engine::index::Catalogue::of(
        &format!("one\t1\tall\t{digest}\tpool/main/o/one/one_1_all.deb\t0\t0\t\t\t\tno\t\t\t\t\n"),
        "http://archive/debian",
        Some(atomos_engine::index::Component::Main),
    )
    .expect("a kept table");
    let asked = Mutex::new(0);
    let fetch = |url: &str, _: u64| -> Result<Vec<u8>, atomos_engine::upstream::Unfetched> {
        assert_eq!(url, "http://archive/debian/pool/main/o/one/one_1_all.deb");
        *asked.lock().expect("held by nobody") += 1;
        Ok(DEB.to_vec())
    };
    let universe = atomos_engine::resolve::Universe::of(&catalogue);
    let supplies = Supplies {
        catalogue: &catalogue,
        universe: &universe,
        fetch: &fetch,
        epoch: None,
        admitted: None,
        recipes: None,
        downloads: None,
        usage: &atomos_cache::usage::Usage::new(),
    };
    let wanted = Wanted {
        url: "http://archive/debian/pool/main/o/one/one_1_all.deb".to_owned(),
        file: "one_1_all.deb".to_owned(),
        size: DEB.len() as u64,
    };
    let packages = work.join("packages");
    let kept = packages.join(format!("pool/{digest}.deb"));
    let mut archives = Vec::new();
    for build in ["one", "other"] {
        let sandbox = sandbox_with(&work.join(build), &packages);
        archives.push(sandbox.archives().expect("archives of its own"));
        let given = Supplied {
            sandbox: &sandbox,
            supplies: Some(&supplies),
            room: Some(ROOM),
        };
        given
            .fetch(std::slice::from_ref(&wanted))
            .expect("handed over");
        let mut tree = with_a_shell();
        sandbox
            .run(
                &mut tree,
                &shell(
                    "cat /var/cache/atomos/packages/one_1_all.deb > /seen \
                     && echo written over > /var/cache/atomos/packages/one_1_all.deb",
                ),
                (&path_only(), ROOM),
            )
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(tree.read("/seen"), Some(DEB), "{build}");
        assert!(
            tree.read("/var/cache/atomos/packages/one_1_all.deb")
                .is_none()
        );
    }
    assert_eq!(*asked.lock().expect("held by nobody"), 1, "fetched once");
    assert_eq!(std::fs::read(&kept).expect("kept in the pool"), DEB);
    for gone in &archives {
        assert!(!gone.exists(), "{} outlived its build", gone.display());
    }
}

/// A tree whose `proc` is a link is refused before anything is mounted: from
/// out here, the mount would land wherever the link pointed.
fn a_link_where_a_mount_goes(work: &Path) {
    let mut tree = with_a_shell();
    tree.link("/proc", "/etc").expect("linked");
    let sandbox = sandbox_in(work);
    let Err(error) = sandbox.ran(tree, &shell("true"), &BTreeMap::new()) else {
        panic!("a link where /proc is mounted should be refused");
    };
    // The inside says why on its standard error; the build that it stopped
    // before anything ran.
    assert!(
        error.to_string().contains("stopped before it ran"),
        "{}",
        atomos_error::said(&error)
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
        self.run(&mut tree, commands, (environment, ROOM))
            .map(|()| tree)
    }
}

/// What the last run's programs made, laid in the tree on disk: it reaches
/// the tree staged before the next run, from the image (Q-308: their upper
/// layer was a tmpfs, gone with them), so the next run lays it there.
fn laid_on_disk(sandbox: &Sandbox, image: &mut Rootfs) {
    sandbox
        .run(image, &shell("true"), (&path_only(), ROOM))
        .unwrap_or_else(|error| panic!("the next run: {}", atomos_error::said(&error)));
}

/// A sandbox of its own in `work`, beside any others there.
fn sandbox_in(work: &Path) -> Sandbox {
    sandbox_with(work, &pool_of(work))
}

/// A sandbox among the others in `work`, keeping its packages in `packages`.
fn sandbox_with(work: &Path, packages: &Path) -> Sandbox {
    Sandbox::with_helper(
        work,
        packages,
        std::env::current_exe().expect("this binary"),
        SENTINEL,
    )
    .expect("a sandbox of its own")
}

/// The pool of packages of the sandboxes in `work`, beside it rather than
/// in it: `work` is the sandboxes' directory, whose every directory no
/// build holds is cleared.
fn pool_of(work: &Path) -> PathBuf {
    work.with_extension("packages")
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
        sandbox.ran(with_a_shell(), &shell(&script), &path_only())
    };
    let (one, other) = std::thread::scope(|scope| {
        let one = scope.spawn(atomos_testkit::heard::inherited(|| run("one", "other")));
        let other = scope.spawn(atomos_testkit::heard::inherited(|| run("other", "one")));
        (one.join(), other.join())
    });
    let one = one
        .expect("a thread")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let other = other
        .expect("a thread")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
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

/// Two builds sharing a package cache: each is handed packages of its own,
/// so their programs run at once and neither sees what the other's left --
/// nothing shared is in any tree, so no build waits for another (M15.28).
fn each_its_own(work: &Path) {
    let packages = work.join("packages");
    std::fs::create_dir_all(&packages).expect("a package cache");
    let beside = work.join("sandboxes");
    // Each marks where its packages are handed over, waits for the other to
    // have started, and fails if it finds the other's mark.
    let started = work.join("started");
    std::fs::create_dir_all(&started).expect("a directory");
    let run = |mark: &str| {
        let script = format!(
            "cd /var/cache/atomos/packages && test ! -e mine && touch mine && sleep 1 \
             && test -e mine && rm mine && echo {mark} > /ran"
        );
        sandbox_with(&beside, &packages).ran(with_a_shell(), &shell(&script), &path_only())
    };
    let (one, other) = std::thread::scope(|scope| {
        let one = scope.spawn(atomos_testkit::heard::inherited(|| run("one")));
        let other = scope.spawn(atomos_testkit::heard::inherited(|| run("other")));
        (one.join(), other.join())
    });
    let one = one
        .expect("a thread")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let other = other
        .expect("a thread")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(one.read("/ran"), Some(&b"one\n"[..]));
    assert_eq!(other.read("/ran"), Some(&b"other\n"[..]));
    // The cache is the person building's alone, as the sandbox's own
    // directory is.
    assert_eq!(
        std::fs::metadata(&packages)
            .map(
                |metadata| std::os::unix::fs::PermissionsExt::mode(&metadata.permissions())
                    & 0o7777
            )
            .ok(),
        Some(0o700)
    );
}

/// Q-103: what the programs leave where the packages are handed over goes
/// with the build, cached or not, and the mount point the sandbox had to
/// make for it goes too -- so the image is the same either way, and has none
/// of it.
fn downloads_nowhere(work: &Path) {
    let packages = work.join("packages");
    let script = "echo deb > /var/cache/atomos/packages/one.deb \
                  && mkdir /var/cache/atomos/packages/partial";
    let cached = sandbox_with(&work.join("cached"), &packages)
        .ran(with_a_shell(), &shell(script), &path_only())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let fresh = sandbox_in(&work.join("fresh"))
        .ran(with_a_shell(), &shell(script), &path_only())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));

    for tree in [&cached, &fresh] {
        let var: Vec<&String> = tree
            .entries()
            .keys()
            .filter(|path| *path == "var" || path.starts_with("var/"))
            .collect();
        assert!(var.is_empty(), "the image had no /var, and has {var:?}");
    }
    assert_eq!(
        cached.entries().keys().collect::<Vec<_>>(),
        fresh.entries().keys().collect::<Vec<_>>(),
        "the same tree whether a cache was used"
    );
    // What the programs were handed was the build's own, gone with it: the
    // cache keeps packages in its pool, which no program sees.
    assert!(
        std::fs::read_dir(&packages).map_or(true, |mut entries| entries
            .all(|entry| entry.is_ok_and(|entry| entry.file_name() == "pool"))),
        "what the programs left is no part of the shared cache"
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

/// The file this process was started from, replaced as a package manager
/// replaces it: another program written beside it and renamed over it.
fn replace_this_program() {
    let program = std::env::current_exe().expect("this program's path");
    let another = program.with_extension("another");
    atomos_testkit::executable::write(&another, ANOTHER_PROGRAM, 0o755);
    moved(
        Name::path(&another),
        Name::path(&program),
        Existing::Replaced,
    )
    .expect("another program in this one's place");
}

/// A sandbox whose program is replaced on disk once its outermost part runs
/// -- an upgrade of atomos while a build runs, or a test's copy of it put in
/// place again by the next test -- runs to its end: each part starts the
/// next from the program the kernel holds, not from the path, which names
/// another program now, or, as the process's own link reads it,
/// `<path> (deleted)`.
fn replaced_while_it_runs(work: &Path) {
    let program = work.join("program");
    atomos_testkit::executable::write(
        &program,
        std::fs::read(std::env::current_exe().expect("this binary")).expect("this binary, read"),
        0o755,
    );
    let sandbox = Sandbox::with_helper(
        work.join("sandboxes"),
        work.join("packages"),
        &program,
        REPLACED,
    )
    .expect("a sandbox of its own");
    let produced = sandbox
        .ran(
            with_a_shell(),
            &[vec![
                "/usr/bin/busybox".to_owned(),
                "sh".to_owned(),
                "-c".to_owned(),
                "echo ran > /etc/marker".to_owned(),
            ]],
            &path_only(),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        produced.read("/etc/marker").expect("the file it wrote"),
        b"ran\n"
    );
    assert_eq!(
        std::fs::read(&program).expect("the program in its place"),
        ANOTHER_PROGRAM.as_bytes(),
        "the program was replaced while the sandbox ran"
    );
}

/// A build, in a process of its own: its program replaced first, then a
/// sandbox made by [`Sandbox::new`] -- the shipped program's way, which
/// starts the outermost part itself -- and a program run in it. Succeeds
/// where what the program wrote came back, and says why it did not.
#[expect(
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn built_replaced(work: &Path) -> ExitCode {
    replace_this_program();
    let ran = Sandbox::new(work.join("sandboxes"), work.join("packages")).and_then(|sandbox| {
        sandbox.ran(
            with_a_shell(),
            &[vec![
                "/usr/bin/busybox".to_owned(),
                "sh".to_owned(),
                "-c".to_owned(),
                "echo ran > /etc/marker".to_owned(),
            ]],
            &path_only(),
        )
    });
    match ran {
        Ok(produced) if produced.read("/etc/marker") == Some(&b"ran\n"[..]) => ExitCode::SUCCESS,
        Ok(_) => {
            eprintln!("the sandbox ran, and what the program wrote did not come back");
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("{}", atomos_error::said(&error));
            ExitCode::FAILURE
        }
    }
}

/// A build whose program is replaced on disk before it makes its sandbox
/// -- what the effect stage did to every build beside the next test's
/// start, and what an upgrade does to one that runs (2026-12-17) -- starts
/// the sandbox all the same: [`Sandbox::new`] starts its outermost part
/// from the program the kernel holds, where the path names another
/// program now, or, as the process's own link reads it, `<path> (deleted)`.
fn replaced_before_the_sandbox(work: &Path) {
    let program = work.join("program");
    atomos_testkit::executable::write(
        &program,
        std::fs::read(std::env::current_exe().expect("this binary")).expect("this binary, read"),
        0o755,
    );
    let built = atomos_testkit::run::command(&program)
        .arg(BUILD_REPLACED)
        .arg(work)
        .output()
        .expect("the build starts");
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    assert_eq!(
        std::fs::read(&program).expect("the program in its place"),
        ANOTHER_PROGRAM.as_bytes(),
        "the program was replaced before the sandbox was made"
    );
}

/// A program the image does not have: the step says it could not be started,
/// not that the sandbox stopped before it tried.
fn not_there(work: &Path) {
    let Err(error) = sandbox_in(work).ran(
        with_a_shell(),
        &[vec!["/usr/bin/not-in-this-image".to_owned()]],
        &path_only(),
    ) else {
        panic!("a program that is not there cannot have run");
    };
    let said = atomos_error::said(&error);
    assert!(said.contains("/usr/bin/not-in-this-image"), "{said}");
    assert!(said.contains("could not be started"), "{said}");
    assert!(!said.contains("stopped before"), "{said}");
}

/// This machine runs the sandbox (the harness skips otherwise), so it says it
/// is ready -- and the sandbox a build has when it has none says it is not.
fn ready(work: &Path) {
    use atomos_modulekit::sandbox::Sandbox as _;
    sandbox_in(work)
        .ready()
        .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
    let refusal = atomos_modulekit::sandbox::Refusing
        .ready()
        .expect_err("no sandbox is not ready");
    assert!(
        refusal.0.contains("installs packages"),
        "{}",
        atomos_error::said(&refusal)
    );
}

/// Nothing under `/sys` is writable -- the cgroups the build runs in are not
/// there at all -- and the programs have no terminal to reach a person
/// through.
fn nothing_to_write_to_outside(work: &Path) {
    for shape in SHAPES {
        let produced = produced_in(
            shape,
            work,
            "set -e
             grep ' /sys' /proc/self/mounts | grep -v ' ro[, ]' > $OUT/writable || true
             if (echo x > /dev/tty) 2>/dev/null; then echo reached > $OUT/terminal; fi",
        )
        .unwrap_or_else(|error| panic!("{shape:?}: {}", atomos_error::said(&error)));
        let writable = String::from_utf8_lossy(produced.read("/writable").expect("written"));
        assert_eq!(writable, "", "{shape:?}: writable under /sys");
        assert!(
            produced.read("/terminal").is_none(),
            "{shape:?}: a terminal was reached"
        );
    }
}

/// A maintainer script that hangs, run past its stage's limit: the watchdog
/// ends it, names the package and the script, and the sandbox runs the next
/// program as if the run had failed any other way (decision 0051); and a
/// recipe's program, named by its command line (requirement M24.6;
/// technique: one hung program per sandbox; oracle: the watchdog's report
/// and the next run's result).
fn ended_past_its_limit(work: &Path) {
    let sandbox = Sandbox::with_helper(
        work,
        pool_of(work),
        std::env::current_exe().expect("this binary"),
        SENTINEL,
    )
    .expect("a sandbox of its own");
    a_script_ended_past_its_limit(&sandbox);
    a_recipe_ended_past_its_limit(&sandbox);
}

/// The limit of a stage whose program hangs: short, for the test's time,
/// and made to be passed. It counts from the program's word that it started
/// ([`begun_once_started`]).
const PASSED: atomos_modulekit::limit::Limit = atomos_modulekit::limit::Limit::seconds(1);

/// The limit of a stage that is to end: a step's, as every step of
/// atomos-engine's tests carries it (a module's step that builds a recipe
/// carries ten minutes and more). Counted from the stage's beginning, as a
/// build counts it, its span on the clock grows with the machine's load, and
/// a minute is far beyond what load draws a build of milliseconds out to.
const KEPT: atomos_modulekit::limit::Limit = atomos_modulekit::limit::Limit::minutes(1);

/// The word the hanging programs say once they run, before they hang.
const STARTED: &str = "started";

/// `run`, whose program says [`STARTED`] and then hangs, with its stage
/// begun once the program has said it: the limit counts the program's time
/// alone, and the sandbox's start, which a loaded machine draws out, is
/// waited for as the event it is (CONTRIBUTING §5d rule 45), never raced
/// by the limit. A program that never says it is ended all the same, its
/// stage begun when the wait for a start is over, and the test fails with
/// how the run ended and what it said.
fn begun_once_started<R: Send>(
    progress: &dyn atomos_engine::progress::Progress,
    run: impl FnOnce() -> Result<R, sandbox::Error> + Send,
) -> Result<R, sandbox::Error> {
    let log = atomos_testkit::heard::listen();
    std::thread::scope(|scope| {
        let running = scope.spawn(atomos_testkit::heard::inherited(run));
        let until = std::time::Instant::now() + atomos_testkit::timeout::Timeout::Start.duration();
        let started = log.awaited(|line| line.trim() == STARTED, until);
        progress.began(0);
        let ran = running
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
        assert!(
            started,
            "the program never said it started; the run {}; it said:\n{log}",
            ran.as_ref().map_or_else(
                |error| format!("failed: {}", atomos_error::said(error)),
                |_| "ended".to_owned()
            )
        );
        ran
    })
}

/// [`ended_past_its_limit`]'s maintainer script, in a run of packages.
fn a_script_ended_past_its_limit(sandbox: &Sandbox) {
    use atomos_engine::progress::Silent;
    use atomos_engine::watchdog::{self, Bound, Running};

    let hangs = shell(&format!(
        "mkdir -p /var/lib/dpkg/info
         printf '#!/bin/sh\\necho {STARTED}\\nbusybox sleep 600\\n' > /var/lib/dpkg/info/demo.postinst
         chmod 755 /var/lib/dpkg/info/demo.postinst
         /var/lib/dpkg/info/demo.postinst configure"
    ));
    let mut image = with_a_shell();
    let bounds = [Bound {
        what: "step \"Install demo\" (module demo)".to_owned(),
        limit: PASSED,
    }];
    let started = std::time::Instant::now();
    let (ran, overran) = watchdog::within(&bounds, (&Silent, sandbox), None, |progress| {
        begun_once_started(progress, || {
            sandbox.run(&mut image, &hangs, (&path_only(), ROOM))
        })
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
        .run(&mut image, &shell("touch /after"), (&path_only(), ROOM))
        .unwrap_or_else(|error| panic!("the next run: {}", atomos_error::said(&error)));
    assert!(image.exists("/after"), "the next run runs");
}

/// [`ended_past_its_limit`]'s recipe (requirement M24.6, the watchdog's one
/// place a run starts kept for both sandboxes): a program that hangs is
/// ended at its limit and named by its command line, and the next build in
/// the same sandbox builds, held to a step's limit as any build is.
fn a_recipe_ended_past_its_limit(sandbox: &Sandbox) {
    use atomos_engine::progress::Silent;
    use atomos_engine::watchdog::{self, Bound, Running};

    let root = with_a_shell();
    let environment = path_only();
    let recipe_built_by = |commands: &[Vec<String>]| {
        let recipe = Recipe {
            root: &root,
            sources: &[],
            declared: &BTreeMap::new(),
        };
        sandbox.build(&recipe, commands, &environment)
    };
    let bounds = |limit| {
        [Bound {
            what: "step \"Build demo\" (module demo)".to_owned(),
            limit,
        }]
    };
    let hangs = shell(&format!("echo {STARTED}; exec busybox sleep 600"));
    let started = std::time::Instant::now();
    let (built, overran) =
        watchdog::within(&bounds(PASSED), (&Silent, sandbox), None, |progress| {
            begun_once_started(progress, || recipe_built_by(&hangs))
        });
    let took = started.elapsed();
    assert!(built.is_err(), "a build whose programs were killed fails");
    assert!(
        took < std::time::Duration::from_secs(60),
        "ended in {took:?}"
    );
    let overran = overran.expect("past its limit");
    assert!(
        matches!(&overran.running, Running::Program { command, .. } if command.contains("sleep 600")),
        "{overran}"
    );
    let (after, overran) = watchdog::within(&bounds(KEPT), (&Silent, sandbox), None, |progress| {
        progress.began(0);
        recipe_built_by(&shell("echo after > /out/after"))
    });
    assert!(overran.is_none(), "within its limit");
    let after =
        after.unwrap_or_else(|error| panic!("the next build: {}", atomos_error::said(&error)));
    assert_eq!(
        after.read("/after"),
        Some(&b"after\n"[..]),
        "the next build builds"
    );
}

/// A tree of the range's ids, made through the sandbox's own mapping and
/// left where no sandbox wards it -- what a build killed together with its
/// warden leaves -- with a directory nobody may enter, an overlay's `work`,
/// and a link out of it: taken away whole by this binary asked as the
/// harness asks `atomos` (`__sandbox <path> take-away`), which the person
/// building could not, and nothing the link leads to is touched.
fn taken_away_whoever_owns_it(work: &Path) {
    use std::os::unix::fs::MetadataExt as _;

    let beside = work.join("sandboxes");
    let sandbox = sandbox_in(&beside);
    let mut image = with_a_shell();
    sandbox
        .run(&mut image, &shell(OWNED_BY_THE_RANGE), (&path_only(), ROOM))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    laid_on_disk(&sandbox, &mut image);
    let Ok([kept]) = <[PathBuf; 1]>::try_from(directories(&beside)) else {
        panic!("one sandbox, one directory");
    };
    let left = work.join("left");
    moved(
        Name::path(&kept.join("root/base")),
        Name::path(&left),
        Existing::Replaced,
    )
    .expect("the tree out of its sandbox");
    drop(sandbox);
    let closed = left.join("overlay/work");
    std::fs::create_dir_all(closed.join("inside")).expect("a directory");
    set_mode(&closed, 0o000);
    let outside = outside(work);
    std::os::unix::fs::symlink(&outside, left.join("out")).expect("a link out");

    let netif = left.join("run/systemd/netif");
    assert_ne!(
        std::fs::symlink_metadata(&netif).expect("kept").uid(),
        atomos_syscall::process::getuid().as_raw(),
        "the directory is an id's of the range, or this proves less"
    );
    assert_eq!(
        std::fs::remove_file(netif.join("state"))
            .expect_err("the person building may not")
            .kind(),
        std::io::ErrorKind::PermissionDenied
    );
    let taken = take_away_asked(&left, false);
    assert!(
        taken.status.success(),
        "{}: {}",
        taken.status,
        String::from_utf8_lossy(&taken.stderr)
    );
    assert!(left.symlink_metadata().is_err(), "the tree is gone");
    untouched(&outside);
    // And asked again, there is nothing to take away.
    let again = take_away_asked(&left, false);
    assert!(again.status.success(), "{}", again.status);
}

/// A build killed while its programs run -- a stopped gate, `timeout`'s
/// `SIGKILL` -- runs no `Drop`: its programs end with it, its warden takes
/// its directory away, the tree of the range's ids in it, and ends too.
/// Watched by a process of its own that every process the build leaves is
/// handed to ([`witness`]), so that the end of each is an event waited for.
fn killed_leaves_nothing(work: &Path) {
    let beside = work.join("sandboxes");
    let witnessed = atomos_testkit::run::Run::new(std::env::current_exe().expect("this binary"))
        .args([WITNESS.as_ref(), beside.as_os_str()])
        .timeout(atomos_testkit::timeout::Timeout::Start)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&witnessed.stdout),
        String::from_utf8_lossy(&witnessed.stderr)
    );
    assert!(witnessed.status.success(), "{}: {said}", witnessed.status);
    assert!(said.contains("the build was killed"), "{said}");
    let left: Vec<String> = std::fs::read_dir(&beside)
        .expect("the sandboxes' directory")
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(left, ["lock"], "only the lock beside them all is left");
}

/// The build [`killed_leaves_nothing`] kills: a sandbox in `beside` that has
/// run once, leaving a tree of the range's ids, and runs a program that
/// sleeps -- killed, `SIGKILL` by itself, once the program says it runs.
#[expect(
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn killed_build(beside: &Path) -> ExitCode {
    let log = atomos_testkit::heard::listen();
    let sandbox = sandbox_in(beside);
    let mut image = with_a_shell();
    if let Err(error) = sandbox.run(&mut image, &shell(OWNED_BY_THE_RANGE), (&path_only(), ROOM)) {
        eprintln!("{}", atomos_error::said(&error));
        return ExitCode::FAILURE;
    }
    std::thread::scope(|scope| {
        scope.spawn(atomos_testkit::heard::inherited(|| {
            let _ = sandbox.run(
                &mut image,
                &shell(&format!("echo {STARTED}; exec busybox sleep 600")),
                (&path_only(), ROOM),
            );
        }));
        let until = std::time::Instant::now() + atomos_testkit::timeout::Timeout::Start.duration();
        if log.awaited(|line| line.trim() == STARTED, until) {
            let own = atomos_syscall_process::process::Pid::from_child(std::process::id())
                .expect("this process's ID");
            let _ = atomos_syscall_process::process::kill_process(
                own,
                atomos_syscall_process::process::Signal::KILL,
            );
        }
        eprintln!("the program never said it started, or this build outlived SIGKILL");
        std::process::exit(1);
    })
}

/// [`killed_build`] started, and every process it leaves waited for to its
/// end: this process is the reaper of its orphans, so the warden and
/// anything else it left running are handed here as the build ends. Says
/// how the build ended and how many it left; succeeds where it was killed.
#[expect(
    clippy::print_stderr,
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn witness(beside: &Path) -> ExitCode {
    use std::os::unix::process::ExitStatusExt as _;

    use atomos_syscall_process::process::{WaitId, WaitIdOptions, waitid};

    if let Err(error) = atomos_syscall_process::process::set_child_subreaper() {
        eprintln!(
            "this process could not be the reaper of orphans: {}",
            atomos_error::said(&error)
        );
        return ExitCode::FAILURE;
    }
    let ended = atomos_testkit::run::command(std::env::current_exe().expect("this binary"))
        .arg(KILLED)
        .arg(beside)
        .status();
    let mut left = 0u32;
    while waitid(WaitId::All, WaitIdOptions::EXITED).is_ok() {
        left += 1;
    }
    match ended {
        Ok(status)
            if status.signal() == Some(atomos_syscall_process::process::Signal::KILL.as_raw()) =>
        {
            println!("the build was killed, and left {left} processes, each waited for");
            if left == 0 {
                eprintln!("the build left no warden");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Ok(status) => {
            eprintln!("the build was not killed: it ended {status}");
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("the build did not start: {}", atomos_error::said(&error));
            ExitCode::FAILURE
        }
    }
}

/// This binary asked to take `path` away as the harness asks `atomos`,
/// under `no_new_privs` where `unmappable`: how it ended and what it said.
fn take_away_asked(path: &Path, unmappable: bool) -> std::process::Output {
    let this = std::env::current_exe().expect("this binary");
    let run = if unmappable {
        atomos_testkit::run::Run::new(atomos_testkit::run::SETPRIV)
            .args(["--no-new-privs".as_ref(), this.as_os_str()])
    } else {
        atomos_testkit::run::Run::new(&this)
    };
    run.args([SENTINEL.as_ref(), path.as_os_str(), "take-away".as_ref()])
        .timeout(atomos_testkit::timeout::Timeout::Start)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// A run's first process whose starter was killed before it could be made
/// to end with it -- the moment `PR_SET_PDEATHSIG` leaves open -- runs
/// nothing: its commands all there, and the pipe they came on hung up, it
/// ends saying so. The commands framed as the sandbox frames them: their
/// length, eight bytes little-endian, and then them.
fn a_first_process_left_runs_nothing(work: &Path) {
    use std::io::Write as _;
    let commands = format!("[[\"{SHELL}\",\"true\"]]");
    let mut handed = u64::try_from(commands.len())
        .expect("a length")
        .to_le_bytes()
        .to_vec();
    handed.extend_from_slice(commands.as_bytes());
    // All of it in the pipe, and the pipe's writer gone, before the process
    // starts: the starter that was killed.
    let (reader, mut writer) = std::io::pipe().expect("a pipe");
    writer.write_all(&handed).expect("handed");
    drop(writer);
    let child = atomos_testkit::run::command(std::env::current_exe().expect("this binary"))
        .args([SENTINEL.as_ref(), work.as_os_str(), ";;".as_ref()])
        .stdin(reader)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("started");
    let in_time = atomos_testkit::run::ended(&child, atomos_testkit::timeout::Timeout::Start)
        .expect("waited for");
    let ended = child.wait_with_output().expect("its end");
    assert!(in_time, "it ended at once");
    let said = String::from_utf8_lossy(&ended.stderr);
    assert!(!ended.status.success(), "{said}");
    assert!(
        said.contains("the part of the sandbox that started this one is gone"),
        "{said}"
    );
}

/// A build killed together with its warden -- the whole group sent
/// `SIGKILL` -- leaves its directory: the sandbox, dropped with its warden
/// gone, says so to the log and leaves it, and the next build to start
/// takes it away, the tree of the range's ids in it, through a warden of
/// its own.
fn its_warden_killed(work: &Path) {
    let log = atomos_testkit::heard::listen();
    let beside = work.join("sandboxes");
    let sandbox = sandbox_in(&beside);
    let mut image = with_a_shell();
    sandbox
        .run(&mut image, &shell(OWNED_BY_THE_RANGE), (&path_only(), ROOM))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    laid_on_disk(&sandbox, &mut image);
    let Ok([kept]) = <[PathBuf; 1]>::try_from(directories(&beside)) else {
        panic!("one sandbox, one directory");
    };
    // Its warden, found by descent: the one process of this test's started
    // to ward the sandbox's directory, a child that waits until it is told.
    let kept_said = kept.to_string_lossy().into_owned();
    let wardens: Vec<u32> = processes()
        .into_iter()
        .filter(|(_, words)| words.ends_with(&[kept_said.clone(), "ward".to_owned()]))
        .map(|(process, _)| process)
        .collect();
    let [warden] = wardens[..] else {
        panic!("one warden, not {wardens:?}");
    };
    let pid = atomos_syscall_process::process::Pid::from_child(warden).expect("an ID");
    let held =
        atomos_syscall::process::pidfd_open(pid, atomos_syscall::process::PidfdFlags::empty())
            .expect("the warden, held");
    atomos_syscall::process::pidfd_send_signal(
        &held,
        atomos_syscall_process::process::Signal::KILL,
    )
    .expect("killed");
    drop(sandbox);
    assert!(
        kept.join("root/base/run/systemd/netif").exists(),
        "left behind"
    );
    let heard = log.heard();
    assert!(
        heard.iter().any(|(_, line)| line.starts_with(
            "the sandbox's directory was not taken away, and the next build clears it: "
        ) && line.contains("the warden could not take it away")),
        "{heard:?}"
    );
    let next = sandbox_in(&beside);
    assert!(!kept.exists(), "the next build cleared it");
    drop(next);
    assert!(directories(&beside).is_empty(), "and took its own with it");
}
