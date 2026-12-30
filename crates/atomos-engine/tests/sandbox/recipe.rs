// SPDX-License-Identifier: Apache-2.0

//! A recipe's sandbox (roadmap M24.6): one id, a read-only
//! root, one output directory -- what only that shape has, beside the
//! boundary breakers both shapes run in `sandbox.rs`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use atomos_engine::sandbox::{self, SENTINEL, Sandbox};
use atomos_modulekit::facility::{Declared, Recipe, Source};
use atomos_modulekit::rootfs::{Content, Entry, Owner, Rootfs};

use super::{
    ROOM, directories, laid_on_disk, path_only, pool_of, recipe_built, sandbox_in, shell,
    with_a_shell,
};

/// M24.6, the owner's requirement that a build runs under `no_new_privs`
/// (roadmap M24.6; technique: the requirement's own scenario; oracle:
/// `user_namespaces(7)`, a map of one line, the builder's id): a thread with
/// `no_new_privs` set builds a recipe whose program reads its source and
/// reports its namespace -- one id mapped, `setgroups` denied -- where the
/// package path's sandbox, from the same thread, is refused before anything
/// is written (decision 0055's helpers run without their privilege there).
/// A directory it closed to its owner goes all the same: its warden, given
/// the builder's own id there, takes the sandbox's directory away.
pub(super) fn a_recipe_under_no_new_privs(work: &Path) {
    let (built, refused) = std::thread::scope(|scope| {
        scope
            .spawn(|| {
                atomos_syscall::thread::set_no_new_privs(true)
                    .expect("no_new_privs on this thread");
                assert!(atomos_syscall::thread::no_new_privs().expect("asked"));
                let built = recipe_built(
                    work,
                    "set -e
                     cat /source/source.txt > /destination/copied
                     cat /proc/self/uid_map > /destination/uid_map
                     cat /proc/self/gid_map > /destination/gid_map
                     cat /proc/self/setgroups > /destination/setgroups
                     busybox id -u > /destination/uid
                     mkdir /build/shut; echo x > /build/shut/file; chmod 0 /build/shut",
                    &BTreeMap::new(),
                );
                let mut tree = with_a_shell();
                let refused = sandbox_in(work).run(&mut tree, &shell("true"), (&path_only(), ROOM));
                (built, refused)
            })
            .join()
            .expect("a thread")
    });
    let built = built.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let text = |path: &str| String::from_utf8_lossy(built.read(path).expect(path)).into_owned();
    assert_eq!(text("/copied"), "the source\n");
    let own = |id: u32| vec!["0".to_owned(), id.to_string(), "1".to_owned()];
    let fields =
        |map: &str| -> Vec<String> { text(map).split_whitespace().map(str::to_owned).collect() };
    assert_eq!(
        fields("/uid_map"),
        own(atomos_syscall::process::geteuid().as_raw())
    );
    assert_eq!(
        fields("/gid_map"),
        own(atomos_syscall::process::getegid().as_raw())
    );
    assert_eq!(text("/setgroups").trim(), "deny");
    assert_eq!(text("/uid").trim(), "0", "the builder is root in there");
    assert!(
        matches!(
            refused,
            Err(sandbox::Error::Unready(sandbox::Unready::NoNewPrivileges))
        ),
        "the package path's sandbox under no_new_privs: {refused:?}"
    );
    assert!(
        directories(work).is_empty(),
        "taken away under no_new_privs, what was closed to its owner too"
    );
}

/// A recipe's program cannot give a file away (requirement M24.6, a chown
/// to a foreign id fails by construction; M24.6: owners are the
/// recipe's data; technique: one case per call, the owner and the group;
/// oracle: `user_namespaces(7)`, an unmapped id is `EINVAL`): `chown` and
/// `chgrp` to an id the namespace does not map fail, so the build does,
/// while giving it to root -- the builder -- is no change at all.
pub(super) fn a_recipe_gives_nothing_away(work: &Path) {
    let built = recipe_built(
        work,
        "set -e
         echo x > /destination/kept
         chown 0:0 /destination/kept",
        &BTreeMap::new(),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(built.entry("/kept").expect("kept").owner, Owner::ROOT);
    for given in [
        "chown 1 /destination/f",
        "chgrp 42 /destination/f",
        "chown 65534:65534 /destination/f",
    ] {
        let error = built_in_a_fresh(work, &format!("set -e\necho x > /destination/f\n{given}"))
            .expect_err(given);
        let said = atomos_error::said(&error);
        // Said with what the programs held of their step's room (Q-308).
        let sandbox::Error::Held { failed, .. } = error else {
            panic!("{given}: said without its room: {said}");
        };
        assert!(
            matches!(*failed, sandbox::Error::Refused { .. }) && said.contains("Invalid argument"),
            "{given}: {said}"
        );
    }
}

/// [`recipe_built`], with no declaration, in a directory of its own under `work`.
fn built_in_a_fresh(work: &Path, script: &str) -> Result<Rootfs, sandbox::Error> {
    let fresh = tempfile::tempdir_in(work).expect("a directory");
    recipe_built(fresh.path(), script, &BTreeMap::new())
}

/// The recipe's root -- the toolchain -- is read-only to its programs and
/// mounted without set-ID files or devices; the build directory, the output
/// directory and `/tmp` are writable, and mounted without them too
/// (requirement M24.6, a read-only toolchain root; technique: one attempt
/// per place; oracle: `mount(2)`, `EROFS`, and the mount's options in
/// `/proc/self/mountinfo`).
pub(super) fn a_recipe_s_root_is_read_only(work: &Path) {
    let built = recipe_built(
        work,
        "for place in /usr/new /etc/hostname /new; do
           (echo x > $place) 2>>/destination/refused || echo \"$place: refused\" >> /destination/refused
         done
         echo x > /build/made && echo x > /tmp/made && echo x > /destination/made
         for point in / /source /build /destination /tmp; do
           awk -v p=\"$point\" '$5 == p { print $6; exit }' /proc/self/mountinfo > /destination/options-$(echo $point | tr / _)
         done",
        &BTreeMap::new(),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let text = |path: &str| String::from_utf8_lossy(built.read(path).expect(path)).into_owned();
    let refused = text("/refused");
    for place in ["/usr/new", "/etc/hostname", "/new"] {
        assert!(refused.contains(&format!("{place}: refused")), "{refused}");
    }
    assert!(refused.contains("Read-only file system"), "{refused}");
    assert_eq!(text("/made"), "x\n");
    for (point, writable) in [
        ("_", false),
        ("_source", true),
        ("_build", true),
        ("_destination", true),
        ("_tmp", true),
    ] {
        let options = text(&format!("/options-{point}"));
        let options: Vec<&str> = options.trim().split(',').collect();
        assert_eq!(options.contains(&"ro"), !writable, "{point}: {options:?}");
        for option in ["nosuid", "nodev"] {
            assert!(
                options.contains(&option),
                "{point}: {option} in {options:?}"
            );
        }
    }
}

/// What comes back of a recipe is its output directory and nothing else
/// (requirement M24.6, one output directory; technique: one
/// of each kind of thing a program
/// leaves; oracle: the paths the program wrote under `/destination`): a file, a
/// directory, a link and a second name, every one root's; what it wrote in
/// the build directory and `/tmp` is gone, and so is everything the build
/// laid out, from the sandbox's directory.
pub(super) fn only_the_output_comes_back(work: &Path) {
    let sandbox = sandbox_in(work);
    let root = with_a_shell();
    let recipe = Recipe {
        root: &root,
        sources: &[],
        declared: &BTreeMap::new(),
    };
    let built = sandbox
        .build(
            &recipe,
            &shell(
                "set -e
         echo scratch > /build/scratch; echo scratch > /tmp/scratch
         mkdir -p /destination/usr/bin
         echo program > /destination/usr/bin/tool
         chmod 755 /destination/usr/bin/tool
         ln /destination/usr/bin/tool /destination/usr/bin/other
         ln -s tool /destination/usr/bin/link",
            ),
            (&path_only(), ROOM),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let paths: Vec<&str> = built.entries().keys().map(String::as_str).collect();
    assert_eq!(
        paths,
        [
            "usr",
            "usr/bin",
            "usr/bin/link",
            "usr/bin/other",
            "usr/bin/tool"
        ]
    );
    assert_eq!(
        built.entry("/usr/bin/other").expect("there").content,
        Content::File(b"program\n".to_vec()),
        "of two names for one file, the one first in path order is the file"
    );
    assert_eq!(
        built.entry("/usr/bin/tool").expect("there").content,
        Content::HardLink("usr/bin/other".to_owned())
    );
    assert_eq!(
        built.entry("/usr/bin/link").expect("there").content,
        Content::Symlink("tool".to_owned())
    );
    assert!(
        built
            .entries()
            .values()
            .all(|entry| entry.owner == Owner::ROOT),
        "every path root's"
    );
    let Ok([kept]) = <[PathBuf; 1]>::try_from(directories(work)) else {
        panic!("one sandbox, one directory");
    };
    assert!(
        !kept.join("recipe").exists(),
        "nothing of the build is left"
    );
    drop(sandbox);
}

/// The run's job server outlives every sandbox that builds on it (roadmap
/// M15.122, the coordinator's note of 2026-12-30 21:35; technique: state
/// transition -- the run's pool made in the sandboxes' directory, held while
/// a sandbox is made there, clears what no build holds, builds and is
/// dropped, three times over, then let go; oracle: the specification,
/// REQ-BUILD-782 and REQ-BUILD-783 -- the pool's pipe is bound at every
/// build, its directory one of its own beside theirs that none clears while
/// it lives, and what a killed run's pool left is cleared as a killed
/// build's is).
pub(super) fn the_run_s_pool_outlives_every_sandbox_that_builds_on_it(work: &Path) {
    let left = work.join(".jobserver-of-a-killed-run");
    std::fs::create_dir_all(&left).expect("made");
    std::fs::write(left.join("lock"), b"").expect("written");
    let pool = atomos_engine::jobs::of_the_run(work)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let place = pool.path().parent().map(Path::to_path_buf);
    assert_eq!(place.as_deref().and_then(Path::parent), Some(work));
    let root = with_a_shell();
    let recipe = Recipe {
        root: &root,
        sources: &[],
        declared: &BTreeMap::new(),
    };
    for build in ["first", "second", "third"] {
        let sandbox = sandbox_in(work);
        assert!(!left.exists(), "{build}");
        let built = sandbox
            .build(
                &recipe,
                &shell("set -e; test -p /run/jobserver; echo bound > /destination/bound"),
                (&path_only(), ROOM),
            )
            .unwrap_or_else(|error| panic!("{build}: {}", atomos_error::said(&error)));
        assert_eq!(
            built.entry("/bound").map(|entry| &entry.content),
            Some(&Content::File(b"bound\n".to_vec())),
            "{build}"
        );
        drop(sandbox);
        assert!(pool.path().exists(), "{build}: {}", pool.path().display());
    }
    drop(pool);
    assert!(place.is_some_and(|place| !place.exists()));
}

/// Owners and modes are the recipe's data (requirement M24.6, owners and
/// modes as data from the recipe; technique: decision table -- declared or
/// not, set-ID or not, a file or a directory, made or not; oracle: the
/// declarations and decision 0325): a declared path takes the owner and mode
/// declared, a directory its set-group-ID bit among them; a set-user-ID bit
/// a program set comes back without it; a file declared set-ID, or a
/// declaration of a path the programs did not make, refuses the build.
pub(super) fn owners_and_modes_are_declared(work: &Path) {
    let script = "set -e
                  mkdir -p /destination/usr/bin /destination/var/mail
                  echo program > /destination/usr/bin/tool
                  chmod 4755 /destination/usr/bin/tool";
    let declared = BTreeMap::from([
        (
            "/usr/bin/tool".to_owned(),
            Declared {
                owner: Owner::user(0, 42),
                mode: 0o750,
            },
        ),
        (
            "/var/mail".to_owned(),
            Declared {
                owner: Owner::user(0, 8),
                mode: 0o2775,
            },
        ),
    ]);
    let declaring = recipe_built(work, script, &declared)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let tool = declaring.entry("/usr/bin/tool").expect("there");
    assert_eq!((tool.owner, tool.mode), (Owner::user(0, 42), 0o750));
    let mail = declaring.entry("/var/mail").expect("there");
    assert_eq!((mail.owner, mail.mode), (Owner::user(0, 8), 0o2775));

    let undeclared = built_in_a_fresh(work, script)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        undeclared.entry("/usr/bin/tool").expect("there").mode,
        0o755,
        "the bit a program set is not in the result"
    );

    let fresh = tempfile::tempdir_in(work).expect("a directory");
    let set_id = recipe_built(
        fresh.path(),
        script,
        &BTreeMap::from([(
            "/usr/bin/tool".to_owned(),
            Declared {
                owner: Owner::ROOT,
                mode: 0o4750,
            },
        )]),
    )
    .expect_err("declared set-user-ID");
    assert!(
        matches!(&set_id, sandbox::Error::DeclaredSetId { path, what }
            if path == "usr/bin/tool" && *what == "set-user-ID"),
        "{set_id:?}"
    );
    let fresh = tempfile::tempdir_in(work).expect("a directory");
    let unmade = recipe_built(
        fresh.path(),
        "true",
        &BTreeMap::from([(
            "/usr/bin/missing".to_owned(),
            Declared {
                owner: Owner::ROOT,
                mode: 0o755,
            },
        )]),
    )
    .expect_err("declared and not made");
    assert!(
        matches!(&unmade, sandbox::Error::Unmade { path } if path == "usr/bin/missing"),
        "{unmade:?}"
    );
}

/// A program may leave a directory its owner cannot read or enter -- mode
/// 0 -- in the output directory and in the build directory: the first is
/// read back as it is, with its mode, the second taken away, and the next
/// build in the same sandbox starts clean (requirement M24.6, the build
/// takes everything away with no namespace; technique: error guessing;
/// oracle: the modes the program set).
pub(super) fn closed_to_its_owner(work: &Path) {
    let sandbox = sandbox_in(work);
    let root = with_a_shell();
    let variables = path_only();
    let declared = BTreeMap::new();
    let recipe = Recipe {
        root: &root,
        sources: &[],
        declared: &declared,
    };
    let in_it = |script: &str| sandbox.build(&recipe, &shell(script), (&variables, ROOM));
    let built = in_it(
        "set -e
         mkdir /destination/closed /build/shut
         echo inside > /destination/closed/file; echo inside > /build/shut/file
         chmod 0 /destination/closed /build/shut",
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(built.entry("/closed").expect("there").mode, 0);
    assert_eq!(built.read("/closed/file"), Some(&b"inside\n"[..]));
    let again = in_it("set -e\ntest ! -e /build/shut\necho again > /destination/again")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let paths: Vec<&str> = again.entries().keys().map(String::as_str).collect();
    assert_eq!(paths, ["again"], "nothing of the build before");
    drop(sandbox);
    assert!(
        directories(work).is_empty(),
        "the sandbox's directory went with it"
    );
}

/// What a recipe cannot be laid with, or leaves that an image cannot
/// carry, refuses the build, saying where, and leaves nothing of it behind
/// (requirement M24.6, one build directory and one output; technique: error
/// guessing, one case each way; oracle: the path named, and the sandbox's
/// directory afterwards): a root whose `/tmp` is a link, which would put the
/// bind wherever it led; two sources of one name; and a pipe in the output
/// directory, refused as the package path refuses one.
pub(super) fn a_recipe_refuses_what_it_cannot_lay_or_carry(work: &Path) {
    let sandbox = sandbox_in(work);
    let mut linked = with_a_shell();
    linked.link("/tmp", "/etc").expect("linked");
    let root = with_a_shell();
    let source = Source {
        name: "twice.c",
        contents: b"int x;",
    };
    for (root, sources, refusal) in [
        (&linked, &[][..], "/tmp on the way there is not a directory"),
        (
            &root,
            &[source, source][..],
            "two sources are named \"twice.c\"",
        ),
    ] {
        let recipe = Recipe {
            root,
            sources,
            declared: &BTreeMap::new(),
        };
        let refused = sandbox
            .build(&recipe, &shell("true"), (&path_only(), ROOM))
            .expect_err(refusal);
        let said = atomos_error::said(&refused);
        assert!(
            matches!(refused, sandbox::Error::Io { .. }) && said.contains(refusal),
            "{said}"
        );
        let Ok([kept]) = <[PathBuf; 1]>::try_from(directories(work)) else {
            panic!("one sandbox, one directory");
        };
        assert!(
            !kept.join("recipe").exists(),
            "nothing laid is left: {refusal}"
        );
    }
    drop(sandbox);
    let piped = built_in_a_fresh(work, "mkfifo /destination/a-pipe").expect_err("a pipe");
    let said = atomos_error::said(&piped);
    assert!(
        said.contains("ran, and the sandbox failed afterwards")
            && said.contains("/a-pipe is a pipe"),
        "{said}"
    );
}

/// The output directory is read back as it is and leads nowhere: a link in
/// it, to an absolute path or to a directory, is kept verbatim and never
/// followed, and a second name across the boundary of `/destination` cannot be made
/// (requirement M24.6, one output directory; technique: error guessing --
/// the three ways out of a directory; oracle: `link(2)`'s `EXDEV` between
/// two mounts, and the links' own text).
pub(super) fn the_output_leads_nowhere(work: &Path) {
    let built = recipe_built(
        work,
        "set -e
         ln -s /etc/passwd /destination/absolute
         ln -s /source /destination/sources
         (ln /source/source.txt /destination/source) 2>/destination/refused || echo refused >> /destination/refused",
        &BTreeMap::new(),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let paths: Vec<&str> = built.entries().keys().map(String::as_str).collect();
    assert_eq!(
        paths,
        ["absolute", "refused", "sources"],
        "nothing followed"
    );
    assert_eq!(
        built.entry("/absolute").expect("there").content,
        Content::Symlink("/etc/passwd".to_owned())
    );
    assert_eq!(
        built.entry("/sources").expect("there").content,
        Content::Symlink("/source".to_owned())
    );
    let refused = String::from_utf8_lossy(built.read("/refused").expect("said")).into_owned();
    assert!(
        refused.to_lowercase().contains("cross-device link") && refused.ends_with("refused\n"),
        "{refused}"
    );
}

/// What a killed package run left, files under subordinate ids that only
/// its namespace can take away, is left where it is by a sandbox made
/// under `no_new_privs`, which can map none -- never a namespace that fails
/// halfway, and never the sandbox refused: it is made, builds a recipe, and
/// says the leftover as a warning of the catalogue, its path and how to
/// take it away; the next sandbox that can map the ids takes it away
/// (requirement M24.6, a build under `no_new_privs`; the coordinator's
/// ruling of 2026-12-23 on the review's finding 1; technique: state
/// transition -- left, kept and said under `no_new_privs`, cleared; oracle:
/// the warning's entry and text, the recipe's output, the leftover's
/// presence).
pub(super) fn left_behind_under_no_new_privs(work: &Path) {
    let killed = work.join("killed-1");
    let ran = sandbox_in(work);
    let mut tree = with_a_shell();
    ran.run(
        &mut tree,
        &shell("set -e; mkdir /given; echo x > /given/file; chown 1:1 /given"),
        (&path_only(), ROOM),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // What the run made reaches the tree on disk staged before the next run
    // (Q-308: the programs' upper layer was a tmpfs, gone with them): the
    // next run lays it there, under the range's ids, as a killed run would
    // have left it.
    laid_on_disk(&ran, &mut tree);
    let Ok([own]) = <[PathBuf; 1]>::try_from(directories(work)) else {
        panic!("one sandbox, one directory");
    };
    std::fs::create_dir(&killed).expect("a directory");
    atomos_syscall_process::replacement::moved(
        atomos_syscall_process::replacement::Name::path(&own.join("root")),
        atomos_syscall_process::replacement::Name::path(&killed.join("root")),
        atomos_syscall_process::replacement::Existing::Replaced,
    )
    .expect("its tree, as a kill leaves it");
    std::fs::write(killed.join("lock"), b"").expect("a lock nobody holds");
    drop(ran);
    assert!(
        std::fs::remove_dir_all(&killed).is_err(),
        "the leftover must be one only a namespace can take away, or this proves less"
    );

    let (said, built) = std::thread::scope(|scope| {
        scope
            .spawn(|| {
                atomos_syscall::thread::set_no_new_privs(true)
                    .expect("no_new_privs on this thread");
                // The pool every build shares, outside `work`, as every
                // sandbox has it (Q-307): a recipe's build reads none of it.
                let sandbox = Sandbox::with_helper(
                    work,
                    pool_of(work),
                    std::env::current_exe().expect("this binary"),
                    SENTINEL,
                )
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                let root = with_a_shell();
                let recipe = Recipe {
                    root: &root,
                    sources: &[],
                    declared: &BTreeMap::new(),
                };
                let built = sandbox.build(
                    &recipe,
                    &shell("echo built > /destination/built"),
                    (&path_only(), ROOM),
                );
                let asked: &dyn atomos_modulekit::sandbox::Sandbox = &sandbox;
                (asked.left_behind(), built)
            })
            .join()
            .expect("a thread")
    });
    let built = built.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        built.read("/built"),
        Some(&b"built\n"[..]),
        "the recipe builds"
    );
    let [said] = said.as_slice() else {
        panic!("one leftover, said once: {}", said.len());
    };
    assert_eq!(said.id(), "sandbox-leftover");
    let text = &said.text;
    for part in [
        format!("{} is left where it is", killed.display()),
        "the warden could not take it away".to_owned(),
        "no_new_privs is set".to_owned(),
        format!("`rm -rf {}`", killed.display()),
    ] {
        assert!(text.contains(&part), "{part:?} in {text}");
    }
    assert!(killed.join("root").exists(), "left where it is");

    let next = sandbox_in(work);
    let asked: &dyn atomos_modulekit::sandbox::Sandbox = &next;
    assert!(
        asked.left_behind().is_empty(),
        "nothing to say where it was taken away"
    );
    assert!(
        !killed.exists(),
        "taken away by a sandbox that can map its ids"
    );
    drop(next);
    assert!(directories(work).is_empty(), "nothing left");
}

/// M24.6, a recipe of the closed list built in this sandbox by its own
/// commands and variables -- the XDP program's, `env -C /source clang-<n>
/// ... -o /destination/<object>` -- as the facility's door hands them over: what its
/// program writes to the output comes back, and a program that fails is
/// refused, its failure named (requirement M24.6, a recipe built through the
/// module interface; oracle: the output, and the refusal naming the
/// program's failure). The door's own lines -- the holder named in the log,
/// the engine's `Sandbox::build` for a grant -- take a grant only the
/// module kit makes, which no test outside it reaches.
pub(super) fn a_shipped_recipe_builds_by_its_own_commands(work: &Path) {
    let recipe =
        atomos_modulekit::recipes::Recipe::XdpIngress(atomos_modulekit::recipes::XdpIngress {
            compiler: "clang-19",
            source: "s.c",
            object: "s.o",
        });
    let (commands, variables) = (recipe.commands().expect("its commands"), recipe.variables());
    // Its environment: a shell, `env` taking `-C` as coreutils' does, and a
    // compiler that writes what it is given to its last argument, the
    // object -- or fails.
    let root = |compiler: &str| {
        let mut root = with_a_shell();
        root.put(
            "/usr/bin/env",
            Entry::file("#!/bin/sh\ncd \"$2\" && shift 2 && exec \"$@\"\n", 0o755),
        )
        .expect("written");
        root.put("/usr/bin/clang-19", Entry::file(compiler, 0o755))
            .expect("written");
        root
    };
    let built_with = |compiler: &str| {
        let root = root(compiler);
        let declared = BTreeMap::new();
        let over = Recipe {
            root: &root,
            sources: &[Source {
                name: "s.c",
                contents: b"int x;\n",
            }],
            declared: &declared,
        };
        sandbox_in(work).build(&over, &commands, (&variables, ROOM))
    };
    let built = built_with("#!/bin/sh\nfor last; do :; done\ncat s.c > \"$last\"\n")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(built.read("/s.o"), Some(&b"int x;\n"[..]));
    let Err(error) = built_with("#!/bin/sh\nexit 3\n") else {
        panic!("a recipe whose program failed was built");
    };
    let said = atomos_error::said(&error);
    assert!(
        said.contains("clang-19") && said.contains("exit status: 3"),
        "{said}"
    );
}
