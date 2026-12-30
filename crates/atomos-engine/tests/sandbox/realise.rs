// SPDX-License-Identifier: Apache-2.0

//! A recipe's plan carried out in the recipe sandbox (roadmap M24.4): the
//! one executor, [`Sandbox::realise`], with `atomos-recipe-runner` taking
//! the steps inside.

use std::path::Path;

use atomos_engine::sandbox::{self, Access, Crate, Laid, Realisation, Realised, Release};
use atomos_modulekit::rootfs::{Content, Entry, Rootfs};
use atomos_recipe::outputs::Outputs;
use atomos_recipe::plan::{Plan, Step};
use atomos_recipe::system::Configuration;
use atomos_recipe::value::{Sha256, Word};

use super::{directories, sandbox_in, with_a_shell};

/// A gzip-compressed tar of `members` below the one top directory `top`,
/// each a path and its bytes.
fn archived(top: &str, members: &[(&str, &[u8])]) -> Vec<u8> {
    use atomos_archive::tar::{Format, Header, Writer};
    use atomos_archive_encoder::{Encoder, Encoding};
    use atomos_archive_methods::Gzip;
    let mut writer = Writer::new(Vec::new(), Format::Pax);
    let directory = format!("{top}/");
    writer
        .put(&Header::directory(directory.as_bytes()), &mut &[][..])
        .expect("the top directory");
    for (name, mut bytes) in members.iter().copied() {
        let name = format!("{top}/{name}");
        let header = Header {
            mode: 0o644,
            ..Header::file(name.as_bytes(), bytes.len() as u64)
        };
        writer.put(&header, &mut bytes).expect("a member");
    }
    let tar = writer.finish().expect("the tar");
    let mut gzip = Encoder::new(Encoding::Gzip(Gzip(1)), Vec::new()).expect("an encoder");
    std::io::Write::write_all(&mut gzip, &tar).expect("compressed");
    gzip.finish().expect("the gzip stream")
}

fn words(words: &[&str]) -> Vec<String> {
    words.iter().map(|word| (*word).to_owned()).collect()
}

/// A plan of `steps` and no variables.
fn plan(steps: Vec<Step>) -> Plan {
    Plan {
        environment: Vec::new(),
        steps,
        outputs: Outputs::default(),
        effective: None,
    }
}

/// A kernel's configuration as the line carries it, handed by its SHA-256.
const CONFIGURATION: &[u8] = b"CONFIG_A=y\n";

/// A certificate a kernel's modules are trusted by, handed by its SHA-256.
const CERTIFICATE: &[u8] = b"-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n";

/// The crate `itoa 1.0.15`, as crates.io serves one: `src/lib.rs` below
/// its folder, a tar inside gzip.
fn itoa() -> Vec<u8> {
    archived("itoa-1.0.15", &[("src/lib.rs", b"//! itoa\n")])
}

/// The SHA-256 of `bytes`, as a lock writes a checksum.
fn checksum_of(bytes: &[u8]) -> String {
    atomos_hexadecimal::encode(atomos_cryptography::digest::content(bytes))
}

/// `plan` realised in a sandbox in `work` on the shell's root, its release
/// `hello-1.0.tar.gz` holding `hello.txt`, the crate `itoa 1.0.15` pinned
/// by `pinned`, [`CONFIGURATION`] and [`CERTIFICATE`] beside them by their
/// SHA-256, an input laid at `/inputs/zlib` for linking, a compiler at
/// `/opt/cc` whose programs run, and `/tools` carried holding `kept`; a
/// tree laid over the root holding `/over/root.txt`, and one laid over the
/// input holding `/lib/libover.a`.
fn realised(work: &Path, plan: &Plan) -> Result<Realised, sandbox::Error> {
    realised_pinned(work, plan, &checksum_of(&itoa()))
}

/// [`realised`], the crate pinned by `pinned`.
fn realised_pinned(work: &Path, plan: &Plan, pinned: &str) -> Result<Realised, sandbox::Error> {
    realised_on(work, plan, &with_a_shell(), pinned)
}

/// [`realised_pinned`] on `root`.
fn realised_on(
    work: &Path,
    plan: &Plan,
    root: &Rootfs,
    pinned: &str,
) -> Result<Realised, sandbox::Error> {
    let tokens = tempfile::tempdir().expect("a directory");
    let pool = atomos_engine::jobs::Pool::own(tokens.path(), 2).expect("a job server");
    let (configuration, certificate) = (Sha256::of(CONFIGURATION), Sha256::of(CERTIFICATE));
    let (configured, certified) = (
        atomos_recipe_runner::handed(&configuration),
        atomos_recipe_runner::handed(&certificate),
    );
    let release = archived("hello-1.0", &[("hello.txt", b"hello\n")]);
    let itoa = itoa();
    let mut input = Rootfs::new();
    input
        .write("/lib/libz.a", b"!<arch>\n", 0o644)
        .expect("an input's file");
    input
        .put(
            "/bin/run",
            Entry::file(std::fs::read(super::SHELL).expect("a shell"), 0o755),
        )
        .expect("a program in a link input");
    let mut compiler = Rootfs::new();
    compiler
        .put(
            "/bin/busybox",
            Entry::file(std::fs::read(super::SHELL).expect("a shell"), 0o755),
        )
        .expect("a program in a run input");
    let mut tools = Rootfs::new();
    tools
        .write("/kept", b"from the pass before\n", 0o644)
        .expect("a carried file");
    let mut over_the_root = Rootfs::new();
    over_the_root
        .write("/over/root.txt", b"laid over the root\n", 0o644)
        .expect("a file laid over the root");
    let mut over_the_input = Rootfs::new();
    over_the_input
        .write("/lib/libover.a", b"laid over zlib\n", 0o644)
        .expect("a file laid over the input");
    let laid = [
        Laid {
            path: "/inputs/zlib",
            tree: &input,
            access: Access::Linked,
        },
        Laid {
            path: "/opt/cc",
            tree: &compiler,
            access: Access::Run,
        },
        Laid {
            path: "/tools",
            tree: &tools,
            access: Access::Carried,
        },
        Laid {
            path: "/",
            tree: &over_the_root,
            access: Access::Over,
        },
        Laid {
            path: "/inputs/zlib",
            tree: &over_the_input,
            access: Access::Over,
        },
    ];
    sandbox_in(work).realise(&Realisation {
        recipe: "hello",
        root,
        plan,
        release: Some("hello-1.0.tar.gz"),
        releases: &[
            Release {
                file: "hello-1.0.tar.gz",
                bytes: &release,
            },
            Release {
                file: &configured,
                bytes: CONFIGURATION,
            },
            Release {
                file: &certified,
                bytes: CERTIFICATE,
            },
        ],
        certificate: Some(certificate),
        crates: &[Crate {
            name: "itoa",
            version: "1.0.15",
            sha256: pinned.to_owned(),
            bytes: &itoa,
        }],
        laid: &laid,
        pool: &pool,
    })
}

/// Roadmap M24.4, the one executor (requirement: a plan's steps are taken
/// in the recipe sandbox in order -- the release unpacked into the source,
/// programs started without a shell, the runner's own steps in Rust -- and
/// the destination and each carried place read back, nothing else; a tree
/// laid over the root or over an input read where that one is;
/// technique: the requirement's own scenario, a plan of every kind of step
/// the sandbox can run without a compiler; oracle: the tree read back,
/// and `user_namespaces(7)`'s map of one line). Nothing is left in `work`.
pub(super) fn a_plan_is_carried_out(work: &Path) {
    let plan = plan(vec![
        Step::Run {
            directory: "/source".to_owned(),
            command: words(&["busybox", "cp", "hello.txt", "/destination/hello"]),
        },
        Step::Write {
            path: "/destination/written".to_owned(),
            lines: words(&["one", "two"]),
        },
        Step::Link {
            path: "/destination/link".to_owned(),
            target: "hello".to_owned(),
        },
        Step::Capture {
            directory: "/build".to_owned(),
            command: words(&["busybox", "cat", "/proc/self/uid_map"]),
            into: "/destination/uid_map".to_owned(),
        },
        Step::Run {
            directory: "/build".to_owned(),
            command: words(&["busybox", "cp", "/inputs/zlib/lib/libz.a", "/tools/libz.a"]),
        },
        Step::Capture {
            directory: "/build".to_owned(),
            command: words(&["/opt/cc/bin/busybox", "echo", "ran"]),
            into: "/destination/ran".to_owned(),
        },
        Step::Run {
            directory: "/build".to_owned(),
            command: words(&[
                "busybox",
                "cp",
                "/over/root.txt",
                "/inputs/zlib/lib/libover.a",
                "/tools",
            ]),
        },
        Step::Run {
            directory: "/crates/itoa-1.0.15".to_owned(),
            command: words(&[
                "busybox",
                "cp",
                ".cargo-checksum.json",
                "src/lib.rs",
                "/tools",
            ]),
        },
    ]);
    let realised =
        realised(work, &plan).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let text = |tree: &Rootfs, path: &str| {
        String::from_utf8_lossy(tree.read(path).unwrap_or_else(|| panic!("{path}"))).into_owned()
    };
    let destination = &realised.destination;
    assert_eq!(text(destination, "/hello"), "hello\n");
    assert_eq!(text(destination, "/written"), "one\ntwo\n");
    assert_eq!(
        text(destination, "/ran"),
        "ran\n",
        "a run input's program runs"
    );
    assert_eq!(
        destination.entry("/link").map(|entry| &entry.content),
        Some(&Content::Symlink("hello".to_owned()))
    );
    let map: Vec<String> = text(destination, "/uid_map")
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        map,
        vec![
            "0".to_owned(),
            atomos_syscall::process::geteuid().as_raw().to_string(),
            "1".to_owned()
        ],
        "one id"
    );
    let paths: Vec<&String> = destination.entries().keys().collect();
    assert_eq!(
        paths,
        ["hello", "link", "ran", "uid_map", "written"],
        "nothing else"
    );
    let tools = realised.carried.get("/tools").expect("the carried place");
    assert_eq!(text(tools, "/kept"), "from the pass before\n");
    assert_eq!(text(tools, "/libz.a"), "!<arch>\n");
    assert_eq!(text(tools, "/root.txt"), "laid over the root\n");
    assert_eq!(text(tools, "/libover.a"), "laid over zlib\n");
    // The pinned crate laid in its directory below /crates, with the
    // checksum file cargo reads a vendored crate by.
    assert_eq!(text(tools, "/lib.rs"), "//! itoa\n");
    assert_eq!(
        text(tools, "/.cargo-checksum.json"),
        format!(
            "{{\"files\":{{}},\"package\":\"{}\"}}",
            checksum_of(&itoa())
        )
    );
    assert!(realised.effective.is_none(), "no record held");
    assert!(directories(work).is_empty(), "nothing is left");
}

/// The machine's GNU make, with the loader and the C library it is linked
/// against, where Debian 13 lays them (`build-essential`, ci/tools.tsv).
const MAKE: [&str; 3] = [
    "/usr/bin/make",
    "/lib64/ld-linux-x86-64.so.2",
    "/lib/x86_64-linux-gnu/libc.so.6",
];

/// Verifies: REQ-BUILD-783. Technique: scenario -- the machine's GNU make
/// in a recipe's sandbox of two tokens, its two jobs meeting at a named
/// pipe, which neither can pass until the other has opened it. Oracle: the
/// pipe's own semantics (`fifo(7)`: an open for writing waits for a
/// reader) -- the line written comes through only where make ran both
/// jobs at once, by the tokens it took from the pool at the one path; one
/// after another, the first waits out its deadline and make fails. No
/// `-j` reaches make: the one a plan names is told over by the sandbox's
/// own `MAKEFLAGS`, and the jobs are the pool's.
pub(super) fn a_make_in_the_sandbox_runs_its_jobs_from_the_pool(work: &Path) {
    let mut root = with_a_shell();
    for path in MAKE {
        let bytes = std::fs::read(path)
            .unwrap_or_else(|error| panic!("{path}: {}", atomos_error::said(&error)));
        root.put(path, Entry::file(bytes, 0o755)).expect("written");
    }
    let mut plan = plan(vec![
        Step::Write {
            path: "/build/Makefile".to_owned(),
            lines: words(&[
                "all: written read",
                "written:",
                "\tbusybox timeout 60 busybox sh -c 'echo met > met'",
                "read:",
                "\tbusybox timeout 60 busybox cp met /destination/met",
            ]),
        },
        Step::Run {
            directory: "/build".to_owned(),
            command: words(&["busybox", "mkfifo", "met"]),
        },
        Step::Run {
            directory: "/build".to_owned(),
            command: words(&["make", "-s"]),
        },
        Step::Capture {
            directory: "/build".to_owned(),
            command: words(&["busybox", "stat", "-c", "%F", "/run/jobserver"]),
            into: "/destination/jobserver".to_owned(),
        },
        Step::Capture {
            directory: "/build".to_owned(),
            command: words(&["busybox", "sh", "-c", "echo \"$MAKEFLAGS\""]),
            into: "/destination/makeflags".to_owned(),
        },
    ]);
    plan.environment = vec![("MAKEFLAGS".to_owned(), "-j1".to_owned())];
    let realised = realised_on(work, &plan, &root, &checksum_of(&itoa()))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let destination = &realised.destination;
    assert_eq!(
        destination.read("/met"),
        Some(&b"met\n"[..]),
        "both jobs at once"
    );
    // The pool at its one path, as every program is told it.
    assert_eq!(destination.read("/jobserver"), Some(&b"fifo\n"[..]));
    assert_eq!(
        destination.read("/makeflags"),
        Some(&b"--jobserver-auth=fifo:/run/jobserver\n"[..])
    );
    assert!(directories(work).is_empty(), "nothing is left");
}

/// Roadmap M24.13, 02-buildpath2's first item (requirement: a kernel's
/// configuration and the certificate its modules are trusted by, laid
/// beside the releases by their SHA-256, are written inside the sandbox
/// where the plan says -- the configuration as the line carries it, then
/// the plan's switches -- and nothing else is; technique: the
/// requirement's own scenario, a plan of the kernel's two own steps;
/// oracle: the destination read back, its every path). Nothing is left in
/// `work`.
pub(super) fn a_kernel_s_files_are_written_as_handed(work: &Path) {
    let plan = plan(vec![
        Step::Certificate {
            path: "/destination/certs/modules.pem".to_owned(),
        },
        Step::Configure {
            path: "/destination/.config".to_owned(),
            configuration: Configuration {
                file: Word::try_from("a.config".to_owned()).expect("a word"),
                sha256: Sha256::of(CONFIGURATION),
                from: "a test's".to_owned(),
            },
            lines: words(&["CONFIG_B=m"]),
        },
    ]);
    let realised =
        realised(work, &plan).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let destination = &realised.destination;
    assert_eq!(
        destination.read("/certs/modules.pem"),
        Some(CERTIFICATE),
        "the certificate, as it was handed"
    );
    assert_eq!(
        destination.read("/.config"),
        Some(&b"CONFIG_A=y\nCONFIG_B=m\n"[..]),
        "the line's configuration, then the plan's switches"
    );
    let paths: Vec<&String> = destination.entries().keys().collect();
    assert_eq!(
        paths,
        [".config", "certs", "certs/modules.pem"],
        "nothing else"
    );
    assert!(directories(work).is_empty(), "nothing is left");
}

/// Roadmap M24.4 (requirement: the first step that fails ends the build,
/// named by its place in the plan, and a `link` input's programs do not
/// run -- it is laid `noexec`; technique: equivalence partitioning, a
/// program that fails, a program of a link input and a step that names no
/// program; oracle: the sandbox's refusal names the plan's step, and
/// `mount(2)`'s `MS_NOEXEC`, `EACCES`).
pub(super) fn a_failed_step_ends_the_plan(work: &Path) {
    for (case, failing, cause) in [
        (
            "a program that fails",
            words(&["busybox", "false"]),
            "exit status: 1",
        ),
        (
            "a link input's program",
            words(&["/inputs/zlib/bin/run", "-c", "true"]),
            "Permission denied",
        ),
        (
            "a step that names no program",
            Vec::new(),
            "a step names no program",
        ),
    ] {
        let plan = plan(vec![
            Step::Write {
                path: "/destination/first".to_owned(),
                lines: words(&["taken"]),
            },
            Step::Run {
                directory: "/build".to_owned(),
                command: failing,
            },
            Step::Write {
                path: "/destination/never".to_owned(),
                lines: words(&["not taken"]),
            },
        ]);
        match realised(work, &plan) {
            Err(sandbox::Error::Refused { program, status }) => {
                assert_eq!(program, "the plan", "{case}");
                assert!(
                    status.contains("step 2 of the plan failed") && status.contains(cause),
                    "{case}: {status}"
                );
            }
            other => panic!("{case}: {other:?}"),
        }
        assert!(directories(work).is_empty(), "{case}: nothing is left");
    }
}

/// Roadmap M24.4 (requirement: every release of a build is laid under its
/// own name, never one over another -- a release beside the recipe's own
/// named as it is would be unpacked in its stead; technique: error
/// guessing, the one collision of names a line can make; oracle: the
/// sandbox's refusal names the file, and nothing is left in `work`).
pub(super) fn two_releases_of_one_name_are_refused(work: &Path) {
    let root = with_a_shell();
    let tokens = tempfile::tempdir().expect("a directory");
    let pool = atomos_engine::jobs::Pool::own(tokens.path(), 1).expect("a job server");
    let release = archived("hello-1.0", &[("hello.txt", b"hello\n")]);
    // Through the line's own door to the sandbox, as a part of the line
    // asks it (`atomos_engine::line::part`).
    let refused = atomos_engine::line::Realiser::realised(
        &sandbox_in(work),
        &Realisation {
            recipe: "hello",
            root: &root,
            plan: &plan(Vec::new()),
            release: Some("hello-1.0.tar.gz"),
            releases: &[
                Release {
                    file: "hello-1.0.tar.gz",
                    bytes: &release,
                },
                Release {
                    file: "hello-1.0.tar.gz",
                    bytes: b"another",
                },
            ],
            certificate: None,
            crates: &[],
            laid: &[],
            pool: &pool,
        },
    )
    .expect_err("two releases of one name");
    let said = atomos_error::said(&refused);
    assert!(
        matches!(refused, sandbox::Error::Io { .. })
            && said.contains("two releases of the build are named hello-1.0.tar.gz"),
        "{said}"
    );
    assert!(directories(work).is_empty(), "nothing is left");
}

/// Verifies: REQ-ECOSYSTEM-11.
///
/// Measurement 0399, answered by construction (requirement: the crates a
/// cargo build compiles are laid unpacked and read-only, never scratch, so
/// that a crate changed between its laying and its compiling cannot occur;
/// technique: fault injection -- each write a build script could try into
/// a laid crate, and a crate whose bytes are not the ones its lock pins;
/// oracle: `mount(2)`'s `MS_RDONLY`, `EROFS`, and the sandbox's refusal
/// naming the crate before anything ran). Nothing is left in `work`.
pub(super) fn a_laid_crate_is_read_only_and_only_the_one_pinned(work: &Path) {
    for script in [
        "echo changed >> /crates/itoa-1.0.15/src/lib.rs",
        "touch /crates/itoa-1.0.15/made-by-a-build-script",
        "rm /crates/itoa-1.0.15/.cargo-checksum.json",
        "mkdir /crates/another-1.0.0",
    ] {
        let plan = plan(vec![Step::Run {
            directory: "/build".to_owned(),
            command: words(&["busybox", "sh", "-c", script]),
        }]);
        match realised(work, &plan) {
            Err(sandbox::Error::Refused { status, .. }) => {
                assert!(
                    status.contains("step 1 of the plan failed"),
                    "{script}: {status}"
                );
            }
            other => panic!("{script}: {other:?}"),
        }
        assert!(directories(work).is_empty(), "{script}: nothing is left");
    }
    let plan = plan(vec![Step::Write {
        path: "/destination/never".to_owned(),
        lines: words(&["not taken"]),
    }]);
    let refused = realised_pinned(work, &plan, &"0".repeat(64)).expect_err("another crate");
    let said = atomos_error::said(&refused);
    assert!(
        matches!(refused, sandbox::Error::Io { .. })
            && said.contains("the crate itoa 1.0.15: the crate has the SHA-256"),
        "{said}"
    );
    assert!(directories(work).is_empty(), "nothing is left");
}
