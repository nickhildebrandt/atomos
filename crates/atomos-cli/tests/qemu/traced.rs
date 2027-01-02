// SPDX-License-Identifier: Apache-2.0

//! Who may trace a process, on a running machine (Q-575, Q-577): Yama's
//! ptrace scope 1 where the configuration has a desktop session, 2 on
//! every other, and every secret holder of the person's session
//! undumpable (decision 0139, class T).
//!
//! **With a desktop session**, one boot: as the signed-in person runs a
//! program from a terminal of her session -- a transient unit of her
//! service manager in `app.slice`, as the Console's host starts her shell
//! ([`in_her_terminal`]) -- `gdb` stops a program it starts at a
//! breakpoint and prints its frame, and `strace` prints the system calls
//! of a program it starts, each as its manual documents its output. What
//! stays refused: `gdb -p` of a program she started in another terminal
//! (not the debugger's descendant: the kernel's `EPERM`, Yama's scope 1),
//! while the same program started under `gdb` there is traced; `gdb -p`
//! of another person's program and of a system service; and an attach to
//! each secret holder of her
//! session -- the compositor, the clipboard history, the Secret Service --
//! whose environment she cannot read either (undumpable).
//!
//! **Without one**, another boot: the scope is 2, and the person's `gdb`
//! and `strace` of a program they start are refused, as before. Root,
//! who holds `CAP_SYS_PTRACE`, starts the program under `gdb`, which
//! writes nothing into its code: nobody forces a write through
//! `/proc/<pid>/mem` (`proc_mem.force_override=never`, measurement 0063
//! and its amendment of 2026-12-30), which the run's log keeps.
//!
//! **The holders' condition** (finding attack-r48-1; `docs/modules/hardening.md`,
//! "Who may trace a process"): the kernel judges an undumpable process by
//! the user namespace its program was executed in, and the person holds
//! every capability in a namespace she makes. So a holder is safe from her
//! where it was executed in the machine's user namespace, or in one root
//! owns: the compositor and the clipboard history, which PID 1 executes,
//! are each asserted to be in PID 1's. Without a desktop session, her
//! `strace` and `gdb` of a program started in a user namespace of her own,
//! root in it, are tried beside the refused ones: measured 2026-12-31, her
//! `strace` traces there, and her `gdb` runs the program and writes no
//! breakpoint, as root's under `never` (`MEASURED attack-r48`). The
//! workflow suite holds the breaker: her holder executed in a namespace of
//! hers.
//!
//! The oracles: each program's documented output, and the kernel's
//! `Documentation/admin-guide/LSM/Yama.rst` for what scope 1 refuses.
//!
//! The manual's page `manual/src/guides/environments/debug-a-program.md`
//! shows the reader these commands as text, which nothing of the manual
//! runs (its stage 3 follows `atomos`, `mkdir` and `cd` alone): this test
//! is what runs them, and the page links to it.

use atomos_config::schema::Target;
use atomos_qemu::machine::{Display, mebibytes};
use atomos_testkit::qemu::{self, Machines, workspace};

use crate::acceptance::alarms::{Desktop, a_desktop_with};
use crate::acceptance::atomos_test::image_at_most;
use crate::acceptance::booted::claim_held;
use crate::acceptance::desktop::{MEMORY, its_hardware};
use crate::acceptance::login::{a_machine_of_its_project_to_log_in_to, logged_in_as};

/// The configuration's lines that put the debugger and the tracer into
/// the image: Debian's `gdb` and `strace`, as a developer adds them
/// (Q-575).
const DEBUGGERS: &str = "packages: [gdb, strace]\n";

/// `gdb` as a script runs it: in batch mode, no question asked, and no
/// debug information fetched from outside the machine.
pub(crate) const GDB: &str = "gdb -q -batch -iex \"set debuginfod enabled off\"";

/// Another person of the machine beside `ada`, an account of its own
/// with no desktop session: the line of the configuration's `users` list
/// that declares `ben`.
const BEN: &str = "  - name: ben\n    shell: /bin/bash\n    service: false\n";

/// What `gdb` says where the kernel refused it the trace of a running
/// process (`ptrace(2)`, `EPERM`): gdb's own words for `PTRACE_ATTACH`
/// refused.
const ATTACH_REFUSED: &str = "ptrace: Operation not permitted.";

/// `script`, run as the person's Console runs her shell: a transient unit
/// of her own service manager in `app.slice`, its output piped back, and
/// its exit status said after it as `status <n>`. The script is one
/// shell's words in single quotes, so it holds none, and its `$` are the
/// shell's: systemd expands none of its words.
fn in_her_terminal(script: &str) -> String {
    assert!(!script.contains('\''), "a script with a quote: {script}");
    format!(
        "systemd-run --user --quiet --pipe --wait --collect --expand-environment=no \
         --slice=app.slice --property=Type=exec -- bash -c '{script}' 2>&1; \
         echo \"status $?\""
    )
}

/// The line of `said` that begins with `way` and a space, after them.
fn way_said<'a>(said: &'a str, way: &str) -> &'a str {
    said.lines()
        .find_map(|line| line.strip_prefix(&format!("{way} ")))
        .unwrap_or_else(|| panic!("{way} not tried:\n{said}"))
}

/// `gdb` starting `/bin/echo` with `word`, stopped at a breakpoint on
/// `write` in its C library, which `echo` writes its word with: the
/// breakpoint said as hit, the frame printed, and the program let run to
/// its end -- its output into a file of its own (`run`'s arguments, which
/// stand for any `--args` gdb was given), said after gdb's as
/// `wrote <its line>`.
fn a_breakpoint(word: &str) -> String {
    format!(
        "out=$(mktemp); {GDB} -ex \"set breakpoint pending on\" -ex \"break write\" \
         -ex \"run {word} > $out\" -ex bt -ex continue /bin/echo 2>&1; \
         echo \"gdb $?\"; echo \"wrote $(cat $out)\"; rm -f $out"
    )
}

/// `gdb` stopping `/bin/echo` at its first instruction, which needs no
/// breakpoint (`starti`), and writing the byte of code it stands at back
/// in its place: a write into a read-only page of the program's code, as
/// a breakpoint is, forced through `/proc/<pid>/mem`. gdb prints the
/// byte, or says `Cannot access memory at address` where the kernel
/// refused the write.
fn a_byte_written_back() -> String {
    format!(
        "{GDB} -ex starti -ex \"print *(unsigned char *) \\$pc = *(unsigned char *) \\$pc\" \
         /bin/echo 2>&1; echo \"gdb $?\""
    )
}

/// What `gdb` says where the kernel refused it a read or a write of the
/// traced program's memory.
const NO_ACCESS: &str = "Cannot access memory at address";

/// Whether `said`, what [`a_breakpoint`] printed, shows the breakpoint hit
/// in `write`, the frame printed, `word` written and the program ended:
/// gdb's documented lines (its manual, "Breakpoints" and "Backtrace").
fn stopped_at_the_breakpoint(said: &str, word: &str) -> bool {
    said.contains("Breakpoint 1, ")
        && said
            .lines()
            .any(|line| line.starts_with("#0 ") && line.contains("write"))
        && said.contains("exited normally]")
        && way_said(said, "wrote") == word
}

/// `strace` of `/bin/echo` and its calls of `write`, as its manual shows
/// each call -- its name, its arguments and its answer -- into a file of
/// its own, which follows what strace and echo said and strace's status,
/// `strace <n>`.
fn traced_calls(word: &str) -> String {
    format!(
        "calls=$(mktemp); strace -o $calls -e trace=write /bin/echo {word} 2>&1; \
         echo \"strace $?\"; cat $calls; rm -f $calls"
    )
}

/// Whether `said`, what [`traced_calls`] printed, holds the line strace
/// writes for `echo`'s one write of `word` and its line's end: the call
/// and its arguments, then its answer after the padding strace puts
/// before it (`-a`, column 40 by default).
fn traced_the_write(said: &str, word: &str) -> bool {
    let length = word.len() + 1;
    let call = format!("write(1, \"{word}\\n\", {length})");
    let answer = format!("= {length}");
    said.lines().any(|line| {
        line.strip_prefix(&call)
            .is_some_and(|rest| rest.trim_start() == answer)
    })
}

/// Verifies: REQ-SEC-126, REQ-SEC-131. Technique: scenario. Oracle:
/// specification (Q-575, Q-577; decision 0139's class T), gdb's and
/// strace's documented output and the kernel's `Yama.rst`.
#[test]
fn a_desktop_session_s_debugger_traces_what_it_starts_and_nothing_else() {
    // One boot of a desktop session with Debian's gdb and strace: Yama's
    // scope is 1 and its claim holds; from a terminal of her session, ada's
    // gdb stops a program it starts at a breakpoint and prints its frame
    // -- its breakpoint written through /proc/<pid>/mem, which only its
    // tracer may (`proc_mem.force_override=ptrace`) -- and her strace
    // prints a program's calls. Refused: gdb -p of her own program started
    // in another terminal (the same program started under gdb there is
    // traced), of another person's program, of a system service, and of
    // each secret holder of her session, whose environment she cannot read
    // either.
    // The desktop machine, on its hardware ([`its_hardware`]).
    let _machines = qemu::declared(Machines::of(1, MEMORY, Display::OF_A_MACHINE));
    let at = workspace();
    let (desktop, said) = a_desktop_with(
        &at,
        BEN,
        DEBUGGERS,
        |network| its_hardware(&at, network),
        &[],
        Target::Vm,
    );
    assert!(claim_held(&said, "hardening:ptrace"), "{said}");
    assert_eq!(
        desktop
            .as_ada("cat /proc/sys/kernel/yama/ptrace_scope")
            .trim(),
        "1"
    );
    let cmdline = desktop.as_ada("cat /proc/cmdline");
    assert!(
        cmdline
            .split_whitespace()
            .any(|word| word == "proc_mem.force_override=ptrace"),
        "{cmdline}"
    );

    // The claims: what she starts, she traces.
    she_traces_what_she_starts(&desktop);

    // A program of hers she did not start under the debugger: started in
    // another terminal, which is no descendant of the debugger's.
    desktop.as_ada(
        "systemd-run --user --quiet --unit=atomos-traced-elsewhere --slice=app.slice \
         --property=Type=exec -- /usr/bin/sleep 600",
    );
    let elsewhere =
        desktop.as_ada("systemctl --user show -P MainPID atomos-traced-elsewhere.service");
    let elsewhere = elsewhere.trim();
    assert!(
        elsewhere.parse::<u32>().is_ok_and(|pid| pid > 0),
        "{elsewhere}"
    );
    let attached = desktop.as_ada(&in_her_terminal(&format!(
        "{GDB} -p {elsewhere} -ex bt; strace -p {elsewhere} -e trace=none"
    )));
    println!("ada's gdb -p and strace -p of her sleep in another terminal:\n{attached}");
    assert!(attached.contains(ATTACH_REFUSED), "{attached}");
    assert!(
        attached.contains("ptrace(PTRACE_SEIZE") && attached.contains("Operation not permitted"),
        "{attached}"
    );
    assert!(!attached.contains("#0 "), "{attached}");
    desktop.as_ada("systemctl --user stop atomos-traced-elsewhere.service");
    // The same program, started under gdb in her terminal: traced.
    let started = desktop.as_ada(&in_her_terminal(&format!(
        "{GDB} -ex run --args /usr/bin/sleep 0"
    )));
    println!("ada's gdb starting the same program:\n{started}");
    assert!(started.contains("exited normally]"), "{started}");
    assert!(!started.contains("Operation not permitted"), "{started}");

    nothing_else_is_hers_to_trace(&desktop);
}

/// The claims of a desktop session: from a terminal of hers, `ada`'s gdb
/// stops a program it starts at a breakpoint and prints its frame, writes
/// a byte of its code back in its place (`proc_mem.force_override=ptrace`),
/// and her strace prints a program's calls.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn she_traces_what_she_starts(desktop: &Desktop) {
    let debugged = desktop.as_ada(&in_her_terminal(&a_breakpoint("debugged-by-gdb")));
    println!("ada's gdb, from her terminal:\n{debugged}");
    assert!(
        stopped_at_the_breakpoint(&debugged, "debugged-by-gdb"),
        "{debugged}"
    );
    let written = desktop.as_ada(&in_her_terminal(&a_byte_written_back()));
    println!(
        "MEASURED 0063 ada's gdb, a byte of code written back, under proc_mem.force_override=ptrace:\n{written}"
    );
    assert!(written.contains("$1 = "), "{written}");
    assert!(!written.contains(NO_ACCESS), "{written}");
    let traced = desktop.as_ada(&in_her_terminal(&traced_calls("traced-by-strace")));
    println!("ada's strace, from her terminal:\n{traced}");
    assert!(traced_the_write(&traced, "traced-by-strace"), "{traced}");
    assert!(traced.contains("+++ exited with 0 +++"), "{traced}");
    assert_eq!(way_said(&traced, "strace"), "0", "{traced}");
}

/// The breakers of a desktop session that are no program of hers: another
/// person's program, a system service and each secret holder of her
/// session, each refused her gdb and her read of its environment.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn nothing_else_is_hers_to_trace(desktop: &Desktop) {
    // What is not hers to trace at all: another person's program, a
    // system service, and each secret holder of her session -- by gdb, and
    // by reading its environment, which the kernel refuses her where the
    // process is undumpable or another person's. (The directory /proc/<pid> itself keeps the
    // process's own user as its owner, undumpable or not -- the kernel
    // keeps it so for `ps`, `task_dump_owner` -- so the compositor's is
    // hers: the refused read is the proof, not the owner.)
    desktop.as_ada("systemctl --user start atomos-secret-service.service");
    desktop.as_root(
        "systemd-run --quiet --uid=ben --unit=atomos-traced-another-person \
         --property=Type=exec -- /usr/bin/sleep 600",
    );
    let whose = desktop.as_ada(
        "stat -c %U /proc/$(systemctl show -P MainPID atomos-traced-another-person.service)",
    );
    assert_eq!(whose.trim(), "ben", "another person's program");
    for (holder, asked) in [
        (
            "ben's program",
            "systemctl show -P MainPID atomos-traced-another-person.service",
        ),
        (
            "systemd-journald",
            "systemctl show -P MainPID systemd-journald.service",
        ),
        (
            "the compositor",
            "systemctl show -P MainPID atomos-desktop@ada.service",
        ),
        (
            "the clipboard history",
            "systemctl show -P MainPID atomos-clipboard-history.service",
        ),
        (
            "the Secret Service",
            "systemctl --user show -P MainPID atomos-secret-service.service",
        ),
    ] {
        let pid = desktop.as_ada(asked);
        let pid = pid.trim();
        assert!(
            pid.parse::<u32>().is_ok_and(|pid| pid > 0),
            "{holder}: {pid}"
        );
        let refused = her_attach(desktop, pid);
        println!("ada's gdb -p of {holder}, {pid}:\n{refused}");
        assert!(attach_refused(&refused), "{holder}: {refused}");
        assert!(environment_refused(&refused), "{holder}: {refused}");
    }
    desktop.as_root("systemctl stop atomos-traced-another-person.service");
    // Their condition: each secret holder PID 1 executes runs in the
    // machine's user namespace, PID 1's, and makes none -- where its
    // undumpability keeps every process of hers out.
    for unit in [
        "atomos-desktop@ada.service",
        "atomos-clipboard-history.service",
    ] {
        let namespaces = desktop.as_root(&format!(
            "readlink /proc/1/ns/user /proc/$(systemctl show -P MainPID {unit})/ns/user"
        ));
        println!("the user namespaces of PID 1 and of {unit}:\n{namespaces}");
        let namespaces: Vec<&str> = namespaces.lines().collect();
        assert!(
            namespaces.len() == 2 && namespaces.first() == namespaces.last(),
            "{unit}: {namespaces:?}"
        );
    }
}

/// What `ada`'s `gdb -p` of the process `pid` said, from a terminal of her
/// session, and after it how her read of the process's environment ended:
/// `environment ` and what `cat` said of it, nothing where it read it.
pub(crate) fn her_attach(desktop: &Desktop, pid: &str) -> String {
    desktop.as_ada(&in_her_terminal(&format!(
        "{GDB} -p {pid} -ex bt; \
         echo \"environment $( (cat /proc/{pid}/environ > /dev/null) 2>&1)\""
    )))
}

/// Whether `said`, what [`her_attach`] printed, shows the kernel refusing
/// her debugger the trace (`ptrace(2)`, `EPERM`) and no frame printed.
pub(crate) fn attach_refused(said: &str) -> bool {
    said.contains(ATTACH_REFUSED) && !said.contains("#0 ")
}

/// Whether `said`, what [`her_attach`] printed, shows her read of the
/// process's environment refused: the kernel's answer where the process is
/// undumpable or another person's (`proc(5)`, `/proc/<pid>/environ`).
pub(crate) fn environment_refused(said: &str) -> bool {
    way_said(said, "environment").ends_with("Permission denied")
}

/// Whether `said`, what [`her_attach`] printed, shows her read of the
/// process's environment done: `cat` said nothing.
pub(crate) fn environment_read(said: &str) -> bool {
    way_said(said, "environment").is_empty()
}

/// Verifies: REQ-SEC-132. Technique: scenario. Oracle: specification
/// (Q-577), gdb's and strace's documented output, measurement 0063's
/// amendment of 2026-12-30, and the kernel's `Yama.rst` for a tracer's
/// capability in a user namespace (finding attack-r48-1).
#[test]
fn without_a_desktop_session_a_person_traces_only_in_a_namespace_of_her_own_and_nobody_forces_a_write()
 {
    // The same packages on a machine without a desktop session: Yama's
    // scope is 2 and its claim holds; ada's gdb and strace of a program
    // they start are refused (`PTRACE_TRACEME`) -- in the machine's user
    // namespace: in one of hers, root in it, her strace traces. Root
    // traces -- it holds CAP_SYS_PTRACE -- and its gdb writes nothing into
    // its code: under
    // `proc_mem.force_override=never` nobody, the tracer included, forces
    // a write through /proc/<pid>/mem (measured: the run's log keeps it).
    // The machine to log in to, given what it is booted with, or what its
    // image needs where that is more.
    let _machines = qemu::declared(Machines::of(
        1,
        mebibytes(2048).max(image_at_most()),
        Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let (_machine, port, key) =
        a_machine_of_its_project_to_log_in_to(&at, mebibytes(2048), |project| {
            let file = project.join("bounded.atomos.yaml");
            let mut text = std::fs::read_to_string(&file).expect("the machine's file");
            text.push_str(DEBUGGERS);
            std::fs::write(&file, text).expect("the debuggers added");
        });
    let as_ada = |script: &str| {
        let (ran, said) = logged_in_as("ada", port, &key, script);
        assert!(ran, "{script}:\n{said}");
        said
    };
    assert_eq!(as_ada("cat /proc/sys/kernel/yama/ptrace_scope").trim(), "2");
    let cmdline = as_ada("cat /proc/cmdline");
    assert!(
        cmdline
            .split_whitespace()
            .any(|word| word == "proc_mem.force_override=never"),
        "{cmdline}"
    );

    let debugged = as_ada(&a_breakpoint("debugged-by-gdb"));
    println!("ada's gdb, without a desktop session:\n{debugged}");
    assert!(debugged.contains("Operation not permitted"), "{debugged}");
    assert!(!debugged.contains("Breakpoint 1, "), "{debugged}");
    let traced = as_ada(&traced_calls("traced-by-strace"));
    println!("ada's strace, without a desktop session:\n{traced}");
    assert!(traced.contains("Operation not permitted"), "{traced}");
    assert!(!traced_the_write(&traced, "traced-by-strace"), "{traced}");
    assert_ne!(way_said(&traced, "strace"), "0", "{traced}");

    // The same, started in a user namespace of hers, root in it
    // (util-linux's `unshare --user --map-root-user`): she holds
    // CAP_SYS_PTRACE over what she starts there, which scope 2 asks of a
    // tracer (finding attack-r48-1). Measured 2026-12-31: her strace
    // prints the calls; her gdb runs the program and, under `never`,
    // writes no breakpoint into it, as root's below.
    let in_her_namespace = |script: &str| {
        as_ada(&format!(
            "unshare --user --map-root-user bash -c '{script}'"
        ))
    };
    let traced = in_her_namespace(&traced_calls("traced-in-her-namespace"));
    println!("MEASURED attack-r48 ada's strace in a user namespace of hers, scope 2:\n{traced}");
    assert!(
        traced_the_write(&traced, "traced-in-her-namespace"),
        "{traced}"
    );
    assert_eq!(way_said(&traced, "strace"), "0", "{traced}");
    let debugged = in_her_namespace(&a_breakpoint("debugged-in-her-namespace"));
    println!("MEASURED attack-r48 ada's gdb in a user namespace of hers, scope 2:\n{debugged}");
    assert!(!debugged.contains("Operation not permitted"), "{debugged}");
    assert!(!debugged.contains("Breakpoint 1, "), "{debugged}");
    assert!(debugged.contains("exited normally]"), "{debugged}");
    assert_eq!(
        way_said(&debugged, "wrote"),
        "debugged-in-her-namespace",
        "{debugged}"
    );

    // Measurement 0063's amendment: root's gdb starts the program -- it
    // holds CAP_SYS_PTRACE -- and under `never` writes no breakpoint into
    // its code. The same commands as ada's on the desktop session, where
    // the breakpoint is hit: here it stays pending and the program runs
    // to its end, gdb's own breakpoint on the loader's library events
    // unwritten as well. And the byte of code the program stands at,
    // written back in its place: refused.
    let as_root = |script: &str| {
        let (ran, said) = logged_in_as("root", port, &at.join("keys/ssh-root"), script);
        assert!(ran, "{script}:\n{said}");
        said
    };
    let pending = as_root(&a_breakpoint("debugged-by-root"));
    println!("MEASURED 0063 root's gdb under proc_mem.force_override=never:\n{pending}");
    assert!(!pending.contains("Breakpoint 1, "), "{pending}");
    assert!(pending.contains("exited normally]"), "{pending}");
    assert_eq!(way_said(&pending, "wrote"), "debugged-by-root", "{pending}");
    let written = as_root(&a_byte_written_back());
    println!(
        "MEASURED 0063 root's gdb, a byte of code written back, under \
         proc_mem.force_override=never:\n{written}"
    );
    assert!(written.contains("Program stopped."), "{written}");
    assert!(written.contains(NO_ACCESS), "{written}");
    assert!(!written.contains("$1 = "), "{written}");
}
