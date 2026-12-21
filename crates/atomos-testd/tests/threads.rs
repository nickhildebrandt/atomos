// SPDX-License-Identifier: Apache-2.0

//! `atomos-testd hold-threads`, the attack of `exhaustion:thread_bomb`
//! (decision 0152): the threads it holds, for as long as it is told, and
//! its arguments refused where they are not a most and seconds.

use atomos_testkit::run::Run;

#[test]
fn it_holds_the_threads_it_is_told_for_the_seconds_it_is_told_and_says_so() {
    // The seconds it is told are what it is held to: the test's subject.
    let told: u64 = 1;
    let begun = std::time::Instant::now();
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-testd"))
        .args(["hold-threads", "20", &told.to_string()])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "atomos-testd held 20 threads, refused 0 times\n"
    );
    assert!(
        begun.elapsed().as_secs() >= told,
        "it held them for the second it was told"
    );
}

#[test]
fn a_holder_refused_every_thread_asks_again_until_its_time_is_up() {
    // As a workload's bound of tasks refuses it: here the holder's own
    // limit of its account's tasks, one, which every thread it asks for
    // is over -- the kernel's EAGAIN, as `pids.max` answers.
    let told: u64 = 1;
    let begun = std::time::Instant::now();
    let out = Run::new("prlimit")
        .args([
            "--nproc=1:1",
            "--",
            env!("CARGO_BIN_EXE_atomos-testd"),
            "hold-threads",
            "5",
            &told.to_string(),
        ])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    assert!(out.status.success(), "{out:?}");
    let said = String::from_utf8_lossy(&out.stdout);
    let refused: usize = said
        .strip_prefix("atomos-testd held 0 threads, refused ")
        .and_then(|rest| rest.strip_suffix(" times\n"))
        .and_then(|count| count.parse().ok())
        .unwrap_or_else(|| panic!("{said}"));
    // Asked again a hundredth of a second after each refusal, for the
    // second it was told: more than once, and no more than a hundred and one
    // times.
    assert!((2..=101).contains(&refused), "{said}");
    assert!(
        begun.elapsed().as_secs() >= told,
        "it asked for the second it was told"
    );
}

#[test]
fn arguments_that_are_not_a_most_and_seconds_are_refused() {
    for arguments in [&["hold-threads"][..], &["hold-threads", "many", "1"]] {
        let out = Run::new(env!("CARGO_BIN_EXE_atomos-testd"))
            .args(arguments)
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
        assert!(!out.status.success(), "{arguments:?}: {out:?}");
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            "hold-threads: usage: hold-threads <most> <seconds>\n"
        );
    }
}
