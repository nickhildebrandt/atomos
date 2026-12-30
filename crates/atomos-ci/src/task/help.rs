// SPDX-License-Identifier: Apache-2.0

//! What `cargo xtask help` says: the tasks it names, each with what it
//! does, the variables a run takes and the exit statuses.

/// The tasks `cargo xtask help` names, each with what it does.
const TASKS: &str = "usage: cargo xtask <task>\n\n\
    tasks:\n\
    \x20 ci [--strict] [--tier commit|feature|after-landing|release] [--plan] [--list] [stage ...]\n\
    \x20                    with --bound, the most the run may take by its jobs' deadlines,\n\
    \x20                    in seconds, said and not run\n\
    \x20                    the pipeline (CONTRIBUTING.md \u{a7}10); with --part <index>/<count>\n\
    \x20                    effect, one part of the effect stage, by ci/effect-times.tsv\n\
    \x20 ci land-verdict <tree> <onto> <run>...\n\
    \x20                    whether the runs prove the tree Git names <tree> for the feature\n\
    \x20                    tier, the landing's, onto the commit <onto>, asked in the\n\
    \x20                    repository that holds it: 0 proven, 2 proven with every failure\n\
    \x20                    classified, 1 not proven, each red named (decision 0424)\n\
    \x20 parts select <index>/<count> <crate>/<target> <times>, parts verdict <run>...,\n\
    \x20 parts times <history> <tier> <crate>/<target>...\n\
    \x20                    a part's tests of a target, read from standard input; the one\n\
    \x20                    verdict over the parts' runs (0, 2 classified, 4 skipped, 1); the\n\
    \x20                    times' file written from a machine's history of the effect stage\n\
    \x20 fix [<path>...]    the mechanical form written: derive order, import groups, a crate\n\
    \x20                    root's attributes, a manifest's sections and keys, then rustfmt,\n\
    \x20                    in the files the change touches or under the paths named; and the\n\
    \x20                    tables generated from the Unicode Character Database and ci/owners.tsv\n\
    \x20 ci bisect <crate>/<kind>/<target>/<test> <good> <bad> <repository> <record> <target>\n\
    \x20                    the one bisect engine: the commit that made the test fail on\n\
    \x20                    develop, over the landed batches the record lists, each probe in a\n\
    \x20                    fresh tree; said, never written into the record's reverts\n\
    \x20 after-landing run <repository> <record> <spool> <target> [<attention>]\n\
    \x20                    the after-landing tier on the newest develop, every move in the spool\n\
    \x20                    taken, develop's record kept (0 passed or judged already, 1 failed,\n\
    \x20                    124 cut at its wall, 75 nothing judged); after-landing overdue\n\
    \x20                    <record> <spool> [<attention>], a move no run judged within three\n\
    \x20                    hours said (4)\n\
    \x20 after-landing bisect <repository> <record> <spool> <target> [<attention>]\n\
    \x20                    the bisect's unit: each red the runner queued, one after another,\n\
    \x20                    its culprit's revert prepared as a commit and said; 75 while a move\n\
    \x20                    waits to be judged first\n\
    \x20 ci coverage --write-gaps\n\
    \x20                    the coverage stage, writing ci/coverage-gaps.tsv from what it\n\
    \x20                    measured, then holding the coverage to it: a person's command\n\
    \x20 base [<root>]      the change's base a run compares with, of the repository at\n\
    \x20                    <root> or here: the object, a tab, and what it is; or why\n\
    \x20                    there is none and how to give one\n\
    \x20 affected [<root>]  the crates whose tests the change since its base reaches, of\n\
    \x20                    the repository at <root> or here: a crate a line, * for every\n\
    \x20                    crate; or why they cannot be said\n\
    \x20 judge <history> <tier> <tree> [<records> <phases>], judge --replay <history> <tier>\n\
    \x20                    a run's times on a tree judged against a machine's history, and\n\
    \x20                    with its QEMU tests' records the phase that grew named\n\
    \x20 recipes warm <atomos> <examples> <shared> <history> <tier>, recipes held <shared>\n\
    \x20                    the acceptance tests' recipes built before them, and held after\n\
    \x20 pdf-corpus readers, pdf-corpus lay <history> <kept> [<tier>]\n\
    \x20                    the crates whose tests read the PDF corpus, and the corpus laid\n\
    \x20                    before them within a deadline of its own\n\
    \x20 claims counted <records> <ran>\n\
    \x20                    the claims a run's machine tests judged, counted by kind, and\n\
    \x20                    each test whose record does not keep its machines' answers named\n\
    \x20 job <stage>/<name> [<argument>...]\n\
    \x20                    a job of the driver's own work, as a run starts it: the rules,\n\
    \x20                    the commit messages, the secrets, the style, the replay, deps,\n\
    \x20                    the binding\n\
    \x20 verdict <job> <root> <run> <share>\n\
    \x20                    a test job's tests judged as a run starts it when the job's\n\
    \x20                    program ended: failed tests run again, the verdict written\n\
    \x20 rerun <run> <test> [--job <stage>/<name>] [--program <kind>/<name>|<file>]\n\
    \x20       [--times <n>]\n\
    \x20                    a test of a run's record run again as its stage ran it\n\
    \x20                    (0 passed, 1 failed, 2 not repeated: the run, the test or\n\
    \x20                    its program not found or ambiguous, gone or built again)\n\
    \x20 first-answer       a change's first answer: the crates it affects checked, then\n\
    \x20                    their tests run the nearest first, ending at the first red with\n\
    \x20                    the command that repeats it; stage 2 named next\n\
    \x20 machine-tests [<root> [<base>]], machine-tests --programs [<root>]\n\
    \x20                    the machine tests a change reaches: those that see what it\n\
    \x20                    changed through their own module, or a part few share, first;\n\
    \x20                    then those reached through a shared part, a line each; or the\n\
    \x20                    tests a change to each program alone reaches\n\
    \x20 gating [--ignored] <ignored>,\n\
    \x20 gating --measured <package> <target> <ignored>\n\
    \x20                    the tests a stage runs of a test program: its listing, read\n\
    \x20                    from standard input, less the --ignored listing in <ignored>;\n\
    \x20                    with --ignored, those of the --ignored listing alone;\n\
    \x20                    with --measured, the measurements stage's of the target: the\n\
    \x20                    ignored of the module real_world and those the CI's list names\n\
    \x20 suites list, suites network|effect|measurements [<crate>...]\n\
    \x20                    every test in its suite and the stages that run it; the targets\n\
    \x20                    of a suite, of the crates named or of all, a crate or a target a line\n\
    \x20 programs record|stale|again|run|enter ...\n\
    \x20                    a test step's programs: recorded as cargo starts them, and run side\n\
    \x20                    by side, each in a network of its own (decision 0144)\n\
    \x20 deadlines <history> <tier> <floor> <unmeasured> <counted>\n\
    \x20                    the deadline of each name on standard input, by its runs\n\
    \x20 deadlines --replay <history>...\n\
    \x20                    stage histories replayed against the deadlines of the jobs\n\
    \x20 stage-one <history>...\n\
    \x20                    stage 1's processor time over the histories' whole runs of the\n\
    \x20                    commit tier since its bound stepped, against the bound\n\
    \x20 keep <history> <tier> <tree> <seconds> <result> <name>\n\
    \x20                    a run the shell script timed, kept in the history as a row\n\
    \x20 control-groups scope <unit> <processors> <acceptance's words>, laid <processors>\n\
    \x20   <acceptance's words>, exec <scope> <test> -- <program> [<argument>...]\n\
    \x20                    the control groups of a run of acceptance tests: its scope\n\
    \x20                    asked for, its guests weighed above its builds, a test born\n\
    \x20                    in its own\n\
    \x20 acceptance <memory> <tier> <jobs> <room> <scope|-> <directory> <binary> <results>\n\
    \x20   [--ignored]      the tests on standard input run, admitted by what their machines\n\
    \x20                    are given, each machine started once its memory is reserved\n\
    \x20 adopted lock <root>, adopted unjudged <root> [<index>],\n\
    \x20 adopted advisories <root> <report.json>\n\
    \x20                    adopted code's lock, what the advisory snapshot cannot judge,\n\
    \x20                    and the advisories against it (the deps stage)\n\
    \x20 adopted compare <root> <upstream> <release.sha256>\n\
    \x20                    the files adopted code follows, held to an upstream release's\n\
    \x20                    as sha256sum writes them\n\
    \x20 conservation <run>\n\
    \x20                    a coverage run's profiles settled: each process's counts of a function\n\
    \x20                    it never left set aside (settled.tsv), each torn profile set apart\n\
    \x20 shares <shares> <run>\n\
    \x20                    the measured machines' records read off their shares into a coverage\n\
    \x20                    run, each whole, an empty one too, and each share removed\n\
    \x20 coverage <exports> <host|machines>\n\
    \x20                    what a coverage run measured judged against the lists: a change's own\n\
    \x20                    lines in the feature tier, the whole tree otherwise (ATOMOS_COVERAGE_SCOPE)\n\
    \x20 properties <root>  the names the coverage stage leaves the property tests out by, a\n\
    \x20                    line each, of the index at <root>; refused where one would leave\n\
    \x20                    out another test too (C-TESTCODE-23)\n\
    \x20 withhold <from> <to>\n\
    \x20                    <from> written to <to> with every secret withheld, as evidence is\n\
    \x20 setup [--check] [--for <stage>[,...]]\n\
    \x20                    the repository's merge drivers, and the host's tools, as\n\
    \x20                    ci/tools.tsv lists them: those of the stages or groups named\n\
    \x20                    (all, compile, workspace, tests), or of every stage, and the\n\
    \x20                    sysroot, for stages that compile; with --for, a check holds the\n\
    \x20                    machine to the stages' tools alone: no stage merges in the\n\
    \x20                    checkout, so a driver lacking is only said\n\
    \x20 fold rows|locks|numbers|derived <path>..., fold check --onto <stack> <commit>\n\
    \x20                    a batch folded: a conflicted index, lock, file of counts or derived\n\
    \x20                    file merged three ways, and the stack checked after a pick; with\n\
    \x20                    --driver <base> <ours> <theirs> <path>, the merge as Git's driver\n\
    \x20 fold check --base <base> <pin>\n\
    \x20                    every translation the base holds kept at the pin, where the pin's\n\
    \x20                    template holds its message\n\
    \x20 derive [--check]\n\
    \x20                    every file derived where a tree is put together written again from\n\
    \x20                    the tree; --check writes nothing and fails where a file differs\n\
    \x20 restructure plan|apply|compare|paths|carry ...\n\
    \x20                    the repository's move into its domain folders, checked against its\n\
    \x20                    inverse, and a branch begun before it carried over it (until 2027-01-16)\n\
    \x20 bless [--ignored] <package> <test> [<filter>...], bless --verify <list>\n\
    \x20                    golden files written by a test's own run, each listed with its\n\
    \x20                    object; and a list's files checked against it where they arrived\n\
    \x20 release build|compare|request|sign ...\n\
    \x20                    a release built once and signed as that build, and two builds\n\
    \x20                    compared byte for byte (decision 0115)\n\
    \x20 release programs [--measured] [--unchanged] [--tested] [--target-dir <directory>]\n\
    \x20                  [--messages <file>]\n\
    \x20                    every program a release carries, built the one way a release\n\
    \x20                    builds them, from the release set (decision 0318)\n\
    \x20 unicode <directory>\n\
    \x20                    the Unicode Character Database's files, fetched by hand into\n\
    \x20                    <directory>, checked against their published SHA-256 and taken\n\
    \x20                    in as the tree holds them; the width table written again\n\
    \x20 schedule [list | run <job> | check <job> [<release>] | install]\n\
    \x20                    the CI's scheduled jobs: the snapshots stages 1 and 2 judge against\n\
    \x20 continuous import <results>, continuous record <results> <target> <revision> <end>\n\
    \x20                    the router's fuzzing and mutation finds brought into the checkout,\n\
    \x20                    and a campaign recorded (0 nothing new, 4 something found)\n\
    \x20 continuous strike\n\
    \x20                    the survivors of code that is gone struck from\n\
    \x20                    ci/mutants-survived.tsv by the import's own rule, with no results\n\
    \x20 continuous mutate <results> [<i>/<n>]\n\
    \x20                    the next part of every crate's mutants, by risk and by content,\n\
    \x20                    run and recorded (0 tested, 5 nothing to do, 1 failed or its\n\
    \x20                    baseline failed)\n\
    \x20 continuous watch <repository> <revision>\n\
    \x20                    each of the router's jobs' last good run from the table at the\n\
    \x20                    commit, one older than a day warned of (0 none warned of, 4 one or more)\n\
    \x20 bench --before <checkout> --candidate <checkout> --into <directory> ...\n\
    \x20                    builds and tests measured, the version before and the candidate\n\
    \x20                    in turn (cargo xtask bench help; its exit codes are the CI's)\n\
    \x20 frametrace <command> ...\n\
    \x20                    the desktop's fluidity harness: a trace recorded and judged\n\
    \x20                    (cargo xtask frametrace help; its exit codes are its own)\n\
    \x20 hardware <command> ...\n\
    \x20                    the hardware test harness: a claim asked of a machine under test\n\
    \x20                    over SSH (cargo xtask hardware help; its exit codes are its own)\n\
    \x20 flakes enter [--group <group>] [--umask <mask>] [--network <low>-<high>] [--zone <zone>]\n\
    \x20   -- <program> [<argument>...]\n\
    \x20                    a test program started under a round's conditions, as the flakes\n\
    \x20                    stage starts each\n\
    \x20 features regenerate|check [--workspace <directory>]\n\
    \x20                    what cargo resolves, the features each build root turns on,\n\
    \x20                    written down for the cache epochs (derive --check holds it),\n\
    \x20                    and the release set, written or held to the programs' table\n\
    \x20 sysroot check      whether the sysroot is its pins (atomos-sysroot-check)\n\
    \x20 manual ..., desktop ..., site ..., oracles ..., wayland ..., pdf-lab ...,\n\
    \x20 compliance ..., sysroot lay|pin, rust ..., intrusion-rules ...\n\
    \x20                    the manual, the desktop's tree, the website, the oracles'\n\
    \x20                    packages, the Wayland protocols' code, the PDF corpus,\n\
    \x20                    the Grundschutz++ catalogue's pin, the sysroot laid or\n\
    \x20                    pinned, a release of Rust's verified by its signed\n\
    \x20                    manifest and the pinned ET Open rule set\n\
    \x20                    (atomos-manual-build)\n\
    \x20 generate [--check | --settled] [<name>...]\n\
    \x20                    every file ci/generated.tsv names written again by its command,\n\
    \x20                    or the generators named alone; --check writes nothing and fails\n\
    \x20                    where a file differs; --settled runs them twice and fails where\n\
    \x20                    the second run writes a file\n\
    \x20 binding [<crate>...]\n\
    \x20                    the generated bindings to C libraries written again from their\n\
    \x20                    headers, those of the crates named or every one (decision 0261)\n\
    \x20 workspaces <user ID>\n\
    \x20                    where the user's QEMU tests' workspaces of this checkout lie: the\n\
    \x20                    user's directory and the prefix of their names, a tab between\n\n";

/// What `cargo xtask help` says.
pub(super) fn usage() -> String {
    format!(
        "{TASKS}{}\n\
         the variables of the caller's a run takes, a job handed no other ATOMOS_*:\n\
         {}\n\
         exit: 0 all ran and passed, 2 every failure classified, 4 something skipped, 1 failed,\n\
         \x20     3 usage\n",
        crate::plan::listed(),
        crate::inputs::listed()
    )
}
