// SPDX-License-Identifier: Apache-2.0

//! The messages of `atomos`, the command line, as it builds an image: what
//! its build engine, the modules a build runs and the registry client the
//! build fetches through say about their work (decision 0023 as amended
//! 2026-12-28). They are said through the build side's events
//! (`atomos_journal::event`) to whoever listens on the build host -- the
//! display of `atomos -v`, a test's capture -- and each is an instance of a
//! message here, as every entry of atomos's is (decision 0256): a test
//! matches what a build said by the message, never by its prose.

use super::declaration::messages;

messages! {
    /// Every module of the build, asked once for its steps.
    MODULES_ASKED = {
        id: "modules-asked",
        message_id: 0x10c4_471a_b3bf_4256_be2d_8148_f30e_89e7,
        kind: Information,
        category: Build,
        title: "The build's modules were asked for their steps",
        explanation: "The build asked every module of its registry, once and \
                      in the registry's order, for the steps it plans for \
                      the configuration: what the steps read is gathered of \
                      those answers, and the plan derived of them. The line \
                      says how many modules were asked, and the \
                      configuration's name.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The build worked out its plan, in the time the line says.
    PLAN_WORKED_OUT = {
        id: "plan-worked-out",
        message_id: 0xa5e4_7729_0ef7_4e10_a699_6fc4_79a4_5779,
        kind: Operational,
        category: Build,
        title: "The build's plan was worked out",
        explanation: "The build worked out its plan -- the steps its modules \
                      ask for, in their order, each with the key its result \
                      is kept under -- from the configuration and what it \
                      pins, before any step ran. The line says how long \
                      that took.",
        remedy: "Nothing: the time is for whoever looks for what makes a \
                 build slow.",
        finding: None,
    };

    /// One step of the plan, planned.
    STEP_PLANNED = {
        id: "step-planned",
        message_id: 0xc640_b99b_70ac_4e98_9544_b3a7_2d00_d66b,
        kind: Operational,
        category: Build,
        title: "A step of the plan was planned",
        explanation: "One step of the build's plan: its place in the plan, \
                      the module that asks for it, what it does and the key \
                      its result is kept under in the cache. A later build \
                      whose step has the same key takes the kept result \
                      instead of running the step again.",
        remedy: "Nothing. A step that runs where it was expected to come \
                 from the cache differs from the earlier build's in its key, \
                 which this line says.",
        finding: None,
    };

    /// The plan's steps, counted.
    PLAN_COUNTED = {
        id: "plan-counted",
        message_id: 0x6a9a_5d63_0fc3_47b5_90f7_1012_c4df_346a,
        kind: Information,
        category: Build,
        title: "The plan's steps were counted",
        explanation: "How many steps the build's plan has, and how many of \
                      them run a program in the build sandbox, said before \
                      the first step runs.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The finished tree, packed.
    IMAGE_PACKED = {
        id: "image-packed",
        message_id: 0x1614_21f8_9458_4ce7_bb46_cd03_c081_66b2,
        kind: Information,
        category: Build,
        title: "The image was packed",
        explanation: "The build packed the finished tree into the root file \
                      system and the image, and says how many paths it \
                      packed and how large each of the two is; the stage's \
                      own line says how long it took.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The build's files, written.
    IMAGE_FILES_WRITTEN = {
        id: "image-files-written",
        message_id: 0xfa22_9640_532f_4b7f_b751_e21b_795c_5d33,
        kind: Information,
        category: Build,
        title: "The build's files were written",
        explanation: "The build wrote its files -- the image and what is \
                      recorded beside it -- where the command was told to, \
                      and says which it wrote; the stage's own line says \
                      how long that took.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The package tooling, taken out of the finished tree.
    PACKAGE_TOOLING_TAKEN_OUT = {
        id: "package-tooling-taken-out",
        message_id: 0xa61e_cdea_e857_4358_8cab_c9a8_d7fb_a6f8,
        kind: Information,
        category: Build,
        title: "The package tooling was taken out of the image",
        explanation: "The build took the package manager's tooling out of the \
                      finished tree, once every package was installed: the \
                      line counts the paths and the packages taken out, and \
                      says what was left of them.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The image's caches, built.
    IMAGE_CACHES_BUILT = {
        id: "image-caches-built",
        message_id: 0x017b_520c_9617_4bf6_87ea_4c9b_a36c_53a5,
        kind: Information,
        category: Build,
        title: "The image's caches were built",
        explanation: "The build ran the image's cache builders -- the caches \
                      programs on the machine would otherwise build at their \
                      first start -- in the finished tree, and says how many \
                      ran and which caches they wrote.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A step that installs packages, weighed.
    STEP_WEIGHED = {
        id: "step-weighed",
        message_id: 0x15e2_559f_8ec7_4568_bc0e_acd0_09b9_4a7f,
        kind: Operational,
        category: Build,
        title: "A step's packages were weighed",
        explanation: "A step that installs packages, weighed before it runs: \
                      how many packages it installs, how much room they take \
                      unpacked at most, and how long it may take besides its \
                      downloads and its waits for them, which the build's \
                      watchdog grants it.",
        remedy: "Nothing: whoever looks for why a step ran out of room or \
                 time reads its weight here.",
        finding: None,
    };

    /// The build's steps, done.
    STEPS_DONE = {
        id: "steps-done",
        message_id: 0x5abe_e1d1_1ced_4d34_9a44_c59b_c907_6287,
        kind: Information,
        category: Build,
        title: "The build's steps were done",
        explanation: "Every step of the build's plan was done: the line says \
                      how many ran, how many were taken from the cache, and \
                      how long they took together.",
        remedy: "Nothing.",
        finding: None,
    };

    /// Every step that installs packages, taken from the cache as the build
    /// sandbox cannot be made.
    STEPS_TAKEN_FROM_THE_CACHE = {
        id: "steps-taken-from-the-cache",
        message_id: 0xd422_303b_a794_4e79_aa87_2350_5d68_91ac,
        kind: Operational,
        category: Build,
        title: "Every step that installs packages is taken from the cache",
        explanation: "The build sandbox cannot be made on this host -- the \
                      line says why --, so every step that installs packages \
                      is taken from the cache, where its result is kept. A \
                      step whose result is not kept fails.",
        remedy: "Build where the build sandbox can be made -- a host that \
                 lets an unprivileged user make namespaces of its own -- \
                 where a step's result is not in the cache.",
        finding: None,
    };

    /// Packages asked for ahead of the steps that install them.
    PACKAGES_ASKED_AHEAD = {
        id: "packages-asked-ahead",
        message_id: 0xb9ad_6212_cff9_42ea_ad65_11a0_19c5_f4cb,
        kind: Information,
        category: Build,
        title: "Packages were asked for ahead of their steps",
        explanation: "The build asked for the packages of the steps still to \
                      run while earlier steps run, so that they are there \
                      when their steps begin: the line counts them and names \
                      the first step that needs them.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A step's control group, left behind.
    STEP_GROUP_LEFT_BEHIND = {
        id: "step-group-left-behind",
        message_id: 0x44e6_a942_ee0e_447c_a2f6_8a1c_b4cc_6355,
        kind: Operational,
        category: Build,
        title: "A step's control group was left behind",
        explanation: "The build measures each step's memory in a control \
                      group of its own, which it takes away when the step \
                      ends. The kernel did not let this one go -- the line \
                      says why --, so it stays beneath the build's own until \
                      the service manager stops the build's scope.",
        remedy: "Nothing for the build, which goes on. A group that stays \
                 still holds a process of the step: find it in the group \
                 the line names.",
        finding: None,
    };

    /// The files the way to sleep and back reads, listed for the service
    /// that holds them in memory.
    WAY_TO_SLEEP_LISTED = {
        id: "way-to-sleep-listed",
        message_id: 0x19d4_d224_6c18_4aca_9f06_3b52_8ebe_9dd6,
        kind: Information,
        category: Build,
        title: "The files the way to sleep reads were listed",
        explanation: "The image carries atomos-resident, the service that \
                      holds every file the way to sleep and back reads in \
                      memory, so that no step of it waits for a disk that \
                      sleeps inside itself (decision 0400). The build \
                      derived those files from the finished image and laid \
                      their list where the service reads it: the line says \
                      how many files it holds, and their size.",
        remedy: "Nothing.",
        finding: None,
    };

    /// Where a download is fetched from, as the lock list pins it.
    DOWNLOAD_SOURCE_PINNED = {
        id: "download-source-pinned",
        message_id: 0xe5c4_b10f_a8c6_4f54_9306_5e7a_b30c_45b3,
        kind: Information,
        category: Build,
        title: "A download is fetched where the lock list pins it",
        explanation: "A download the configuration names is fetched from the \
                      place the lock list pinned it at, which the line names.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A place of a download that does not hold it.
    DOWNLOAD_NOT_THERE = {
        id: "download-not-there",
        message_id: 0x16d0_8033_b339_4388_acae_4625_af49_4689,
        kind: Operational,
        category: Build,
        title: "A download is not where it was asked for",
        explanation: "One of the places a download is asked for at answered \
                      that it does not hold it, and the next place is asked.",
        remedy: "Nothing, where a later place holds it. Where none does, the \
                 build fails and names every place asked.",
        finding: None,
    };

    /// A download fetched and pinned.
    DOWNLOAD_FETCHED_AND_PINNED = {
        id: "download-fetched-and-pinned",
        message_id: 0x440b_92b2_5870_4cc8_8662_3cce_d6c5_44c1,
        kind: Operational,
        category: Build,
        title: "A download was fetched and pinned",
        explanation: "A download the configuration names, which the lock list \
                      did not pin yet, was fetched, and the lock list pins \
                      it now by the place, the size and the SHA-256 the line \
                      says: every later build fetches those bytes or fails.",
        remedy: "Nothing; the lock list's change is the configuration's to \
                 commit.",
        finding: None,
    };

    /// Something fetched that the build's cache could not keep.
    FETCHED_NOT_KEPT = {
        id: "fetched-not-kept",
        message_id: 0x33e8_88c9_b7fc_4c15_97be_2b34_477d_8e7b,
        kind: Operational,
        category: Build,
        title: "What was fetched was not kept",
        explanation: "A file the build fetched into its cache -- a \
                      dependency of a project, a file a recipe builds from, \
                      a crate -- could not be kept there: the line says what \
                      and why. This build uses it, and the next fetches it \
                      again.",
        remedy: "See why it was not kept: a cache directory that is full or \
                 not writable costs every build the fetch again.",
        finding: None,
    };

    /// A download fetched to be pinned that the build's cache could not
    /// keep.
    DOWNLOAD_NOT_KEPT = {
        id: "download-not-kept",
        message_id: 0xc3f9_0abd_3456_43e6_ab44_1a1b_d8dc_01d8,
        kind: Operational,
        category: Build,
        title: "A download fetched to be pinned was not kept",
        explanation: "A download the configuration names was fetched to be \
                      pinned, and the cache could not keep it: the line \
                      names the download, its place and why. The step that \
                      needs it fetches it again.",
        remedy: "See why it was not kept: a cache directory that is full or \
                 not writable costs the build the fetch again.",
        finding: None,
    };

    /// A supply of a project's dependencies not finished, left.
    SUPPLY_LEFT_UNFINISHED = {
        id: "supply-left-unfinished",
        message_id: 0xb3c0_741c_b4ca_4e5d_8b16_a434_9aca_8593,
        kind: Operational,
        category: Build,
        title: "A supply not finished was left behind",
        explanation: "The build lays a project's dependencies in a directory \
                      of its own before it takes them as the project's \
                      supply. This one was not finished and could not be \
                      taken away: the line names it and says why. The next \
                      supply of the project removes it.",
        remedy: "Nothing, unless the directory stays: then see why it could \
                 not be removed.",
        finding: None,
    };

    /// A result the cache keeps, which could not be read.
    CACHED_RESULT_UNREAD = {
        id: "cached-result-unread",
        message_id: 0x6a60_2cd1_bdaf_42c0_8d9d_bd17_2039_2e3e,
        kind: Operational,
        category: Build,
        title: "A result kept in the cache could not be read",
        explanation: "The cache keeps a result under the key the line names, \
                      and it could not be read -- the line says why --, so \
                      the result is built again.",
        remedy: "Nothing, where it is built again. A result that is never \
                 read again points at a cache that is damaged: remove the \
                 entry the line names.",
        finding: None,
    };

    /// A result built, which the cache could not keep.
    BUILT_RESULT_NOT_KEPT = {
        id: "built-result-not-kept",
        message_id: 0xcbda_3a64_9f99_489f_8911_3cd7_2edb_af5f,
        kind: Operational,
        category: Build,
        title: "A built result was not kept",
        explanation: "The build made a result under the key the line names, \
                      and the cache could not keep it -- the line says why \
                      --: this build uses it, and the next builds it again.",
        remedy: "See why it was not kept: a cache directory that is full or \
                 not writable costs every build the work again.",
        finding: None,
    };

    /// A recipe's result, taken from the cache.
    RECIPE_FROM_THE_CACHE = {
        id: "recipe-from-the-cache",
        message_id: 0xcac9_283d_dd66_4049_9c45_db48_ac12_e6fb,
        kind: Information,
        category: Build,
        title: "A recipe's result was taken from the cache",
        explanation: "A recipe the build needs was built before with the same \
                      key, and its result was taken from the cache instead of \
                      being built again.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A recipe, built.
    RECIPE_BUILT = {
        id: "recipe-built",
        message_id: 0xa0f2_bbfe_b18a_420a_a815_72cb_72c5_d6bf,
        kind: Information,
        category: Build,
        title: "A recipe was built",
        explanation: "A recipe the build needs was built in the recipe \
                      sandbox, in the time the line says.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A recipe another build makes, waited for.
    RECIPE_AWAITED = {
        id: "recipe-awaited",
        message_id: 0x08be_93e3_fb29_45cc_94e1_7770_09ca_5987,
        kind: Information,
        category: Build,
        title: "A recipe another build makes is waited for",
        explanation: "Another build on this host makes the same recipe now, \
                      and holds it while it does: this build waits for its \
                      result rather than making it twice.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A recipe this build could not hold.
    RECIPE_NOT_HELD = {
        id: "recipe-not-held",
        message_id: 0xf7ac_5f30_86f7_4153_bd6f_8766_3d98_33cf,
        kind: Operational,
        category: Build,
        title: "A recipe could not be held",
        explanation: "The build holds a recipe while it makes it, so that \
                      another build on the host waits for its result. It \
                      could not hold this one -- the line says why --, so \
                      another build may make it at the same time.",
        remedy: "Nothing for the result, which is the same either way. See \
                 why it could not be held where builds share the host.",
        finding: None,
    };

    /// A file, read from the store.
    STORED_FILE_READ = {
        id: "stored-file-read",
        message_id: 0xcab9_eaec_db99_47b3_8bf0_6376_ecc8_8999,
        kind: Information,
        category: Build,
        title: "A file was read from the store",
        explanation: "A file the build needs was in the store under the \
                      digest the line names, and was read from there rather \
                      than fetched.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A file, fetched into the store.
    STORED_FILE_FETCHED = {
        id: "stored-file-fetched",
        message_id: 0x918b_4fa3_8c66_48d4_bfa3_0a71_2bcc_a3d7,
        kind: Information,
        category: Build,
        title: "A file was fetched for the store",
        explanation: "A file the build needs was not in the store, and was \
                      fetched: the line names its digest, its size and \
                      whether the store kept it.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A mirror's file not taken, and Debian's network asked.
    MIRROR_FILE_NOT_TAKEN = {
        id: "mirror-file-not-taken",
        message_id: 0xd7f6_31c0_6eb6_4a52_a8c6_b6b7_6119_2f5a,
        kind: Operational,
        category: Build,
        title: "A mirror's file was not taken",
        explanation: "A mirror asked for a file of Debian's archive did not \
                      give it, or gave other bytes than the archive names: \
                      the line names the place and says why, and the file is \
                      asked of Debian's network instead.",
        remedy: "Nothing, where Debian's network gives it. A mirror passed \
                 over again and again is behind or broken.",
        finding: Some("mirror-passed-over"),
    };

    /// A raced mirror not forgotten.
    MIRROR_NOT_FORGOTTEN = {
        id: "mirror-not-forgotten",
        message_id: 0x0272_197a_ab60_4745_8b50_83eb_01ac_6b50,
        kind: Operational,
        category: Build,
        title: "A mirror that failed was not forgotten",
        explanation: "The mirror the last race chose failed, and the cache \
                      could not forget it -- the line says why --: the next \
                      race is run when the remembered one expires, in a week.",
        remedy: "See why the cache could not forget it; until then the next \
                 builds ask the failing mirror first.",
        finding: None,
    };

    /// The race's winner, not kept.
    MIRROR_WINNER_NOT_KEPT = {
        id: "mirror-winner-not-kept",
        message_id: 0x1901_ee71_526b_4d53_b4af_0507_22a3_51b0,
        kind: Operational,
        category: Build,
        title: "The mirror that won the race was not kept",
        explanation: "The build raced the mirrors of Debian's archive and \
                      chose the one that answered first, and the cache could \
                      not keep that choice -- the line says why --: the next \
                      build races again.",
        remedy: "See why the cache could not keep it; each race costs a build \
                 the time of one answer of every mirror.",
        finding: None,
    };

    /// A mirror of the race, which failed.
    MIRROR_RACE_LOST = {
        id: "mirror-race-lost",
        message_id: 0xdeb9_fe67_9e19_40a3_b30c_30e4_f64c_805c,
        kind: Operational,
        category: Build,
        title: "A mirror failed in the race",
        explanation: "One of the mirrors raced for Debian's archive did not \
                      answer with what the race asks for: the line names the \
                      address and says why. The race goes on without it.",
        remedy: "Nothing, where another mirror wins.",
        finding: None,
    };

    /// A file asked of snapshot.debian.org.
    SNAPSHOT_ASKED = {
        id: "snapshot-asked",
        message_id: 0xe9c0_0694_cdf7_4af5_ae47_65fa_6d40_d2a5,
        kind: Operational,
        category: Build,
        title: "A file was asked of snapshot.debian.org",
        explanation: "A file of Debian's archive the build pinned is gone \
                      from the mirrors -- the line says why --, so it is asked \
                      of snapshot.debian.org, which keeps every file the \
                      archive ever held.",
        remedy: "Nothing; a build of pinned files grows slower as more of \
                 them leave the mirrors.",
        finding: None,
    };

    /// An import of snapshot.debian.org waited for, asked again after a
    /// pause.
    SNAPSHOT_IMPORT_AWAITED = {
        id: "snapshot-import-awaited",
        message_id: 0x1efa_fe87_2a5e_44ea_b370_2402_094e_81e3,
        kind: Operational,
        category: Build,
        title: "An import of snapshot.debian.org is waited for",
        explanation: "The build takes the archive's state as \
                      snapshot.debian.org imported it, and the import it \
                      needs is not there yet: the archive was signed later \
                      than the newest import, or the newest import does not \
                      serve the file yet. It is asked again after the pause \
                      the line says, and the line counts the time waited \
                      against the most the build waits.",
        remedy: "Nothing, where the import comes. Where the most is waited, \
                 the build fails and says how long it waited and why.",
        finding: None,
    };

    /// A step's packages, fetched.
    PACKAGES_FETCHED = {
        id: "packages-fetched",
        message_id: 0xa734_e82f_ed85_45f1_b534_a553_92f6_fa15,
        kind: Information,
        category: Build,
        title: "A step's packages were fetched",
        explanation: "The packages of a step that installs them were had: \
                      how many were fetched and how many bytes, how many came \
                      from the pool of packages fetched before, and how long \
                      it took.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A step, taken from the cache.
    STEP_FROM_THE_CACHE = {
        id: "step-from-the-cache",
        message_id: 0x5d48_9c73_4c18_4c68_bde6_f2b7_6bdd_04f8,
        kind: Information,
        category: Build,
        title: "A step was taken from the cache",
        explanation: "A step of the plan was done before with the same key, \
                      and its result was taken from the cache instead of \
                      running it again.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The key a step's result was found under.
    STEP_FOUND = {
        id: "step-found",
        message_id: 0xbcee_5cb8_8232_4082_80d2_c0f2_0e7b_5da9,
        kind: Information,
        category: Build,
        title: "A step's result was found by its key",
        explanation: "The key a step taken from the cache was found under, \
                      which a later build's step of the same key finds too.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A step, run.
    STEP_RAN = {
        id: "step-ran",
        message_id: 0xacd9_e008_4d3f_4523_a36f_0fb3_b91c_ae80,
        kind: Information,
        category: Build,
        title: "A step was run",
        explanation: "A step of the plan was run, as no result was kept under \
                      its key.",
        remedy: "Nothing.",
        finding: None,
    };

    /// What a step that ran changed, and whether its result was kept.
    STEP_CHANGED = {
        id: "step-changed",
        message_id: 0xb062_8568_da97_447f_9cde_4985_6170_2033,
        kind: Operational,
        category: Build,
        title: "What a step changed",
        explanation: "A step that ran: its key, how many paths of the tree it \
                      changed, and whether the cache kept its result for the \
                      next build.",
        remedy: "Nothing; a result not kept is said once more, among the \
                 build's warnings.",
        finding: None,
    };

    /// A step another test of the run holds, waited for.
    STEP_AWAITED = {
        id: "step-awaited",
        message_id: 0x53ce_bda5_f395_4b04_aff7_ae1a_44ad_9b22,
        kind: Information,
        category: Build,
        title: "A step another test of the run holds is waited for",
        explanation: "The build is one of a run of tests that share their \
                      steps, and another test of the run holds this step's \
                      key while it runs the step: this build waits for the \
                      result it keeps rather than running the step twice.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A step the build could not hold in the run's share.
    STEP_NOT_HELD = {
        id: "step-not-held",
        message_id: 0x71a6_f30e_5572_4227_9d97_acd1_ec34_19f1,
        kind: Operational,
        category: Build,
        title: "A step could not be held in the run's share",
        explanation: "A build of a run of tests that share their steps holds \
                      each step's key in the run's share, so that another \
                      test of the run waits for its result. It could not \
                      hold this one -- the line says why --, so another test \
                      of the run may run the step too.",
        remedy: "Nothing for the result, which is the same either way; the \
                 step only costs a second run.",
        finding: None,
    };

    /// A program of a step left running, ended with the step.
    PROGRAM_LEFT_RUNNING = {
        id: "program-left-running",
        message_id: 0x8d46_3f39_27a5_417d_afe4_659b_b6b5_6141,
        kind: Operational,
        category: Build,
        title: "A program left a process running",
        explanation: "A program of a step started a process and ended without \
                      waiting for it: the process was ended with the step. \
                      The line names the program and the process.",
        remedy: "Nothing for the build. A package whose script leaves a \
                 daemon behind starts it where it should not: report it to \
                 the package.",
        finding: Some("command-left-a-process"),
    };

    /// The tree on disk, brought up to date.
    TREE_BROUGHT_UP_TO_DATE = {
        id: "tree-brought-up-to-date",
        message_id: 0x6e57_0814_f796_498b_9f09_43cf_6af7_d01c,
        kind: Information,
        category: Build,
        title: "The tree on disk was brought up to date",
        explanation: "The build keeps the image's tree in memory and lays it \
                      on disk for the build sandbox: the paths that changed \
                      since it was laid last were brought up to date, which \
                      the line counts.",
        remedy: "Nothing.",
        finding: None,
    };

    /// How much of their room a step's programs used.
    UPPER_LAYER_HELD = {
        id: "upper-layer-held",
        message_id: 0xff0f_d2e7_acce_41d6_b3ac_a8b5_e496_b21e,
        kind: Operational,
        category: Build,
        title: "How much of their room a step's programs used",
        explanation: "The programs of a step write into a layer of bounded \
                      room above the image's tree: the line says how much of \
                      it they used, and whether they filled it.",
        remedy: "Nothing, where they did not fill it. Programs that fill it \
                 fail for room, which the step's error says.",
        finding: None,
    };

    /// The sandbox's directory, not taken away.
    SANDBOX_DIRECTORY_LEFT = {
        id: "sandbox-directory-left",
        message_id: 0xe9eb_a4ec_d8df_4971_b427_4ea5_5eb5_db07,
        kind: Operational,
        category: Build,
        title: "The sandbox's directory was left behind",
        explanation: "The build sandbox's directory could not be taken away \
                      after the step -- the line says why --, and the next \
                      build clears it.",
        remedy: "Nothing, unless it stays: then see why it cannot be \
                 removed.",
        finding: None,
    };

    /// Something of a file a step's program set, left out of the tree.
    FILE_ATTRIBUTE_LEFT_OUT = {
        id: "file-attribute-left-out",
        message_id: 0xaf74_f997_6ee6_481a_aa9b_2b72_7a90_c5ff,
        kind: Operational,
        category: Build,
        title: "Something of a file was left out of the tree",
        explanation: "A program a step ran in the build sandbox set on a file \
                      what no image carries -- a mode bit that raises a \
                      privilege, an access control list that says more than \
                      the file's mode, an extended attribute or a file \
                      capability --, and the build sandbox read the file back \
                      into the tree without it: the line names the file and \
                      what was left out.",
        remedy: "Nothing: no file of an image raises a privilege, and \
                 elevation is run0's (decision 0325). A program that cannot \
                 work without what was left out is no program for an image \
                 as it stands.",
        finding: None,
    };

    /// The environment and the tree a step's programs run on.
    SANDBOX_ENVIRONMENT = {
        id: "sandbox-environment",
        message_id: 0x9d89_0b33_aa78_454c_8d2f_8663_2c48_ec79,
        kind: Information,
        category: Build,
        title: "The environment a step's programs run in",
        explanation: "The environment variables a step's programs are given \
                      in the build sandbox, and how many paths the tree they \
                      run on has.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A command run in the build sandbox.
    SANDBOX_COMMAND = {
        id: "sandbox-command",
        message_id: 0x20c5_966e_12d3_4aa9_956b_0a4b_9d28_8cda,
        kind: Information,
        category: Build,
        title: "A command was run in the build sandbox",
        explanation: "A command a step runs in the build sandbox, and the \
                      grant it runs under.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The build sandbox, ended.
    SANDBOX_ENDED = {
        id: "sandbox-ended",
        message_id: 0x2421_0e76_80d6_4801_a619_9d46_4867_1463,
        kind: Operational,
        category: Build,
        title: "The build sandbox ended",
        explanation: "The build sandbox of a step ended: whether its programs \
                      did what they were asked, and how long it took.",
        remedy: "Nothing; a step that failed says why in its error.",
        finding: None,
    };

    /// A line of what a recipe's build said.
    RECIPE_SAID = {
        id: "recipe-said",
        message_id: 0x3be3_0e2d_ca9e_437d_91e4_c38b_1e63_b58d,
        kind: Operational,
        category: Build,
        title: "What a recipe's build said",
        explanation: "A recipe built in the recipe sandbox: what it ran, how \
                      it ended and how long it took, a line each.",
        remedy: "Nothing; a recipe that failed says why in its error.",
        finding: None,
    };

    /// A command a module asked the build sandbox, to read its answer.
    SANDBOX_ASKED = {
        id: "sandbox-asked",
        message_id: 0x4cd8_25fe_53fa_43a0_ac1a_3734_b98c_2188,
        kind: Information,
        category: Build,
        title: "A question was asked in the build sandbox",
        explanation: "A module asked a command in the build sandbox, under \
                      the grant the line names, to read what it answers \
                      about the tree.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A line a program of the build sandbox wrote.
    PROGRAM_WROTE = {
        id: "program-wrote",
        message_id: 0x0484_c1f0_f040_4542_962f_e518_c23c_4592,
        kind: Operational,
        category: Build,
        title: "A program of the build sandbox wrote a line",
        explanation: "A line a program a step runs in the build sandbox \
                      wrote, indented, its ending white space aside: a byte \
                      that is no part of UTF-8 is the replacement character. \
                      The last of them are said again where the step fails.",
        remedy: "Nothing; what a failing program wrote is where its failure \
                 is explained.",
        finding: None,
    };

    /// SSSD, asked for the subordinate ids of the account that builds.
    SSSD_ASKED = {
        id: "sssd-asked",
        message_id: 0xa74a_8c79_c763_495c_bfb2_90a1_46fd_a4ae,
        kind: Information,
        category: Build,
        title: "SSSD was asked for the subordinate ids of the account that builds",
        explanation: "The host's nsswitch.conf names SSSD as the source of \
                      subordinate ids, and the build asks it over its \
                      socket as newuidmap does, so that the range it \
                      chooses is the one newuidmap grants: the line names \
                      the socket, the question -- the account's name or \
                      its ranges -- and how long the build waits for the \
                      answer at most. It is said before the question, since \
                      the build waits in silence otherwise.",
        remedy: "Nothing. A build that waits here waits on SSSD, whose own \
                 log says why it does not answer.",
        finding: None,
    };

    /// A variable of the configuration, resolved.
    VARIABLE_RESOLVED = {
        id: "variable-resolved",
        message_id: 0x0142_63a8_3e48_467f_8b3a_9dde_e824_7f09,
        kind: Information,
        category: Build,
        title: "A variable was resolved",
        explanation: "A variable of the configuration was given its value \
                      the way the configuration says -- the line says which \
                      and how --, in the time the line says.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The command a variable's value is resolved by, run.
    VARIABLE_COMMAND_RUN = {
        id: "variable-command-run",
        message_id: 0xbc45_4eab_b163_42ed_b090_974d_31ce_f7b4,
        kind: Information,
        category: Build,
        title: "A variable's command was run",
        explanation: "The command the configuration resolves a variable by \
                      was run, where the line says.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A stage of the build, past its limit.
    STAGE_OVERRAN = {
        id: "stage-overran",
        message_id: 0x0517_b877_7301_4510_b01e_9a5e_c588_8b30,
        kind: Operational,
        category: Build,
        title: "A stage of the build ran past its limit",
        explanation: "The build's watchdog grants each stage of the build a \
                      time, credited with what it waits for, and this one \
                      ran past it: its programs were ended and the build \
                      fails. The line says the stage, its limit, what it \
                      waited and what was running.",
        remedy: "See what was running, which the line names: a program that \
                 waits for an answer that never comes, or work larger than \
                 the stage's limit.",
        finding: None,
    };

    /// dpkg, run for a step.
    DPKG_RUN = {
        id: "dpkg-run",
        message_id: 0x57b8_be92_4a12_4b8b_894f_a3b1_2272_70eb,
        kind: Information,
        category: Build,
        title: "dpkg was run",
        explanation: "The package step ran dpkg in the build sandbox, for \
                      what the line says.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A path a package's script made, taken away.
    PACKAGE_PATH_TAKEN_AWAY = {
        id: "package-path-taken-away",
        message_id: 0x32f9_e7d6_bc1c_4cbf_a8be_86b1_8b70_b67c,
        kind: Information,
        category: Build,
        title: "A path a package's script made was taken away",
        explanation: "A path in or above systemd's directories that the \
                      package's scripts made and dpkg would have left out \
                      was taken away, as dpkg leaves it out: the line says \
                      the path and why.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A log file no package ships, taken out.
    LOG_FILE_TAKEN_OUT = {
        id: "log-file-taken-out",
        message_id: 0x0e79_e9c4_c7ad_4b74_85e7_3f98_f962_3359,
        kind: Information,
        category: Build,
        title: "A log file no package ships was taken out",
        explanation: "A package's scripts wrote a log file no package ships, \
                      which an image does not carry: it was taken out of the \
                      tree.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The ingress's XDP program, laid in the image.
    XDP_PROGRAM_LAID = {
        id: "xdp-program-laid",
        message_id: 0xdc0b_6858_a4c3_49a1_be1a_cc19_5aaf_39f6,
        kind: Information,
        category: Build,
        title: "The ingress's XDP program was laid in the image",
        explanation: "The ingress module laid its XDP program's object in the \
                      image: the line says whether it was built or taken \
                      from the cache, its key, its size and the SHA-256 the \
                      configuration pins its source by.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A file that would make every machine of the image alike, taken out.
    MACHINE_UNIQUE_FILE_TAKEN_OUT = {
        id: "machine-unique-file-taken-out",
        message_id: 0xfb23_13aa_de4f_4cac_a5d0_3968_0d73_c736,
        kind: Information,
        category: Build,
        title: "A file each machine makes for itself was taken out",
        explanation: "A file each machine must make for itself -- an \
                      identifier, a key -- was made during the build: it was \
                      taken out, and the line says who made it and how the \
                      machine makes its own.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A unit's link the preset disables, taken.
    PRESET_LINK_TAKEN = {
        id: "preset-link-taken",
        message_id: 0x3245_f842_5109_45e4_ad90_4ed5_2e87_4c58,
        kind: Operational,
        category: Build,
        title: "A unit's link the preset disables was taken",
        explanation: "A package's unit was enabled by a link that the image's \
                      preset disables, and the link was taken away, so that \
                      the unit starts only where the configuration says \
                      (Q-398).",
        remedy: "Nothing; enable the unit in the configuration where it \
                 should start.",
        finding: None,
    };

    /// A unit's link a package's script made for every user, taken.
    SCRIPT_LINK_TAKEN = {
        id: "script-link-taken",
        message_id: 0xd575_037e_4644_45ad_abbe_0664_a0f6_ce54,
        kind: Operational,
        category: Build,
        title: "A unit's link a package's script made was taken",
        explanation: "A package's script enabled a unit for everybody by a \
                      link of its own, and the link was taken away, so that \
                      the unit starts only where the configuration says \
                      (Q-398).",
        remedy: "Nothing; enable the unit in the configuration where it \
                 should start.",
        finding: None,
    };

    /// OpenZFS, built and installed.
    ZFS_INSTALLED = {
        id: "zfs-installed",
        message_id: 0xa4a1_fa31_9201_4458_8ecb_644e_7129_02fa,
        kind: Information,
        category: Build,
        title: "OpenZFS was installed",
        explanation: "The ZFS module installed OpenZFS for the image's \
                      kernel: the line says the version, whether it was \
                      built or taken from the cache, its key, the package it \
                      was installed as and how long that took.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A path of the OpenZFS package, left out.
    ZFS_PATH_LEFT_OUT = {
        id: "zfs-path-left-out",
        message_id: 0xe3f6_4056_4266_4f5e_b0eb_9ad2_7707_2e48,
        kind: Information,
        category: Build,
        title: "A path was left out of the OpenZFS package",
        explanation: "A path OpenZFS's build installs that the image does not \
                      carry was left out of the package the ZFS module \
                      makes: the line says which and why.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A registry, asked.
    REGISTRY_ASKED = {
        id: "registry-asked",
        message_id: 0xf4fd_a6e8_6c5b_47b1_a74c_94a6_558e_dde4,
        kind: Information,
        category: Build,
        title: "A registry was asked",
        explanation: "The registry client asked a registry of container \
                      images: the method, the address and the media types it \
                      accepts.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A registry that did not answer.
    REGISTRY_UNANSWERED = {
        id: "registry-unanswered",
        message_id: 0x4073_ab3d_71e5_4051_b005_8bc8_e2b5_44ba,
        kind: Operational,
        category: Build,
        title: "A registry did not answer",
        explanation: "A registry of container images did not answer the \
                      registry client's request, after the time the line \
                      says; the error the request fails with says why.",
        remedy: "See the error: a registry out of reach, or a network that \
                 drops the connection.",
        finding: None,
    };

    /// A registry's answer.
    REGISTRY_ANSWERED = {
        id: "registry-answered",
        message_id: 0x33da_b692_12c5_4bda_9dbb_51ae_0491_14d2,
        kind: Information,
        category: Build,
        title: "A registry answered",
        explanation: "A registry of container images answered the registry \
                      client: the status, how many bytes were read and how \
                      long it took.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A transfer, asked again.
    TRANSFER_ASKED_AGAIN = {
        id: "transfer-asked-again",
        message_id: 0x2b9e_575a_9bc2_4965_8ae1_e04f_299c_64bf,
        kind: Operational,
        category: Build,
        title: "A transfer was asked again",
        explanation: "A transfer of a file the build fetches failed in a way \
                      that may pass -- the line says why --, and it is asked \
                      again after a pause, from the byte it had.",
        remedy: "Nothing, where it succeeds. Where it does not, the build \
                 fails and says every attempt.",
        finding: None,
    };

    /// A transfer that came at the line's floor, asked again.
    TRANSFER_TOO_SLOW = {
        id: "transfer-too-slow",
        message_id: 0x6467_3783_97d7_4d52_8a3c_9c99_b54f_1c63,
        kind: Operational,
        category: Build,
        title: "A transfer too slow was asked again",
        explanation: "A transfer's bytes came no faster than the slowest the \
                      fetcher takes from a line, and it was asked again, \
                      where another connection may be faster.",
        remedy: "Nothing, where it succeeds. A place always this slow is \
                 better replaced by another.",
        finding: None,
    };

    /// How many connections a host is asked over.
    HOST_CONNECTIONS_CHANGED = {
        id: "host-connections-changed",
        message_id: 0x1aec_5020_b68d_4f76_9736_bb1e_7100_4103,
        kind: Information,
        category: Build,
        title: "A host is asked over another number of connections",
        explanation: "The fetcher asks each host over as many connections as \
                      it serves well: the line names the host, how many it \
                      asks over now, how many before, and why -- a host that \
                      refused more, or one quiet again.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A host whose ranges are not relied on.
    HOST_RANGES_NOT_RELIED_ON = {
        id: "host-ranges-not-relied-on",
        message_id: 0x8a0d_3af0_d677_4350_8a57_64a6_0d26_cb6d,
        kind: Operational,
        category: Build,
        title: "A host's ranges are not relied on",
        explanation: "A host answered a request for a range of a file with \
                      something else than that range: from now on, its files \
                      are fetched whole.",
        remedy: "Nothing; a large file from such a host takes longer.",
        finding: None,
    };

    /// A transfer begun anew, as an earlier one's bytes were not its own.
    TRANSFER_BEGUN_ANEW = {
        id: "transfer-begun-anew",
        message_id: 0x3049_a2d6_9026_43ae_b16a_3990_472a_908f,
        kind: Information,
        category: Build,
        title: "A transfer was begun anew",
        explanation: "The bytes an earlier transfer of a file left were not \
                      the file's, and the transfer was begun from its first \
                      byte.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A place that served other bytes than the file it names, passed over.
    SOURCE_SERVED_OTHER_BYTES = {
        id: "source-served-other-bytes",
        message_id: 0x1c87_e2d4_d409_454d_8e5f_f1b2_04a6_55b0,
        kind: Operational,
        category: Build,
        title: "A place served other bytes than the file it names",
        explanation: "A place a file is fetched from served bytes whose \
                      SHA-256 is not the file's -- a mirror that tampered, or \
                      lost it --, and the next place is asked, from the \
                      file's first byte: nothing of what it served is kept.",
        remedy: "Nothing, where a later place serves it. A place that serves \
                 other bytes again and again is to be dropped from the \
                 configuration.",
        finding: Some("mirror-passed-over"),
    };

    /// A place of a file that failed, and the next asked.
    SOURCE_FAILED = {
        id: "source-failed",
        message_id: 0x4394_7829_d94d_483c_998b_11a8_cc66_91fd,
        kind: Operational,
        category: Build,
        title: "A place of a file failed",
        explanation: "A place a file is fetched from failed -- the line names \
                      it and says why --, and the next place is asked, with \
                      what the earlier ones gave kept.",
        remedy: "Nothing, where a later place serves it.",
        finding: Some("mirror-passed-over"),
    };

    /// The last place of a file that failed.
    LAST_SOURCE_FAILED = {
        id: "last-source-failed",
        message_id: 0x5c35_7475_02d5_4d41_b593_9c02_321c_16a7,
        kind: Operational,
        category: Build,
        title: "The last place of a file failed",
        explanation: "The last place a file is fetched from failed -- the \
                      line names it and says why --: no place is left to \
                      ask, and the file cannot be had.",
        remedy: "See the error the build fails with, which says every place \
                 asked.",
        finding: None,
    };

    /// A file that cannot be had.
    FILE_NOT_HAD = {
        id: "file-not-had",
        message_id: 0x1fcd_b241_a027_48a0_9ab1_e262_c165_51d9,
        kind: Operational,
        category: Build,
        title: "A file could not be had",
        explanation: "The fetch of a file ended without it -- its last place \
                      failed, or a place answered so that asking it again or \
                      elsewhere would not change it --: the line names the \
                      place and says why, and whoever waits for the file is \
                      told it cannot be had.",
        remedy: "See the error the build fails with, which says every place \
                 asked.",
        finding: None,
    };

    /// A transfer, done.
    TRANSFER_DONE = {
        id: "transfer-done",
        message_id: 0x2c9a_4741_40a9_4d55_b6f1_4621_78bf_8175,
        kind: Information,
        category: Build,
        title: "A transfer was done",
        explanation: "A transfer of a file the build fetches was done: the \
                      address, how many bytes arrived, how long it took and, \
                      where only a range was asked, which.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The container images a build packs, taken from the cache.
    CONTAINER_IMAGES_KEPT = {
        id: "container-images-kept",
        message_id: 0x5608_1b8b_33a4_4488_8a1c_bb6d_1f08_d054,
        kind: Information,
        category: Build,
        title: "The container images were taken from the cache",
        explanation: "The layout of the container images the line names was \
                      in the cache under the key of what they are packed of, \
                      and was taken from there rather than packed again.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The container images a build packs, packed.
    CONTAINER_IMAGES_PACKED = {
        id: "container-images-packed",
        message_id: 0xac37_3a85_15cd_4e5d_8e9f_762b_7d78_430a,
        kind: Information,
        category: Build,
        title: "The container images were packed",
        explanation: "The container images the line names were packed into \
                      one layout of the size it says; the line says too \
                      whether the cache kept it for the next build.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The firmware releases' manifest named a file no longer kept, so the releases were unpacked again.
    FIRMWARE_UNPACKED_AGAIN = {
        id: "firmware-unpacked-again",
        message_id: 0xc0a4_5eec_9b33_4169_9368_e1c3_8af3_b4c5,
        kind: Information,
        category: Build,
        title: "The firmware's releases were unpacked again",
        explanation: "The firmware's releases -- linux-firmware, the processors' \
                      microcode, the sound firmware -- are unpacked once \
                      and their files kept by their hashes beside a manifest \
                      of them. The manifest was kept, and a file it names \
                      no longer was: the cache let it go. The releases are \
                      unpacked again, and the files kept anew.",
        remedy: "Nothing: the build goes on. A file let go again and again points \
                 at a cache too small for what the builds keep.",
        finding: None,
    };

    /// The firmware the kernel's modules ask for, laid in the image.
    FIRMWARE_LAID = {
        id: "firmware-laid",
        message_id: 0x0f50_4846_9dbb_43b5_bd6e_153f_bda9_1814,
        kind: Information,
        category: Build,
        title: "The firmware the kernel's modules ask for was laid",
        explanation: "The kernel's step laid in the image the firmware files the \
                      image's modules ask for, taken from the firmware's \
                      releases. The line says for how many modules, how \
                      many entries were laid, whether the releases' \
                      manifest was kept or unpacked anew, and its key.",
        remedy: "Nothing.",
        finding: None,
    };

    /// Of one firmware release, what was laid and what was not.
    FIRMWARE_RELEASE_LAID = {
        id: "firmware-release-laid",
        message_id: 0xbf84_3e3a_e35b_4d54_abd8_ff98_fa53_4458,
        kind: Information,
        category: Build,
        title: "A firmware release's files were laid",
        explanation: "Of one firmware release, the kernel's step laid the \
                      files and links the image's drivers ask for. The line \
                      says how many of each, which the consent withheld, \
                      which were asked for and listed nowhere in the \
                      release's WHENCE, and NVIDIA's, which atomos does not \
                      take (D-20261227-1051).",
        remedy: "Nothing, where what is withheld or listed nowhere is \
                 meant so; otherwise see the hardware categories the image \
                 takes.",
        finding: None,
    };

    /// A firmware release left out, its licence not admitted by the project's consent.
    FIRMWARE_RELEASE_LEFT_OUT = {
        id: "firmware-release-left-out",
        message_id: 0x9a68_348a_37f7_4082_a862_48ea_11e0_4ebd,
        kind: Information,
        category: Build,
        title: "A firmware release was left out by the consent",
        explanation: "A firmware release the image's hardware asks for has a \
                      licence that is known not to be free, and the \
                      project's consent takes no proprietary part: the \
                      release is left out of the image. The line names the \
                      release and its licence's reason.",
        remedy: "Nothing, where the machine does without it; otherwise take \
                 what is proprietary.",
        finding: None,
    };

    /// A firmware release's licence table named a file the image does not hold.
    FIRMWARE_FILE_NOT_HELD = {
        id: "firmware-file-not-held",
        message_id: 0x0ad3_4671_0feb_4110_a3fa_2f30_2399_e545,
        kind: Operational,
        category: Build,
        title: "A firmware file the licence table names is not in the image",
        explanation: "The image's bill of materials lists the firmware's files \
                      by each release's licence table, which the kernel's \
                      step lays beside them. The table names a file the \
                      image does not hold as a file, so the bill does not \
                      name it: the table and the files laid disagree.",
        remedy: "Report it: the kernel's step writes the table of the files it \
                 lays, so the two never part on their own.",
        finding: None,
    };

    /// What a recipe was made of, which the cache could not keep beside its result.
    RECIPE_REFERENCES_NOT_KEPT = {
        id: "recipe-references-not-kept",
        message_id: 0x415a_56ea_c781_453f_aff3_ec0d_63d2_348f,
        kind: Operational,
        category: Build,
        title: "What a recipe was made of was not kept",
        explanation: "A recipe's result is kept with the list of what it was \
                      made of, so that a collection of the cache keeps them \
                      while the result is kept. The list could not be kept \
                      -- the line says the recipe's key and why --: the \
                      result is kept all the same, and a collection may take \
                      what it was made of before it.",
        remedy: "See why it was not kept: a cache directory that is full or \
                 not writable.",
        finding: None,
    };
}
