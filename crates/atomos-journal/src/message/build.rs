// SPDX-License-Identifier: Apache-2.0

//! The messages of `atomos`, the command line, as it builds an image: what
//! its build engine, the modules a build runs and the registry client the
//! build fetches through say about their work (decision 0023 as amended
//! 2026-12-28). They are said through the build side's events
//! (`atomos_journal::event`) to whoever listens on the build host -- the
//! display of `atomos -v`, a test's capture -- and each is an instance of a
//! message here, as every entry of atomos's is (decision 0256): a test
//! matches what a build said by the message, never by its prose. A debug
//! line is none of them: its text is a constant of the code that says it
//! and its facts are its fields (decision 0352).

use super::declaration::messages;

messages! {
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

    /// The way from a tag to one object of a Git repository, walked.
    GIT_OBJECT_WALKED = {
        id: "git-object-walked",
        message_id: 0x0769_3f55_b988_4afe_8173_c834_10bf_2ca8,
        kind: Information,
        category: Build,
        title: "The way to one object of a Git repository was walked",
        explanation: "A download that is one object of a Git repository was \
                      pinned: its tag was found to name the commit its \
                      module pins, and each tree on its path was fetched \
                      alone, its name recomputed from its bytes, to the \
                      object the module pins. The line says the tag, the \
                      commit, the trees and the object, by Git's names.",
        remedy: "Nothing.",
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

    /// An index's table another test of the run holds, waited for. A
    /// compressed block waited for is a debug line of the engine's, as a
    /// file read from the store is: a pack waits for thousands.
    RECORD_AWAITED = {
        id: "record-awaited",
        message_id: 0x53df_f405_4291_44c1_a9e4_6202_722a_b8ae,
        kind: Information,
        category: Build,
        title: "A table another test of the run derives is waited for",
        explanation: "The build is one of a run of tests that share, besides \
                      their steps, the tables read of package indexes, each \
                      kept by its index's SHA-256. Another test of the run \
                      holds this one's name while it derives it: this build \
                      waits for what it keeps rather than deriving it twice. \
                      The line names the table's index.",
        remedy: "Nothing.",
        finding: None,
    };

    /// An index's table the build could not hold in the run's share. A
    /// compressed block not held is a debug line of the engine's.
    RECORD_NOT_HELD = {
        id: "record-not-held",
        message_id: 0xd777_cbc9_2258_4fc0_9cde_07a3_93a9_6d02,
        kind: Operational,
        category: Build,
        title: "A table could not be held in the run's share",
        explanation: "A build of a run of tests that share their tables holds \
                      each one's name in the run's share while it derives \
                      it, so that another test of the run waits for what it \
                      keeps. It could not hold this one -- the line says why \
                      --, so another test of the run may derive it too.",
        remedy: "Nothing for the image, which is the same either way; the \
                 table only costs a second derivation.",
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

    /// One of the image's own actions found in the output index.
    IMAGE_ACTION_FOUND = {
        id: "image-action-found",
        message_id: 0x5b92_5039_2497_f1ae_11e2_6f9e_37f9_4e69,
        kind: Information,
        category: Build,
        title: "One of the image's actions was found in the output index",
        explanation: "One of the image's own actions after its steps -- its \
                      caches, the pack or the unified kernel image's assembly \
                      -- was found in the output index under its key, and \
                      what it made was laid from the cache, held to its \
                      digest, rather than made again. The line says which \
                      action, its key and the digest of what it made.",
        remedy: "Nothing.",
        finding: None,
    };

    /// One of the image's own actions recorded, and its bytes not kept.
    IMAGE_ACTION_UNKEPT = {
        id: "image-action-unkept",
        message_id: 0x1f3e_40bc_de87_95d3_0180_02d4_d9a8_a235,
        kind: Operational,
        category: Build,
        title: "One of the image's actions is recorded, and its bytes are not kept",
        explanation: "The output index names what one of the image's actions \
                      made under its key, and the cache does not hold its \
                      bytes whole: collected since, or damaged and taken \
                      away as it was read. The action is made again, and \
                      its bytes kept.",
        remedy: "Nothing: the next build finds it.",
        finding: None,
    };

    /// One of the image's own actions found as the release's, and refused.
    IMAGE_ACTION_UNVOUCHED = {
        id: "image-action-unvouched",
        message_id: 0xc337_6c5b_4490_5bd7_cbbd_3078_cf04_d268,
        kind: Operational,
        category: Build,
        title: "An entry of the release's in the output index was refused",
        explanation: "The output index holds an entry of the release's \
                      namespace under the key of one of the image's actions, \
                      and no base line index vouches for it: the release \
                      job alone writes that namespace, so an entry nobody \
                      vouches for is one somebody wrote into the cache. It \
                      is not taken, and the action is made.",
        remedy: "Find who wrote into the cache's output index: no build writes \
                 the release's namespace.",
        finding: None,
    };

    /// One of the image's own actions made other bytes than recorded.
    IMAGE_ACTION_IRREPRODUCIBLE = {
        id: "image-action-irreproducible",
        message_id: 0x866e_965f_3e97_dcf7_f9f6_1752_d20c_cf39,
        kind: Operational,
        category: Build,
        title: "One of the image's actions made other bytes from the same inputs",
        explanation: "One of the image's own actions made an output whose \
                      digest is not the one the output index holds under its \
                      key: the same inputs made other bytes. The index keeps \
                      what it had (roadmap M15.45), and the line says both \
                      digests.",
        remedy: "Report it: an action keyed by everything it reads makes the \
                 same bytes every time, and one that does not reads \
                 something its key does not hold.",
        finding: None,
    };

    /// What became of the image's own actions, and what the cache served.
    IMAGE_ACTIONS_DONE = {
        id: "image-actions-done",
        message_id: 0x51f8_5c1e_dcf7_3e3e_0268_73d6_8869_dbf4,
        kind: Information,
        category: Build,
        title: "The image's actions were made or found",
        explanation: "The build says of the image's own actions after its \
                      steps -- its caches, the pack and the unified kernel \
                      image's assembly -- how many it made and how many it \
                      found in the output index, and how many blocks the \
                      pack's compressor compressed and the cache served, \
                      and how many of the package indexes' tables it \
                      derived and the cache served: what its record says \
                      under `actions`.",
        remedy: "Nothing.",
        finding: None,
    };

    /// One of the image's own actions awaited, another build making it.
    IMAGE_ACTION_AWAITED = {
        id: "image-action-awaited",
        message_id: 0xa4f9_1473_9e9c_6716_f72f_d8fc_f590_f7d6,
        kind: Information,
        category: Build,
        title: "One of the image's actions waits for another build making it",
        explanation: "Another build on the same cache -- a machine of the \
                      same run whose image is the same -- holds the key of \
                      one of the image's own actions while it makes it. This \
                      build waits, and finds what the other made once it is \
                      recorded, rather than making it a second time. The \
                      line says the action's key.",
        remedy: "Nothing.",
        finding: None,
    };
}
