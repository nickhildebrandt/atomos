// SPDX-License-Identifier: Apache-2.0

//! What a booted machine said on its console: that the initramfs handed
//! over, that the system came up, every claim it makes about itself, and
//! nothing that failed to start.

/// The handover, which is `atomos-init`'s whole job.
pub(crate) fn it_handed_over(said: &str) {
    assert!(
        said.contains("Run /init as init process"),
        "the kernel did not reach our init:\n{}",
        tail(said)
    );
    assert!(
        !said.contains("cannot start this system"),
        "atomos-init refused to hand over:\n{}",
        tail(said)
    );
}

/// And then the system the configuration describes.
pub(crate) fn the_system_came_up(said: &str) {
    assert!(
        said.contains("Reached target multi-user.target"),
        "systemd did not finish starting:\n{}",
        tail(said)
    );
    for what in [
        // The build's own description, out of os-release, which is the
        // `identity` module's claim made true.
        "Welcome to Gateway for the Berlin office!",
        // The hostname, from `system.hostname`.
        "gw01",
        // The host key made on the machine rather than in the build
        // sandbox: Debian's unit, which runs only where there is none.
        "Finished sshd-keygen.service",
        "Started ssh.service",
        // The clock, which no configuration asked for.
        "Started chrony.service",
        // And the ruleset loading, which is nftables saying the file this
        // project generated is a ruleset -- the oracle that decides (§7).
        "Finished nftables.service",
    ] {
        assert!(said.contains(what), "{what:?} is missing:\n{}", tail(said));
    }
}

/// The claims this image does not make true yet, and why.
///
/// Every one of them is a thing that is **not built**, not a thing that is
/// broken: a failure outside this list is a regression, and a line in it that
/// matches nothing is work that has landed and a line somebody should delete.
/// Both are failures of this test, which is the point of writing it as a list
/// rather than as a count.
pub(crate) const NOT_BUILT_YET: &[(&str, &str)] = &[
    // One entry per kind rather than a blanket `networks:`, because the backend
    // itself is built now and a claim that passes has no business being
    // excused. Every one of these asks `nmcli` about a profile, or the kernel
    // about what a profile brings up, and there are no profiles: which socket
    // a network is on decides both the connection's type and a VLAN's parent,
    // so it comes from outside the configuration (the network phase, Q-052).
    (
        "networks:configured/",
        "there is no keyfile for the network yet",
    ),
    (
        "networks:address/",
        "an address lives in a keyfile, and there is none",
    ),
    (
        "networks:up/",
        "and with no keyfile no device carries the network's address",
    ),
    ("networks:vlan/", "so does a VLAN id"),
    (
        "networks:way_out/",
        "and the default route follows from a connection that was brought up",
    ),
    (
        "networks:pppoe_",
        "the PPPoE session is part of the profile as well",
    ),
    // The clock answers on its address on the network it serves, and with no
    // profile that address is on no interface: asked on the router, built with
    // its settings, it answers.
    (
        "time:answers/",
        "the served network's address comes with its keyfile, and there is none",
    ),
    // The dns claims that are about a file pass; the three that are about an
    // answer do not, and each for its own reason.
    (
        "dns:reaches/",
        "asking an upstream resolver needs a network, and the harness boots this machine with \
         no NIC",
    ),
    (
        "dns:answers_for_the_world",
        "and so does forwarding a query to one",
    ),
    (
        "dns:refuses_rebinding",
        "and so does refusing what one answers: the claim asks for an answer from the world, \
         and the machine's resolver reaches none",
    ),
    (
        "dns:validates",
        "and so does checking an answer's signatures, which only the world's signed answers have",
    ),
    (
        "dns:refuses_forgeries",
        "and so does refusing the world's one forged answer",
    ),
    (
        "time:synchronised",
        "and so does following a time server, which only a network reaches",
    ),
];

/// Every claim the configuration produced, answered on the machine itself.
///
/// §7 is explicit that reading back the file a module just wrote proves
/// nothing, so the daemon in the image asks the machine. What it cannot answer
/// from inside it says so about, by name, and that is not a pass either.
///
/// A claim about something not built yet says so itself, and is reported as
/// `unbuilt` rather than failed -- an installation's pool, which the
/// installer makes, and every claim of the journal's and the vault's kept on
/// it: `not_built` is for what a machine in a test cannot make true -- a
/// network with no keyfile, a wire nobody plugged in.
pub(crate) fn every_claim_it_makes_about_itself(
    said: &str,
    not_built: &[(&str, &str)],
    at_least: usize,
) {
    let reported = reported(said);
    let summary = reported
        .iter()
        .find_map(|line| line.strip_prefix("TESTD summary "))
        .unwrap_or_else(|| panic!("the daemon did not report:\n{}", tail(said)));

    let failures: Vec<&str> = reported
        .iter()
        .filter_map(|line| line.strip_prefix("TESTD failed "))
        .collect();

    let unexpected: Vec<&&str> = failures
        .iter()
        .filter(|failure| {
            !not_built
                .iter()
                .any(|(claim, _)| failure.starts_with(claim))
        })
        // A machine booted from QEMU's emulated FAT directory boots from a
        // disk with no GPT on it, so atomos-init finds no ESP to keep its ID
        // on, and says so; that one answer is the harness's, not the image's
        // (Q-149). Every other answer to the claim still fails -- and the
        // tests that boot a real disk hold it whole.
        .filter(|failure| {
            !(failure.starts_with("boot:machine_id_kept")
                && failure.contains("booted from no disk"))
        })
        .collect();
    assert!(
        unexpected.is_empty(),
        "{} claim(s) this image makes about itself are not true, and are not on the list of \
         things that are not built:\n{}",
        unexpected.len(),
        unexpected
            .iter()
            .map(|line| format!("  {line}"))
            .collect::<Vec<_>>()
            .join("\n")
    );

    for (claim, why) in not_built {
        assert!(
            failures.iter().any(|failure| failure.starts_with(claim)),
            "nothing beginning {claim:?} failed any more. It was on the list because {why}, so \
             either that is built now -- in which case delete the line -- or the claim stopped \
             being derived, which is worse"
        );
    }

    let answered: usize = summary
        .split_once(" answered")
        .and_then(|(count, _)| count.parse().ok())
        .unwrap_or_default();
    assert!(
        answered > at_least,
        "only {answered} claim(s) were answered on the machine, which is too few to mean \
         anything: {summary}"
    );
}

/// Nothing the machine starts fails to: dnsmasq included, which serves a
/// network whose socket nothing names here -- the gateway is built without
/// settings, as an installation is, whose wiring is the installer's -- and
/// binds the interface when it appears rather than refusing to start (Q-091).
pub(crate) fn nothing_failed_to_start(said: &str, not_mounted: &[(&str, &str)]) {
    let failures: Vec<&str> = said
        .lines()
        .filter(|line| {
            line.contains("Failed to start")
                // A mount's failure as the journal says it, whole: the
                // console's own line shortens the unit's name in the middle.
                || (line.contains("systemd[1]:") && UNMOUNTED.iter().any(|said| line.contains(said)))
        })
        // The daemon's own unit exits non-zero when a claim failed, which is
        // its report rather than the system failing to come up. What it found
        // is asserted where the claims are.
        .filter(|line| !line.contains("atomos-testd"))
        .filter(|line| !not_mounted.iter().any(|(unit, _)| line.contains(unit)))
        .collect();
    assert!(
        failures.is_empty(),
        "something failed to start: {failures:?}"
    );
    // And what is excused fails, loudly: a mount that waited quietly for a
    // pool that is not there would be the boot Q-061 decided against.
    for (unit, why) in not_mounted {
        assert!(
            said.lines().any(|line| line.contains(unit)
                && UNMOUNTED.iter().any(|said| line.contains(said))),
            "{unit} was excused ({why}) and did not fail: work that has landed, or a mount \
             that waits in silence:\n{}",
            tail(said)
        );
    }
}

/// What systemd says of a mount that did not happen: its own wait ran out,
/// what it needs did not start -- the pool's import -- or the filesystem
/// refused; and of the import itself, which failed.
const UNMOUNTED: &[&str] = &[
    "Timed out mounting",
    "Dependency failed for",
    "Failed to mount",
    "Failed to start",
];

/// What the gateway does not mount yet, and why: nothing creates its pool
/// yet -- the machine is to, at its first start (Q-370, M19.5) -- so its
/// import fails at boot, and each of its mounts with it, within the import's
/// time limit and visibly, because a machine whose data is not there is
/// broken (Q-061). The list falls away the day the machine creates its pool.
pub(crate) const NOT_MOUNTED_YET: &[(&str, &str)] = &[
    (
        "atomos-pool-import-system.service",
        "nothing creates the pool `system` yet (M19.5)",
    ),
    ("srv.mount", "the same pool"),
    ("var-lib-postgresql.mount", "the same pool"),
    (
        "var-log-journal.mount",
        "the same pool, which keeps the journal",
    ),
    (
        "systemd-journal-flush.service",
        "it moves the journal onto that mount, and waits for it",
    ),
];

/// What the daemon said, whichever way its lines reached the console.
///
/// systemd gives a service's output to the journal and to the console, and the
/// journal's copy comes back with the time and the program's name in front of
/// it. Which of the two a line arrived as is not something this test has an
/// opinion about.
pub(crate) fn reported(said: &str) -> Vec<&str> {
    said.lines()
        .filter_map(|line| line.find("TESTD ").map(|at| &line[at..]))
        .collect()
}

/// The end of what a machine said, which is where a failure is.
pub(crate) fn tail(said: &str) -> String {
    let lines: Vec<&str> = said.lines().collect();
    lines[lines.len().saturating_sub(40)..].join("\n")
}
