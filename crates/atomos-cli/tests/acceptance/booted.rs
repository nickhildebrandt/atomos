// SPDX-License-Identifier: Apache-2.0

//! What a booted machine said on its console: that the initramfs handed
//! over, that the system came up, every claim it makes about itself, and
//! nothing that failed to start.

/// The handover, which is `atomos-init`'s whole job -- started by the
/// kernel, or in a measured run by the measurement's first program, which
/// the kernel starts, which mounts the machine's share and which becomes
/// `atomos-init` (M0.101): a measured run whose share was not mounted would
/// count nothing of this machine, and fails here rather than as a gap.
pub(crate) fn it_handed_over(said: &str) {
    let started = match atomos_testkit::measured::measurement() {
        Some(_) => {
            assert!(
                said.contains(atomos_engine::measured::KEPT),
                "the measured machine kept no counters:\n{}",
                tail(said)
            );
            format!("Run /{} as init process", atomos_engine::measured::INIT)
        }
        None => "Run /init as init process".to_owned(),
    };
    assert!(
        said.contains(&started),
        "the kernel did not reach our init:\n{}",
        tail(said)
    );
    assert!(
        !said.contains("cannot start this system"),
        "atomos-init refused to hand over:\n{}",
        tail(said)
    );
}

/// The driver of SHA-256 the kernel registers as the best of a processor
/// whose flags, as `/proc/cpuinfo` lists them, are `flags`: the order of
/// Linux's `sha256_ssse3` -- SHA-NI's where the processor has the SHA
/// extensions, AVX2's where it has AVX2 and BMI2, AVX's, SSSE3's -- and the
/// generic implementation, built in, where it has none. atomos's baseline
/// is x86-64-v2, which has SSSE3 and neither AVX nor anything later, so
/// each step is a processor atomos runs on (roadmap M15.87).
pub(crate) fn the_best_sha256_of(flags: &str) -> &'static str {
    let has = |wanted: &str| flags.split_whitespace().any(|flag| flag == wanted);
    if has("sha_ni") {
        "sha256-ni"
    } else if has("avx2") && has("bmi2") {
        "sha256-avx2"
    } else if has("avx") {
        "sha256-avx"
    } else if has("ssse3") {
        "sha256-ssse3"
    } else {
        "sha256-generic"
    }
}

/// The flags of a machine on KVM with this host's processor given without
/// the extensions `withheld`, as its `/proc/cpuinfo` would list them.
pub(crate) fn the_host_s_flags_without(withheld: &[atomos_qemu::machine::Extension]) -> String {
    let processor = std::fs::read_to_string("/proc/cpuinfo").expect("the host's processor");
    let flags = processor
        .lines()
        .find_map(|line| line.strip_prefix("flags"))
        .and_then(|rest| rest.split_once(':'))
        .map(|(_, flags)| flags)
        .expect("the processor's flags");
    let named: Vec<&str> = withheld
        .iter()
        .map(|extension| match extension {
            atomos_qemu::machine::Extension::Sha => "sha_ni",
        })
        .collect();
    flags
        .split_whitespace()
        .filter(|flag| !named.contains(flag))
        .collect::<Vec<_>>()
        .join(" ")
}

/// That dm-verity hashes the system with `driver`, as the kernel said when
/// `atomos-init` loaded its table: the processor's own instructions, whose
/// module `atomos-init` loaded before it, as it said -- VIA's hash engine's
/// driver, which every other processor refuses, left unsaid (roadmap
/// M15.87).
pub(crate) fn hashed_by(said: &str, driver: &str) {
    assert!(
        said.lines().any(|line| line.trim_end().ends_with(
            "atomos-init: the implementations of sha256 in sha256_ssse3 loaded for dm-verity"
        )),
        "atomos-init did not load the processor's implementations of SHA-256:\n{}",
        tail(said)
    );
    assert!(
        said.contains(&format!(
            "device-mapper: verity: sha256 using shash \"{driver}\""
        )),
        "dm-verity does not hash with {driver}:\n{}",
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
        // The hostname, from `hostname`.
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
    // The ingress program is attached to a network's device once it is
    // there, and with no profile none is: asked on the router, whose
    // devices are bound, it runs on every one.
    (
        "ingress:attached/",
        "and with no keyfile there is no device to attach the ingress program to",
    ),
    (
        "networks:way_out/",
        "and the default route follows from a connection that was brought up",
    ),
    (
        "networks:pppoe_",
        "the PPPoE session is part of the profile as well",
    ),
    // That Kea serves nothing on the network the machine only joined is
    // asked where that network's device is there: with none, no socket of
    // Kea's is no evidence, and its breaker could make none (stage 3 at
    // 0ee0371e). Kea itself runs, serving none of its networks, which are
    // missing -- a fault of the hardware, said, and no failed boot
    // (`ingress:served/`, the owner's decision of 2026-12-16).
    (
        "networks:serves_nothing/",
        "and with no device for the joined network, there is nothing to ask",
    ),
    // Kea held back while the ingress program does not protect a network
    // it serves, and serving it again once it does; and a card of the
    // network's taken off its bus and found again: with no device for the
    // network, there is nothing to hold back and no card. Asked on the
    // router, whose devices are bound.
    (
        "ingress:dhcp_held_back/",
        "and with no device for the network Kea serves, nothing is held back",
    ),
    (
        "ingress:late_port/",
        "and no card of the network Kea serves is there to take off its bus",
    ),
    // A network's frames judged as the network's, and its VLAN made again,
    // are asked of its device; and the network's Kea is bound to the
    // network's unit of the ingress program, which waits for the device:
    // with none, nothing is judged, nothing is made again, and that Kea
    // does not run -- by design, as the other networks' Keas do (decision
    // 0086). Asked on the router and the gateway, whose devices are bound.
    (
        "ingress:judged/",
        "and with no device for the network, no frame of it is judged",
    ),
    (
        "ingress:vlan_remade/",
        "and with no device for the network, no VLAN of it is made again",
    ),
    (
        "hardening:running/atomos-kea@",
        "and with no device for its network, the network's Kea does not start",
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
        "and so does refusing the world's one forged answer, which must first come through \
         with checking disabled",
    ),
    (
        "dns:threats/feodo",
        "and so does refusing what a threat feed lists, which is fetched from the internet \
         first: the resolver loads no list, and says no version of one",
    ),
    // The space after each word names the canary's claim alone: the rule
    // that drops by the set is in the ruleset whatever was fetched, and is
    // claimed whole (`/dropped`).
    (
        "firewall:blocked/feodo ",
        "and so does dropping what a feed lists: the loader adds a feed's canary to every \
         version believed, and with none fetched the set is empty -- `nft get element` says \
         \"No such file or directory\" of the element, not of the set, which the ruleset \
         declares (stage 3 at d03b39fa)",
    ),
    (
        "firewall:blocked/drop ",
        "and so does Spamhaus DROP's, for the same reason",
    ),
    (
        "firewall:blocked/",
        "and so does dropping what a threat list names, which is fetched from the internet \
         first: no version of a list is believed, and the firewall's sets stay empty",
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

/// Nothing the machine starts fails to: Unbound included, which serves a
/// network whose socket nothing names here -- the gateway is built without
/// settings, as an installation is, whose wiring is the installer's -- and
/// binds the network's address before it is there rather than refusing to
/// start (Q-091); and each network's Kea that is there, which starts and
/// serves it.
pub(crate) fn nothing_failed_to_start(said: &str) {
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
        // A network's unit of the XDP ingress program whose card is not
        // there: its wait for the device runs out and the unit is not
        // started -- "dependency", never failed -- a fault of the hardware
        // the owner decided fails no boot (2026-12-16, decision 0086). Kea's
        // start says it at the journal's critical level, which
        // `ingress:served/<network>` asserts where the claims are. The
        // network's own Kea, bound to that unit (decision 0086), is not
        // started with it, and says so the same way.
        .filter(|line| {
            !line.contains("Dependency failed for atomos-ingress@")
                && !line.contains("Dependency failed for atomos-kea@")
        })
        .collect();
    assert!(
        failures.is_empty(),
        "something failed to start: {failures:?}"
    );
    no_generator_failed(said);
}

/// How systemd 257 says that a program it waited for did not succeed
/// (`src/basic/process-util.c`, `wait_for_terminate_and_check`): "%s failed
/// with exit status %i.", "%s terminated by signal %s." and "%s failed due
/// to unknown reason." -- a generator named by its path, as the demo of
/// 2026-12-21 showed it: `(sd-exec-[219]:
/// /usr/lib/systemd/system-generators/systemd-ssh-generator failed with exit
/// status 1.`
const UNSUCCESSFUL: [&str; 3] = [
    " failed with exit status ",
    " terminated by signal ",
    " failed due to unknown reason.",
];

/// No generator failed at boot: what a generator would have made -- units,
/// mounts, sockets -- is missing without any unit failing to start, so the
/// line systemd says of it is the only trace. One of systemd's own that atomos
/// does not use is masked (`hardening`'s `MASKED_GENERATORS`), never left to
/// fail.
pub(crate) fn no_generator_failed(said: &str) {
    let failed: Vec<&str> = said
        .lines()
        .filter(|line| {
            line.contains("/system-generators/")
                && UNSUCCESSFUL.iter().any(|said| line.contains(said))
        })
        .collect();
    assert!(failed.is_empty(), "a generator failed at boot: {failed:?}");
}

/// What systemd says of a mount that did not happen: its own wait ran out,
/// what it needs did not start -- the pool's creation or its import -- or
/// the filesystem refused; and of a unit that failed.
const UNMOUNTED: &[&str] = &[
    "Timed out mounting",
    "Dependency failed for",
    "Failed to mount",
    "Failed to start",
];

/// The identifier of the disk that is the `number`th member of a pool, for
/// `role`: its table's, 1, or its partition's, 2.
fn pool_guid(number: u32, role: u8) -> atomos_image::gpt::Guid {
    let mut bytes = [role; 16];
    bytes[0] = u8::try_from(number).expect("a small number");
    atomos_image::gpt::Guid::from_bytes(bytes)
}

/// The list of the members [`pool_disks`] makes, as the installer lists them
/// for the ESP the machine starts from (Q-370).
pub(crate) fn pool_listed(pool: &str, disks: u32) -> String {
    let named: Vec<String> = (1..=disks)
        .map(|number| atomos_image::disk::member(pool, number))
        .collect();
    let members: Vec<(&str, atomos_image::gpt::Guid, atomos_image::disk::Transport)> = named
        .iter()
        .zip(1..=disks)
        .map(|(name, number)| {
            (
                name.as_str(),
                pool_guid(number, 2),
                atomos_image::disk::Transport::Internal,
            )
        })
        .collect();
    atomos_image::disk::members_list(&members)
}

/// The disks of a machine started from `disk` with the pool members
/// `members` beside it ([`pool_disks`]), each a virtio disk after its own.
pub(crate) fn beside_its_own(
    disk: &std::path::Path,
    members: &[std::path::PathBuf],
) -> Vec<atomos_qemu::machine::Disk> {
    std::iter::once(atomos_testkit::qemu::booted_from(disk))
        .chain(members.iter().enumerate().map(|(n, member)| {
            atomos_testkit::qemu::beside(member, atomos_qemu::machine::Bus::Virtio, n)
        }))
        .collect()
}

/// A disk for each of the `disks` members of the pool `pool`, in `at`: as
/// the installer marks a disk beside the one that boots -- one partition of
/// atomos's member type named `<pool>:<n>`, and nothing else -- which the
/// machine creates the pool on at its first start (Q-370), listed by
/// [`pool_listed`]. Sparse files of a gibibyte each.
pub(crate) fn pool_disks(at: &std::path::Path, pool: &str, disks: u32) -> Vec<std::path::PathBuf> {
    use std::io::{Seek as _, SeekFrom, Write as _};
    const BYTES: u64 = 1 << 30;
    (1..=disks)
        .map(|number| {
            let guid = |role: u8| pool_guid(number, role);
            let written = atomos_image::disk::member_disk(
                (guid(1), guid(2)),
                (pool, number),
                (BYTES / 512, atomos_image::sector::Size::Bytes512),
            )
            .expect("a member's table");
            let path = at.join(format!("member-{pool}-{number}.raw"));
            let mut file = std::fs::File::create(&path).expect("a disk file");
            file.set_len(BYTES).expect("its size");
            file.write_all(&written.front).expect("its table");
            file.seek(SeekFrom::Start(BYTES - written.back.len() as u64))
                .expect("its end");
            file.write_all(&written.back).expect("its backup table");
            path
        })
        .collect()
}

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

/// Whether the claim `claim` held on the boot that `said` it, failing a
/// boot that answered it not at all.
pub(crate) fn claim_held(said: &str, claim: &str) -> bool {
    reported(said)
        .iter()
        .find(|line| {
            line.starts_with(&format!("TESTD ok {claim} "))
                || line.starts_with(&format!("TESTD failed {claim} "))
        })
        .map_or_else(
            || panic!("{claim} was not answered:\n{}", tail(said)),
            |line| line.starts_with("TESTD ok "),
        )
}

/// The end of what a machine said, which is where a failure is.
pub(crate) fn tail(said: &str) -> String {
    let lines: Vec<&str> = said.lines().collect();
    lines[lines.len().saturating_sub(40)..].join("\n")
}
