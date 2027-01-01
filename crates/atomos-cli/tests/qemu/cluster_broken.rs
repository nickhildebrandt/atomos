// SPDX-License-Identifier: Apache-2.0

//! What the claims of a cluster's member said as their breakers took
//! away what they claim, read from the breaking run of the cluster's
//! test (`a_cluster_of_three_servers_is_healthy_and_keeps_its_quorum_when_one_is_gone`).

/// The device claim, in `said`'s round of claims broken, failed under
/// systemd's driver because the grant was lost when systemd applied the
/// container's scope again -- not at the driver's change, the container's
/// start or k3s's readiness: the claim prints why it failed, alone, after
/// its one-line command (roadmap M11.22).
pub(crate) fn the_grant_was_lost_where_systemd_applied_the_scope(said: &str) {
    let broken = said
        .split_once("each said as it is broken")
        .map_or("", |(_, broken)| broken);
    let granted = broken
        .lines()
        .find(|line| line.contains("\u{2713} k3s:granted_devices ["))
        .unwrap_or_default();
    assert!(
        granted.contains(
            "exited with exit status: 1: the grant was lost after a property of its own unit set"
        ),
        "{granted}"
    );
}

/// The pods' claims, in `said`'s round of claims broken, failed for what
/// their breakers took away (roadmap M5.157): with the bridge's drops
/// emptied, the forged frames the bridge alone holds went through to the
/// pod they were sent to, each said; with the pods' share taken out, one
/// pod's flood held the member's own connections to another member's API
/// server -- each line in what the test prints whole, the share's count
/// among them (attack-r26 measured 5 of 20).
pub(crate) fn the_pods_were_held_by_what_was_broken(said: &str) {
    let broken = said
        .split_once("each said as it is broken")
        .map_or("", |(_, broken)| broken);
    let line = |id: &str| {
        broken
            .lines()
            .find(|line| line.contains(&format!("\u{2713} {id} [")))
            .unwrap_or_default()
    };
    let ports = line("k3s:pod_ports");
    assert!(
        ports.contains("a datagram as pod c: not dropped by"),
        "{ports}"
    );
    // What the bridge alone holds goes through without it; a source of
    // another member's pods or of the member is held all the same by the
    // strict reverse-path check of `inet atomos`, which sees the bridged
    // frame on `cni0` (QEMU run of 2026-12-31: 0 of 3 each).
    for received in [
        "pod b received 3 of the datagrams as pod c;",
        "pod b received 3 of the datagrams with a priority tag;",
        "pod c received 3 of the datagrams from the hardware address of pod b;",
    ] {
        assert!(ports.contains(received), "{received}: {ports}");
    }
    for held in [
        "the datagrams as a pod of another member;",
        "the datagrams as the member;",
    ] {
        assert!(!ports.contains(held), "{held}: {ports}");
    }
    let share = line("k3s:pods_share");
    assert!(share.contains("under one pod's flood ("), "{share}");
}
