// SPDX-License-Identifier: Apache-2.0

//! The SSH host key agent's unit where the device vault keeps the host
//! key: taken from the keyring by the agent's own main process and kept
//! across its own restarts in systemd's store (the coordinator's ruling on
//! speed-r15 D-1 (a), 2026-12-31).

/// That the agent's unit `agent`, where the vault keeps the key, is taken
/// from the keyring by the agent's own main process once the vault is open
/// -- it does not start without it (Q-499) -- and the unit that makes the
/// key has run, and only where the device vault that keeps it is open at
/// this start (D-20261225-0413-3); never a credential of systemd's, whose
/// step a restart would ask of a keyring that may have ended.
pub(super) fn waits_for_the_kept_key(agent: &str) {
    let set = |directive: &str| -> Vec<&str> {
        agent
            .lines()
            .filter_map(|line| line.strip_prefix(&format!("{directive}=")))
            .flat_map(str::split_whitespace)
            .collect()
    };
    for (directive, unit) in [
        ("Requires", "atomos-device-vault-kept.service"),
        ("Requires", "atomos-vault-opened.service"),
        ("After", "sshd-keygen.service"),
        ("After", "atomos-device-vault-kept.service"),
        ("After", "atomos-vault-opened.service"),
        ("ConditionPathIsDirectory", "/run/atomos-keyring/kept"),
        ("ConditionPathExists", "/run/atomos-keyring/give"),
    ] {
        assert!(
            set(directive).contains(&unit),
            "{directive}={unit}: {agent}"
        );
    }
    assert!(!agent.contains("Credential"), "{agent}");
}

/// That the agent's unit `agent`, where the vault keeps the key, keeps the
/// key across its own restarts (the coordinator's ruling on speed-r15 D-1
/// (a), 2026-12-31): `atomos-keyring host-key` its main process, the one
/// its store of one descriptor is told by, handed the boot's identifier,
/// its runtime directory kept across a restart, shown of `/run` the
/// keyring's socket that gives secrets -- left out where it is gone -- and
/// followed by the agent and then by the word that asks for the key to be
/// added; no credential of systemd's, no shell and no `ssh-add`.
pub(super) fn kept_across_its_restarts(agent: &str) {
    for line in [
        "\nType=notify\n",
        "\nExecStart=/usr/lib/atomos/atomos-keyring host-key atomos-ssh-host-key-agent.service \
         ssh_host_ed25519_key /run/atomos-ssh-host-key-agent/socket \
         /run/atomos-ssh-host-key-agent/ssh_host_ed25519_key.pub \
         /run/atomos-ssh-host-key-agent/adding\n\
         ExecStartPost=/usr/bin/ssh-agent -P \"\" -a /run/atomos-ssh-host-key-agent/socket\n\
         ExecStartPost=/usr/lib/atomos/atomos-keyring host-key-added \
         /run/atomos-ssh-host-key-agent/adding\n",
        "\nRestart=always\n",
        "\nFileDescriptorStoreMax=1\nNotifyAccess=main\n",
        "\nDynamicUser=yes\n",
        "\nEnvironment=ATOMOS_BOOT=%b\n",
        "\nRuntimeDirectory=atomos-ssh-host-key-agent\n",
        "\nRuntimeDirectoryPreserve=restart\n",
        "\nBindReadOnlyPaths=-/run/atomos-keyring/give\n",
        "\nMemorySwapMax=0\n",
        "\nPrivateNetwork=yes\n",
        "\nRestrictAddressFamilies=AF_UNIX\n",
        "\nCapabilityBoundingSet=\n",
        "\nNoNewPrivileges=yes\n",
    ] {
        assert!(agent.contains(line), "{line:?}: {agent}");
    }
    for absent in [
        "Credential",
        "SSH_AUTH_SOCK",
        "/bin/sh",
        "ssh-add",
        "ssh-keygen",
        "[Install]",
        "ReadWritePaths",
        "AmbientCapabilities",
        "DeviceAllow",
    ] {
        assert!(!agent.contains(absent), "{absent}: {agent}");
    }
}
