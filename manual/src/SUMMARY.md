# Summary

[The atomos Manual](index.md)

# Overview

- [What is atomos](overview/what-is-atomos.md)
- [Use cases](overview/use-cases.md)
- [How atomos works](overview/how-atomos-works.md)
- [Requirements](overview/requirements.md)
- [Feature status](overview/feature-status.md)

# Get started

- [Install atomos](get-started/install.md)
- [Your first image](get-started/first-image.md)
- [Add a network and a service](get-started/network-and-service.md)
- [Keep a secret](get-started/keep-a-secret.md)
- [Put it on real hardware](get-started/real-hardware.md)
- [Update the machine](get-started/update-the-machine.md)

# Guides

- [Projects and configuration](guides/projects/index.md)
  - [Create a project and add machines](guides/projects/create-a-project.md)
  - [Use variables](guides/projects/use-variables.md)
  - [Read what atomos derived](guides/projects/read-what-atomos-derived.md)
  - [Acknowledge a warning](guides/projects/acknowledge-a-warning.md)
- [Building](guides/building/index.md)
  - [Build reproducibly](guides/building/build-reproducibly.md)
  - [Manage the build cache](guides/building/manage-the-build-cache.md)
  - [Troubleshoot a build](guides/building/troubleshoot-a-build.md)
- [Installing and delivering](guides/installing/index.md)
  - [Write a boot medium](guides/installing/write-a-boot-medium.md)
  - [Install on a machine](guides/installing/install-on-a-machine.md)
  - [Install beside another system](guides/installing/install-beside-another-system.md)
  - [Deliver a virtual machine](guides/installing/deliver-a-virtual-machine.md)
  - [Troubleshoot a boot](guides/installing/troubleshoot-a-boot.md)
- [Networking](guides/networking/index.md)
  - [Define networks and VLANs](guides/networking/define-networks-and-vlans.md)
  - [Bond interfaces](guides/networking/bond-interfaces.md)
  - [Connect sites and devices with WireGuard](guides/networking/connect-with-wireguard.md)
  - [Use several uplinks](guides/networking/use-several-uplinks.md)
  - [Keep a dynamic DNS name](guides/networking/keep-a-dynamic-dns-name.md)
- [Services](guides/services/index.md)
  - [Expose a service](guides/services/expose-a-service.md)
  - [Run a Debian service](guides/services/run-a-debian-service.md)
  - [Run a kiosk](guides/services/run-a-kiosk.md)
- [Storage](guides/storage/index.md)
  - [Add a ZFS pool](guides/storage/add-a-zfs-pool.md)
  - [Mount an existing filesystem](guides/storage/mount-an-existing-filesystem.md)
- [Users and access](guides/users/index.md)
  - [Add users and SSH keys](guides/users/add-users-and-ssh-keys.md)
  - [Manage administrators and the recovery key](guides/users/manage-administrators.md)
- [Secrets and keys](guides/secrets/index.md)
  - [Manage Secure Boot keys and the TPM policy](guides/secrets/manage-secure-boot-keys.md)
- [Testing](guides/testing/index.md)
  - [Test an image](guides/testing/test-an-image.md)
  - [Write tests of your own](guides/testing/write-tests-of-your-own.md)

# The atomos Desktop

- [The atomos Desktop](desktop/index.md)
  - [Calculator](desktop/calculator.md)
  - [Clocks](desktop/clocks.md)
  - [Sound Recorder](desktop/sound-recorder.md)
  - [Archive Manager](desktop/archive-manager.md)
  - [Text Editor](desktop/text-editor.md)

# Concepts

- [Concepts](concepts/index.md)
  - [Image-based and stateless](concepts/image-based-and-stateless.md)
  - [Projects, machines and settings](concepts/projects-machines-and-settings.md)
  - [The configuration language](concepts/the-configuration-language.md)
  - [Closed by default](concepts/closed-by-default.md)
  - [Floods and forged senders](concepts/floods-and-forgeries.md)
  - [Expectations and claims](concepts/expectations-and-claims.md)
  - [Trust and keys](concepts/trust-and-keys.md)
  - [Administrators and their rights](concepts/administrators-and-rights.md)
  - [Updates and boot assessment](concepts/updates-and-boot-assessment.md)
  - [Rate limits and floods](concepts/rate-limits-and-floods.md)
  - [Backups](concepts/backups.md)
  - [Replication and failover](concepts/replication-and-failover.md)
  - [Sealed journals](concepts/sealed-journals.md)
  - [XDP before the network stack](concepts/xdp-before-the-stack.md)
  - [The network manager](concepts/the-network-manager.md)
  - [Router pairs](concepts/router-pairs.md)
  - [The velocity brake](concepts/the-velocity-brake.md)
  - [Debian underneath](concepts/debian-underneath.md)
  - [What is not free: one consent](concepts/what-is-not-free.md)
  - [The build cache](concepts/the-build-cache.md)
  - [How a build fetches](concepts/how-a-build-fetches.md)
  - [Security model and hardening](concepts/security-model.md)
  - [DNS threat protection](concepts/dns-threat-protection.md)
  - [IP reputation and countries](concepts/ip-reputation-and-countries.md)
  - [How atomos compares](concepts/atomos-compared.md)

# Reference

- [Reference](reference/index.md)
  - [Commands](reference/commands.md)
  - [Configuration](reference/configuration.md)
  - [Value syntax](reference/value-syntax.md)
  - [Files and directories](reference/files-and-directories.md)
  - [Environment variables and exit codes](reference/environment-and-exit-codes.md)
  - [Warnings](reference/warnings.md)
  - [Claims](reference/claims.md)
  - [Directives](reference/directives.md)
  - [Glossary](reference/glossary.md)
  - [Third-party notices](reference/third-party-notices.md)

# Releases

- [Releases](releases/index.md)
  - [Release notes](releases/release-notes.md)
  - [Upgrading](releases/upgrading.md)
  - [Verify a release](releases/verify-a-release.md)
  - [Support policy](releases/support-policy.md)
