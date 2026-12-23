# 0048 -- Kanidm, the one identity

**Date:** 2026-12-05 · **Status:** superseded by Q-346 and Q-347
(2026-12-12): Kanidm is forked in full as atomos Identity, on PostgreSQL
(adopted, not forked: Q-596, 2026-12-20); administrators are authorised by
[0057](0057-the-administrators-trust-model.md) · **Paragraphs:** §3, §12 ·
[round 16](../planning/round-16.md#identity) · **Superseded by:** Q-346 and
Q-347 (2026-12-12) · **Superseded in part by:**
[0057](0057-the-administrators-trust-model.md)

## Context

A project of many servers and clients needs one place for users, groups and
access, and its applications -- Grafana first -- need single sign-on.

## Decision

- **Kanidm** (Rust, MPL-2.0), its stable release, pinned, **compiled from
  source in the clean Debian 13 chroot** like atomos's own image programs
  ([0045](0045-a-static-cli-and-image-programs-built-on-trixie.md)), and
  shipped -- server, unixd client, PAM/NSS modules -- only to the machines
  that need them. Two servers for high availability.
- Clients cache credentials, so a laptop works offline; the allowed offline
  time is checked and bounded when built.
- Every application's access goes through Kanidm's OIDC; roles follow Kanidm
  groups. `atomos publish` authorizes by a Kanidm group and a fresh second
  factor.
- No Windows domain join.
- Kanidm is not a certificate authority: the project's own CA stays the one
  root for machines and services.

## Consequences

- Kanidm's security events become metrics and alerts from its log.
- Its CVEs fall under `atomos scan`. The risk of a small core team is
  accepted and watched; its standard interfaces (OIDC, LDAP, PAM) keep an
  exit open.
