# 0344 -- One fixed placement for every service

**Date:** 2026-12-24 · **Status:** accepted 2026-12-12 by the owner
(voice, Q-344), recorded 2026-12-24 (pkiprofiles); amended 2026-12-20 by
the reconciliation (R-44: Ceph dropped from its example); Q-345 amended
2026-12-16 by [Q-485](../QUESTIONS.md#settled) (the CA one code base,
offline inside the CLI by default, or the CA module on a machine) ·
**Paragraphs:** roadmap M18.1 · [Q-344](../QUESTIONS.md#settled),
[Q-345](../QUESTIONS.md#settled), [Q-485](../QUESTIONS.md#settled),
[Q-511](../QUESTIONS.md#settled) ·
companion of [0345](0345-derivation-instead-of-device-classes.md)

## Context

A service can often run in more than one place: on a machine's host, as a
unit of its own, or inside the cluster a project may have. Systems that
let a service choose -- "in Kubernetes if there is one, else on the host"
-- carry two ways of deploying, configuring, updating, monitoring and
recovering it, and the way that is rarely taken is the one that fails in
the cold start or the disaster, when it is needed. The CA is the sharpest
case: PostgreSQL in the cluster authenticates its clients with the CA's
certificates, so a CA that may run in the cluster cannot be what the
cluster starts from.

## Decision

The owner, 2026-12-12 (Q-344, the half on placement): **every service has
exactly one fixed placement**.

1. **Project-wide services run in the cluster** -- what a project shares
   across its machines and what needs the cluster's scheduling.
2. **A machine's own services and the foundation run on the host**: the
   network, time, atomos CA ([Q-345](../QUESTIONS.md#settled)),
   `atomos-node`, the keyring. These stand before any cluster in a cold
   start or a disaster, and nothing below them depends on the cluster.
3. **Never "in k3s if there is one, else on the host".** A service's
   placement is a property of the service, written once, not a choice a
   project's shape makes. Whether a machine carries a service at all is
   derived ([0345](0345-derivation-instead-of-device-classes.md)); where it
   runs, when it does, is fixed.

## Consequences

- One code path per service for deployment, configuration, update,
  monitoring and recovery; the tests and claims of a service hold in every
  project that has it.
- `atomos-node`, the keyring and the time service are host units on
  every machine that carries them. atomos CA runs offline inside the CLI
  on the administrator's computer by default (Q-485); the CA module, where
  a project has one, runs on the host of the machine that carries it, a
  host unit as the others, and the CA's store is embedded and never
  PostgreSQL (Q-345).
- The Management Plane (Q-511) is placed whole -- on one machine or one
  cluster, chosen in the configuration -- and its parts follow this rule
  inside it.

## Alternatives not taken

- **A placement per project** ("in the cluster where one exists"): two
  ways for every service, the second tested less; refused by the owner.
