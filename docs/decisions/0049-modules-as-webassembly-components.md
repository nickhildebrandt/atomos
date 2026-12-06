# 0049 -- Modules as WebAssembly components

**Date:** 2026-12-05 · **Status:** accepted, not built ·
**Paragraphs:** §5 · [round 16](../planning/round-16.md#third-party-modules);
supersedes the master prompt's "no plugin ABI" (D-23)

## Context

The owner wants users to write their own modules in Rust, equal to atomos's
own. A native plugin ABI in Rust is unstable across compiler versions and
runs foreign code with the builder's rights.

## Decision

- A module is a **WebAssembly component** against a **versioned WIT
  interface** built on `atomos-modulekit`, run by **wasmtime** (Bytecode
  Alliance, its LTS releases; wasmi the fallback). Third-party modules are
  loaded from the project's `modules/`, pinned by hash, sandboxed, and go
  through the same checks as built-in ones.
- **atomos-module-sdk** gives a template, a test harness, schema and
  documentation generation. Built-in modules use the same interface and the
  SDK in full; modules use each other through documented, versioned
  interfaces.
- The SDK is published to crates.io by the owner once WIT v1 is stable.

## Consequences

- `Module::steps` stays a pure function of the configuration: the boundary
  is data in, steps out, which a component can express.
- The module crate graph is reorganized around the SDK; new crates need the
  owner's confirmation as CONTRIBUTING says, beyond this decision's
  `atomos-module-sdk`.
