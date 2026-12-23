# 0014 — MiniJinja renders templates, and renders them in a crate that can do nothing else

**Date:** 2026-09-27 · **Status:** superseded in part; accepted; the engine
superseded by [0030](0030-the-template-engine-is-ours.md), atomos's own
since 2026-10-11, whose three behaviours below are now its only ones; the
crate that can reach nothing stands · **Paragraphs:** §3, §4, §5, §7, §13,
§15.7 · **Superseded in part by:**
[0030](0030-the-template-engine-is-ours.md)

## Context

Two things arrived together. Operators need to ship their own configuration
files with values filled in — a `motd` with the machine's name in it, a service's
configuration with a port from the YAML — and this project already writes a
dozen configuration files by hand, one of which had grown its own placeholder
substitution (`{sets}` and friends in the firewall's baseline, and `{names}` in
the network backend's settings).

A template engine answers both. What it must not do is become the hole in §3: a
template that can run a shell is a shell, and it would be the operator's own
configuration holding the door open.

## Decision

**MiniJinja 2.24**, with `default-features = false` and `builtins`, `debug`,
`serde`. Real Jinja2 syntax — loops, conditions, expressions, filters — and two
crates in the dependency graph, one of which is `serde`, which was already
there.

**Rendering lives in `atomos-template`, which can reach nothing.** No process,
no filesystem, no clock: a template and a set of values in, text out. That is
the split §15.7 grants — gathering a value by running a command is a *module's*
work, under the sandbox's conditions, and rendering with it is a library's. A
library that could do both would put the one dangerous half everywhere the safe
half is wanted.

Three behaviours are configured against the engine's defaults, and each is a
§6a decision rather than a preference:

| | |
| --- | --- |
| **A name nobody set is a refusal** | Jinja renders it as nothing, which in a configuration file is a directive that silently lost its value |
| **Nothing is escaped** | Auto-escaping is for HTML, and `&amp;` in a ruleset is a parse error at boot |
| **No template reaches another** | `{% include %}` needs a loader, a loader is a filesystem, and this crate does not have one |

And one behaviour is **kept** although it is a trap: a boolean renders as `True`
or `False`, because that is what Jinja2 does. `{{ truth | lower }}` is the way
out, and the test that pins it says so. An engine that is Jinja2 except in one
place is worse than one that is Jinja2.

## Alternatives

| | Why not |
| --- | --- |
| **`tera`** | Comparable syntax, considerably more dependencies, and its own dialect in the corners |
| **`handlebars`** | A different language from Jinja2, which operators have either already met or will meet elsewhere |
| **`minijinja` 3.0.0-alpha** | An alpha is not a dependency this project takes; 2.24 is stable and has what is needed |
| **Keep writing `format!` and hand-rolled `replace`** | Which is where the firewall's `{sets}` came from: a substitution with no loops, no conditions, no error when a placeholder is missing, and a second implementation the next module writes again (§5a) |

## What checks it

§7's rule is unchanged and needs no new oracle: **the tool that reads the
rendered file says whether the file is right** — `nft --check` for a ruleset,
`nmcli --offline` for a keyfile, `systemd-analyze verify` for a unit. What the
crate's own tests cover is the engine's behaviour: that a loop is a loop, that a
missing name is a refusal, that a table is walked in name order so two builds
render one file (§13), and that the three defaults above are off.

A differential test against Python's Jinja2 — the same template and values
rendered by both — is possible where `python3-jinja2` is installed and is worth
having when somebody adds it to the machines this pipeline runs on. It is not a
prerequisite: the claim is not that MiniJinja *is* Jinja2, but that what it
renders is what the tool reading the file accepts.

## Consequences

Our own configuration writers can stop being `format!` chains, and the ones that
had grown placeholders can stop having two spellings of the same idea. The first
conversion is the network backend's settings file, where a hand-rolled
`replace("{names}", …)` becomes a template with a condition in it.

The operator-facing half — shipping a template, setting variables, filling one
from a command — is settled by Q-062 and is larger than this document: variables
are a block of the central schema, usable anywhere in the file, and a command that
fills one runs on the **build machine** under §15.7's conditions. Which makes
resolution a phase of its own, before anything is built (§14b).
