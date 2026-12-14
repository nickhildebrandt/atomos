# How the atomos Manual is written

The rules are in [CONTRIBUTING §8a](../CONTRIBUTING.md#8a-the-manual), and
each has its check. This page is how to write a page that passes them: the
voice, the kinds of page and their templates, the markers a page uses, and
where its examples live.

## The voice

The manual follows the
[Google developer documentation style guide](https://developers.google.com/style),
which `.vale.ini` applies through Vale, with these adaptations:

- **British English**: colour, licence (the noun), organise, behaviour.
  `styles/atomos/British.yml` names the American spellings it refuses.
- **No Oxford comma**: "names, keys and secrets".
- **No contractions**, anywhere: "do not", "it is".
- **The present tense**, and the reader as "you": "the build writes", not
  "the build will write". A tutorial's first section is *What you build*.
- **The terminology is one file**, `terminology.yaml`. A term the manual
  uses is defined there once, with the words not to use for it and the way
  the code writes it; the glossary and Vale's vocabulary are generated from
  it with `cargo xtask manual vocabulary`. A new word a page needs goes
  there first.
- Lists start with a capital letter. An item that is a sentence ends with a
  full stop; a list of short items has none.

## Front matter

Every page opens with it:

```yaml
---
type: how-to          # tutorial, how-to, reference, explanation, overview, troubleshooting
area: networking      # where a guide or concept belongs; optional
since: "0.2"          # the release the page first describes; optional
status: planned       # only on a page not yet written
listing: networking/vlan   # the project its transcripts run in; optional
---
```

A planned page is exactly its H1 and one paragraph saying what it will
hold. The build adds the note that tells the reader so.

## The templates

| Kind | Sections, in this order |
| --- | --- |
| Tutorial | *What you build*, *Before you begin*, numbered steps (`## 1. Make a project`), *What you learned*, *Next* |
| How-to | *Before you begin*, the steps, *Verify*, *Related* |
| Explanation | the explanation, in sections of its own, then *Related* |
| Reference | generated: write the doc comments it is generated from |
| Overview, troubleshooting | one H1, no level skipped |

A tutorial teaches by doing one thing from start to end and works every
time; a how-to answers one task for someone who knows what they want; a
reference is looked up and is complete; an explanation says why.

## Examples

A page shows no configuration of its own. Every configuration is a whole
project under `listings/`, which `atomos validate` reads in the tests, and
a page includes a file of it whole:

````markdown
```yaml
{{#include ../../listings/get-started/first-image/first-image.atomos.yaml}}
```
````

A mistake a page shows -- what `atomos` refuses, and how it says so -- is a
project under `listings/refused/`, fenced with the field it is refused at:
`yaml refused syntax`, `yaml refused network.uplink`.

A transcript is a `console` block in trycmd's format:

````markdown
<!-- listing: refused/first-image-mistake -->
```console
$ atomos validate
? failed
error: ./first-image.atomos.yaml:13:11: unknown variant `qcow3`, [..]
```
````

- `$ ` before each command; `atomos` is the only program a run transcript
  runs.
- `? failed`, or `? 2`, on the line after a command that does not succeed.
- What it prints, standard error included, as a terminal shows it. `[..]`
  stands for what changes within a line, and `...` on a line of its own for
  lines left out.
- It runs where its reader is: in a project `atomos init` made, with the
  files of the listing the page's `listing:` names -- or the one a
  `<!-- listing: ... -->` comment just above the block names -- written over
  it. A listing shows no administrator and no recovery key: those are each
  reader's own, and init writes them.
- A command that builds, boots or asks a person is fenced `console,ignore`
  with why it is not run here above it:
  `<!-- stage 3: a build fetches Debian's packages and takes minutes -->`.
  Stage 3 follows the page: every transcript in its order, each command as
  written, `atomos`, `mkdir` and `cd` alone. Its output is shown too, `...`
  for what the page leaves out.
- A block is fenced `console`, `yaml` or `text`, and nothing else: every
  other block would be checked by nothing.

## Building and checking

```console,ignore
cargo xtask manual build          # into target/manual/html
cargo xtask manual check          # everything stage 2 asks
vale --config .vale.ini src       # the prose, from manual/
```
