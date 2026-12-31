---
type: troubleshooting
area: building
listing: get-started/first-image
---

# Troubleshoot a build

A build that stops says where and why: the steps it finished, each with
its check mark, then the one that failed where a step failed, and beneath
them the cause -- with the file, the line and the column where the cause
is a line of the configuration. It ends without its summary.

## A configuration refused

`atomos build` first reads and checks the configuration, with the steps
`atomos validate` takes. A configuration that is refused stops the build
there, before anything is fetched or built. With the mistake of *Your
first image* in the machine file, `sleep: alowed`:

<!-- listing: refused/first-image-mistake -->
```console
$ atomos build
? failed
note: an atomos image carries the proprietary parts its hardware needs -- processor microcode, firmware, codecs under patent pools -- and building one agrees to their terms: manual/src/concepts/what-is-not-free.md
 ✓ [1] Read configuration and resolve variables [..] s
   [2] Check schema and coherence                                                 failed after [..] s
error[schema-mismatch]: sleep: expected one of allowed, never here, and found another word
  --> ./first-image.atomos.yaml:12:8
   |
12 | sleep: ******
   |        ^^^^^^
   = help: did you mean `allowed`?
error: refused: 1 refusal above
note: what it means and what to do: https://atomos.ts13.de/manual/reference/warnings/schema-mismatch.html
```

Correct what the error names, then check the configuration with
`atomos validate` before you build again.

## A program for the image not found

atomos puts programs of its own into every image, `atomos-init` among
them, and takes them from the directory it is installed in, where its
package puts them beside it. An `atomos` that is not installed from a
release's package has none beside it, and its build stops before its
first step, before it asks for anything or writes anything, naming every
program it does not find for every machine it builds. Here, with
`--programs` naming a directory that does not hold them:

```console
$ atomos build --programs elsewhere
? failed
note: an atomos image carries the proprietary parts its hardware needs -- processor microcode, firmware, codecs under patent pools -- and building one agrees to their terms: manual/src/concepts/what-is-not-free.md
error: what the build needs is not all there, and nothing is built, brought up to date or collected until it is:
    first-image: atomos-init, atomos-node-health, atomos-setup, atomos-power, atomos-node, atomos-time, atomos-update, atomos-trial-generator, atomos-layers-generator are not in elsewhere, where this atomos takes its programs from (--programs, or beside it): a working copy builds them with `cargo xtask build programs`, and target/release/atomos-init, target/release/atomos-node-health, target/release/atomos-setup, target/release/atomos-power, target/release/atomos-node, target/release/atomos-time, target/release/atomos-update, target/release/atomos-trial-generator, target/release/atomos-layers-generator belong into elsewhere
```

The advice after the colon is for a working copy of atomos's source. For
atomos as you use it, build with the `atomos` installed on your computer,
which has the programs it puts into images beside it.

## Find the lines a failed step logged

Without options, a command shows its steps, its warnings and its summary.
With `--verbose` it shows as well every line every part of atomos logs,
laid out between the steps: the lines a step logged come before the line
that says how the step ended. What the command answers is the same with
it and without it.

## The computer short of what a build needs

A build holds the computer it runs on to what building needs before it
starts, and is refused where a requirement that refuses is not met.
[Requirements](../../overview/requirements.md) says what building needs of
the computer.
`atomos doctor --for build` holds the computer to the same requirements
without building, each by its id, and says what it found for each. It
fails where a requirement that refuses is short, and says one that only warns.

## Related

- [Your first image](../../get-started/first-image.md)
- [Manage the build cache](manage-the-build-cache.md)
- `atomos build`
