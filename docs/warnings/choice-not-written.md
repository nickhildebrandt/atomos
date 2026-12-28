# choice-not-written

**A choice the configuration has to make is not written.** · Category:
configuration sense · Kind: [refused](README.md#four-kinds) -- an error,
never acknowledged.

## What it says

A choice applies to the configuration and its file does not write it --
or a fact only the project knows is missing, how many people work from a
site. Said once for each, every missing one at once and never only the
first, each with where it goes, the line to copy, the value recommended
and why -- or, where nothing is recommended, what each answer costs --
and the command that writes it:

```text
error[choice-not-written]: gw01.atomos.yaml: `keyboard` is not written
 --> gw01.atomos.yaml, after line 14
  |
  | keyboard: us  # the console's layout, for a passphrase typed at boot
  |
  = every choice is written where it applies (rules.md, D7); us is recommended: ...
  = or run, once the assistant is built (M3.61):
      atomos machine set gw01 keyboard=us
```

Where a choice applies is itself a consequence of the files: `file_cache`
on a machine with a pool, `sleep` on one that provides nothing, `state`
in a pool's `holds` on one with several pools, the project's
`time.servers` where a machine of it takes time from the internet ([the
rules](../schema/rules.md), D7) -- and, once the plane's scheduler is
built (roadmap M9.24), `builds` and `tests` in the `holds` of a pool of a
managed project's single machines, proposed on the machine the placement
model recommends, in place of the list its pool writes where it writes
one. A site's `people` is required with
nothing recommended: the line proposed writes `<count>`, which reads as
no number until the file writes its own. A fact only the project knows --
a site's `people`, the project's `organisation` and `title` -- is no
choice, and its line says so: "a fact atomos cannot know is written, never
assumed (rules.md, D4)".

It is one of the kinds of refusal every configuration error is ([decision
0282](../decisions/0282-the-configuration-language-general-words-closed-shapes-rules-held-by-checks.md),
E1: missing).

## Why it is refused

Absence means nothing, never something (Q-518, [decision
0100](../decisions/0100-no-implicit-choices.md)): a choice is what two
competent operators who know the same facts would rightly answer
differently, because their purposes differ, so nothing fills one in on
the file's behalf. What was a default is now the recommendation, and a
file that writes it raises nothing. An acknowledgement cannot answer a
missing choice: a reason is no value, and the file would still not say
what the machine does.

## What to do

Copy each line the error proposes into its file where it says, and change
the value where your purpose differs from the recommendation's; for a
site's `people`, write how many people work from it. `atomos init` writes
every choice's recommendation with its reason as a comment, so a project
it began meets this only for what was added later.
