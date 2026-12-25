# command-left-a-process

**A program the build ran left a process running, which ended with it.** ·
Category: the run · Kind: [operational](README.md#four-kinds) -- shown
and logged, never acknowledged, and kept out of the image's record: it is
about what one build's programs did, not about the configuration or the
image.

## What it says

A program the build ran in its sandbox -- dpkg and the scripts of the
packages it installs, a recipe's tools, a cache builder, a project's
command -- had started a process that was still running when the program
ended. The build ended that process with it, and says the program and the
process by its command line:

```text
warning[command-left-a-process]: /usr/bin/dpkg left /usr/bin/gpg-agent --homedir /root/.gnupg --use-standard-socket --daemon running, which ended with it
```

## Why it warns

A program action's processes end with it (roadmap M15.93, the
`foreignsoftware` study's D-17): what it left
running -- an agent a script started, a daemon a package's script started
although the image never runs it there -- would otherwise go on writing
into the tree while the next program runs, or while the tree is read back,
and what it wrote would depend on when it was stopped. So the sandbox ends
every process a program left as the program ends: `SIGKILL` to every other
process of the programs' PID namespace, sent by the kernel to all of them
at once, and each reaped before the next program starts.

A process that was ending as its program ended -- it had given its memory
back, its command line with it, and proc(5) did not show it ended yet -- was
not left running, and is no finding. Whether a process a program started
is still there at that moment is chance, so the finding is said by the
build and in its log, and the image's record, which two builds of one
configuration share, does not hold it.

What the process was there for did not happen in the build, and nothing it
was to write is in the image. That is the point of the warning: a step that
depends on a process staying up is one that does not do in the build what
it says.

## What to do

Nothing, where the process was an agent or a daemon that had no business
running in a build -- `gpg-agent` started by a key's import, a service a
package's script started. Where a step's work needed it, the step is one
that cannot be built this way: a service of the image is started by the
machine that boots it, never by the build.
