# sandbox-leftover

**What a killed build left beside the sandbox could not be taken away.** ·
Category: the run · Kind: [operational](README.md#four-kinds) -- about this
build machine, not about the configuration, so never acknowledged.

## What it says

A directory beside the build sandbox, by its path: what a package build that
was killed left there, files under the subordinate ids the package path's
sandbox maps ([decision
0055](../decisions/0055-packages-extracted-and-installed-by-dpkg.md)), which
this build's warden could not take away with the builder's own id alone --
and why -- and why a warden given those ids, the one thing that could, cannot
start here: most often `no_new_privs`, set in an agent's session or a unit
with `NoNewPrivileges=yes`, where `newuidmap` maps nothing.

## Why it is said

The directory is no part of any image, and a recipe builds in a namespace of
the builder's own id beside it (roadmap M24.6): the build goes
on. But it takes space, and it stays until something removes it -- a build
that leaves something behind without a word is one nobody cleans up after.

## What to do

Remove the directory as root -- the warning gives the command, `rm -rf` and
its path -- or run one build where the subordinate ids can be mapped (a login
shell, a service without `NoNewPrivileges=yes`), which takes it away itself.
