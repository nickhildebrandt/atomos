# not-tested

**The image was built and not tested.** · Category: the test · Kind:
[operational](README.md#four-kinds) -- recorded and shown, never
acknowledged: it is about one build, not about the configuration.

## What it says

`atomos build --test` built the image and placed it, and could not test it:
this machine lacks what starting the machines of a test takes -- QEMU, its
firmware, swtpm and swtpm-tools for each machine's TPM, KVM -- or the build
wrote no file a machine starts from. The
warning names which.

## Why it warns

The command was asked for a test, and the image it placed is untested. A
build that went on as though it had been tested would be a pass nobody earned;
one that failed would throw away an image that is fine to ship (Q-185).

## What to do

Install what the warning names and run `atomos test` on the image, or run the
build again with `--test` on a machine that has KVM.
