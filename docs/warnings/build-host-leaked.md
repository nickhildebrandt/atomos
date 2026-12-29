# build-host-leaked

**A program action laid a path naming the build machine's kernel.** ·
Category: security · Kind: [refused](README.md#four-kinds) -- an error,
never acknowledged.

## What it says

A program the build ran for an action left a path one of whose components
is the release of the kernel the build machine runs -- or ends in it after
a `-` --, such as kernel modules built for it or its headers:

```text
error[build-host-leaked]: /usr/lib/modules/6.12.122+deb13-cloud-amd64/misc/vboxdrv.ko names the release of the build machine's kernel, 6.12.122+deb13-cloud-amd64: the build machine's, which no machine of the image runs, so the path leads nowhere there (decision 0326 point 14)
```

A release that is also one of the image's own kernels says nothing of the
build machine and is not refused.

## Why it is refused

What the program built is the build machine's, not the image's: modules
for a kernel the image does not boot, headers that pull a whole kernel
package in. The study `foreignsoftware` measured it (§4.2: an installer
built its modules for the build host's kernel, by `uname -r`), and the
same image built on another machine would differ (§13).

## What to do

Build for the image's kernel, which the build names, never for the kernel
the build runs on: a step that asks `uname` takes what the sandbox answers
-- one machine on every host --, and a module of atomos's own is built by
its recipe for the image's kernel.
