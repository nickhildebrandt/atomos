# release-not-known

**The image is a Debian release the account check does not know.** · Category:
the build · Acknowledgeable: No: it is about one build, not about the
configuration.

## What it says

The image is another Debian release than the one whose accounts the check step
knows.

## Why it warns

An account a package of this release creates may have been refused, and one it
no longer creates let through ([Q-090](../QUESTIONS.md#settled)).

## What to do

Build on the Debian release atomos knows, or update atomos.
