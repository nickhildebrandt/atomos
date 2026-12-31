---
type: how-to
area: projects
status: planned
---

# Use variables

Declare a value once in `variables` and use it as `${name}` in a value of the project's file or a machine's file -- a `command`'s value run only by a command that builds an image, `atomos build`, `test`, `install` or `publish`, and said as not run by every other, whose checks of what it fills wait for the build ([The configuration language](../../concepts/the-configuration-language.md#variables-filled-before-the-file-is-read)).
