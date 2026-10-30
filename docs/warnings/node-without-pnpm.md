# node-without-pnpm

**A web app is built on Node without pnpm.** · Category: security ·
Acknowledgeable: Yes, with a reason — [acknowledging a
warning](README.md#acknowledging-a-warning).

## What it says

An app atomos builds (`preset: web`) names `runtime: node`, and its `build`
command runs no `pnpm` -- `npm ci && npm run build`, `yarn build` and the
like. Said once for each such app, naming the command's line.

## Why it warns

What a build installs is code from the internet, and npm and yarn run it as
it comes: every dependency's `preinstall`, `install` and `postinstall`
script, with the build's rights, in the order the tree is resolved. They lay
the packages out flat, too, so the app can `require` a package it never
named, one that is only there because something else wanted it, and that
leaves when that something changes. pnpm runs no dependency's script the
project did not allow by name, and keeps each package to the dependencies it
names ([the owner's line](../../CONTRIBUTING.md#forbidden-or-warned): Node
without pnpm warns).

## What to do

Build with pnpm: `pnpm install --frozen-lockfile && pnpm run build`, with the
project's `pnpm-lock.yaml` beside its `package.json`. pnpm is not in Node's
release, and atomos does not fetch it yet (Q-281); nor does a build reach the
internet yet to install anything (Q-280). Until then, an app whose build
installs nothing -- its dependencies none, or in its source -- acknowledges
the warning, saying so.
