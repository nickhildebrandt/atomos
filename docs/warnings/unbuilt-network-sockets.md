# unbuilt-network-sockets

**A network without a socket does not come up.** · Category: not built yet ·
Kind: [operational](README.md#four-kinds) -- recorded and shown, never
acknowledged: it is about one build, which was given no machine's settings,
not about the configuration.

## What it says

A network has no `socket:`, and the build was given no machine's settings
that name its socket.

## Why it warns

Which socket a network is on is the machine's settings': the installer
writes them for the machine it installs, and `--settings` gives them to a
build. A build given neither binds the network to nothing, and in the image
it builds the network does not come up. The configuration is right to leave
the socket out -- it is the machine's hardware, not its described state --
so the finding is about the build run alone, and the record keeps it.

Nor can the switches the network reaches be known until its socket is
bound: the risk analysis claims no single switch of it, and holds no build
for it ([`single-switch`](single-switch.md#what-it-says)); the finding
says so.

## What to do

Build with `--settings` for one machine whose wiring is known, or install the
machine with the installer, whose settings name the socket. Nothing is
acknowledged: either ends it.
