# acknowledged-but-not-raised

**A warning is acknowledged that nothing raises.** · Category: configuration
sense · Acknowledgeable: No: it is about the acknowledgements themselves.

## What it says

The configuration acknowledges a warning by its identifier, and the build did
not raise it -- or, for the project's file, no machine of the project raises
it at a line of that file, which `atomos validate` of the whole project says.

## Why it warns

An acknowledgement that answers nothing is a reason nobody needs any more —
and would silence the warning, unread, the day the configuration raises it
again.

## What to do

Take the acknowledgement out of the configuration. A warning a machine's own
lines raise is acknowledged in that machine's file, never in the project's.
