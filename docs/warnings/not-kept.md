# not-kept

**Something built was not kept in the cache.** · Category: the run · Kind:
[information](README.md#four-kinds) -- said as a note, never acknowledged:
it is about one build, not about the configuration.

## What it says

A step's result, an index or the rescue shell was built but not kept in the
cache.

## Why it is said

The image is the same either way; the next build does the work again. A build
that caches nothing looks exactly like one that is slow for a reason nobody
can see.

## What to do

See why in the note — a full disk, a cache directory somebody else owns —
and mend that.
