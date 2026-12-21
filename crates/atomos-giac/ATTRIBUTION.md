# Attribution

This crate binds **Giac 1.9.0.93**, the computer algebra system by Bernard
Parisse and Renée De Graeve (Institut Fourier, Université Grenoble Alpes;
<https://www-fourier.univ-grenoble-alpes.fr/~parisse/giac.html>), as Debian
13 packages it: `libgiac0t64` and `libgiac-dev` 1.9.0.93+dfsg2-3. It takes
no code of Giac's: it declares one function of Giac's header `giac/gen.h`
by hand, `extern "C" const char * caseval(const char *)`, and links
Debian's `libgiac.so.0`, which is never built here (decision 0204).

What the crate relies on of Giac's behaviour was read in Debian's sources
of that version, `src/gen.cc` lines 16575 to 17007 (`caseval` and the
thread it evaluates on), and measured against Debian's library: the texts
`caseval` takes as commands of its own, its static answer, its watchdog's
asynchronous cancellation, and the settings a session opens with.

## Licence

Giac is licensed GPL-3.0-or-later (Debian's `copyright` file for
`giac`: "Copyright: 2000-2024 Bernard Parisse and Renée De Graeve"; its
embedded MicroPython and QuickJS parts are Expat). This crate is
GPL-3.0-or-later as well, and so is every crate that depends on it: the
atomos Desktop's licence boundary (decision 0103) admits it to the
Calculator's crates alone.
