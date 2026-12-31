.. Modified for atomos (the atomos Shell, aosh) on 2026-12-31: the page of
   the program aosh, fish's page of the program fish taken under the
   Shell's name; no manual pages and no help command, ``--help`` the help
   in the terminal (GPLv2 2(a) notice).

aosh - the atomos Shell
=======================

Synopsis
--------

.. synopsis::

    aosh [OPTIONS] [FILE [ARG ...]]
    aosh [OPTIONS] [-c COMMAND [ARG ...]]

Description
-----------

:command:`aosh`, the atomos Shell, is a command-line shell written mainly with interactive use in mind; its language is fish's.
This page describes the options for invoking :command:`aosh`.
Every command of the Shell describes itself: ``COMMAND --help`` prints its page.


The following options are available:

**-c** or **--command=COMMAND**
    Evaluate the specified commands instead of reading from the commandline.
    Any additional positional arguments are used as ``$argv``.

**-C** or **--init-command=COMMANDS**
    Evaluate specified commands after reading the configuration but before executing command specified by **-c** or reading interactive input.

**-d** or **--debug=DEBUG_CATEGORIES**
    Enables debug output and specify a pattern for matching debug categories.
    See :ref:`Debugging <debugging-aosh>` below for details.

**-o** or **--debug-output=DEBUG_FILE**
    Specifies a file path to receive the debug output, including categories and :envvar:`fish_trace`.
    The default is standard error.

**-i** or **--interactive**
    The shell is interactive.

**-l** or **--login**
    Act as if invoked as a login shell.

**-N** or **--no-config**
    Do not read configuration files.

**-n** or **--no-execute**
    Do not execute any commands, only perform syntax checking.

**-p** or **--profile=PROFILE_FILE**
    when :command:`aosh` exits, output timing information on all executed commands to the specified file.
    This excludes time spent starting up and reading the configuration.

**--profile-startup=PROFILE_FILE**
    Will write timing for ``aosh`` startup to specified file.

**-P** or **--private**
    Enables :ref:`private mode <private-mode>`: **aosh** will not access old or store new history.

**--print-rusage-self**
    When :command:`aosh` exits, output stats from getrusage.

**--print-debug-categories**
    Print all debug categories, and then exit.

**-h** or **--help**
    Print this page and exit.

**-v** or **--version**
    Print version and exit.

**-f** or **--features=FEATURES**
    Enables one or more comma-separated :ref:`feature flags <featureflags>`.

The ``aosh`` exit status is generally the :ref:`exit status of the last foreground command <variables-status>`.

.. _debugging-aosh:

Debugging
---------

While aosh provides extensive support for :ref:`debugging fish scripts <debugging>`, it is also possible to debug and instrument its internals.
Debugging can be enabled by passing the **--debug** option.
For example, the following command turns on debugging for background IO thread events, in addition to the default categories, i.e. *debug*, *error*, *warning*, and *warning-path*:
::

    > aosh --debug=iothread

Available categories are listed by ``aosh --print-debug-categories``. The **--debug** option accepts a comma-separated list of categories, and supports glob syntax.
The following command turns on debugging for *complete*, *history*, *history-file*, and *profile-history*, as well as the default categories:
::

    > aosh --debug='complete,*history*'

Debug messages output to stderr by default. Note that if :envvar:`fish_trace` is set, execution tracing also outputs to stderr by default. You can output to a file using the **--debug-output** option:
::

    > aosh --debug='complete,*history*' --debug-output=/tmp/aosh.log --init-command='set fish_trace on'

These options can also be changed via the :envvar:`FISH_DEBUG` and :envvar:`FISH_DEBUG_OUTPUT` variables.
The categories enabled via **--debug** are *added* to the ones enabled by $FISH_DEBUG, so they can be disabled by prefixing them with **-** (**reader-*,-ast*** enables reader debugging and disables ast debugging).

The file given in **--debug-output** takes precedence over the file in :envvar:`FISH_DEBUG_OUTPUT`.

Examples
--------

To just start aosh::

  aosh

To run a file with aosh::

  aosh /path/to/script.fish

To run some commands with aosh::

  aosh -c 'echo Hi there!'

You can also pass arguments to those commands::

  > aosh -c 'printf %s\n $argv' "first line" "second line"
  first line
  second line

To run a script, except read this other file first::

  aosh --init-command "source otherfile" script.fish

To :ref:`profile <profiling>` aosh's startup and find what takes the most time in your configuration::

  aosh --profile-startup /tmp/start.prof -ic exit
  sort -nk2 /tmp/start.prof
