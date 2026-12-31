.. atomos's own: the page of the builtin that prints the pages, written for
   the atomos Shell, whose help is compiled in.

__fish_print_help - print the page of a command
===============================================

Synopsis
--------

.. synopsis::

    __fish_print_help COMMAND

Description
-----------

``__fish_print_help`` prints the page of *COMMAND*, as ``COMMAND --help`` prints it: the Shell's help, compiled into the program.
A function of the Shell's own answers its ``--help`` with it, as in ``if set -q _flag_help; __fish_print_help funced; return 0; end``.
A builtin's other name prints the page of the command it is: ``__fish_print_help !`` prints the page of ``not``.

The following option is available:

**-h** or **--help**
    Displays help about using this command.

The exit status is 0 where *COMMAND* has a page, and 2 where it has none or no single *COMMAND* is given.
