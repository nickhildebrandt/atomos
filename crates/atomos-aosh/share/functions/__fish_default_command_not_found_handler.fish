# Modified for atomos (the atomos Shell, aosh) on 2026-12-31:
# the message names the program, aosh (GPLv2 2(a) notice).
# localization: tier1
function __fish_default_command_not_found_handler
    printf (_ "aosh: Unknown command: %s\n") (string escape -- $argv[1]) >&2
end
