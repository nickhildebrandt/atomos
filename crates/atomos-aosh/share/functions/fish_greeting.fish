# Modified for atomos (the atomos Shell, aosh) on 2026-12-29: the greeting
# names the program aosh (GPLv2 2(a) notice).
function fish_greeting
    if not set -q fish_greeting
        set -l line1 (_ 'Welcome to aosh, the atomos Shell')
        set -l line2 \n(printf (_ 'Type %shelp%s for instructions on how to use aosh') (set_color green) (set_color --reset))
        set -g fish_greeting "$line1$line2"
    end

    if set -q fish_private_mode && set -q fish_greeting[1]
        set -l line (_ "aosh is running in private mode, history will not be persisted.")
        set -g fish_greeting $fish_greeting\n$line
    end

    # The greeting used to be skipped when fish_greeting was empty (not just undefined)
    # Keep it that way to not print superfluous newlines on old configuration
    test -n "$fish_greeting"
    and echo $fish_greeting
end
