# Modified for atomos (the atomos Shell, aosh) on 2026-12-31: the description
# names the program, aosh (GPLv2 2(a) notice).
# localization: skip(private)
function __fish_no_arguments -d "Internal aosh function"
    set -l cmd (commandline -pxc) (commandline -tc)
    set -e cmd[1]
    for i in $cmd
        switch $i
            case '-*'

            case '*'
                return 1
        end
    end
    return 0
end
