# Modified for atomos (the atomos Shell, aosh) on 2026-12-31:
# the description names the program, aosh (GPLv2 2(a) notice).
complete -c funced -xa "(functions -na)" -d "Save function"
complete -c funced -s e -l editor -d 'Open function in external editor' -xa '(__fish_complete_command)'
complete -c funced -s i -l interactive -d 'Edit in aosh, not external editor'
complete -c funced -s s -l save -d 'Autosave after successful edit'
