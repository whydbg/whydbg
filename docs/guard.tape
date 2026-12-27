Output docs/guard.gif
# Recorded in Docker: docker build -t whydbg-vhs -f docs/demo.Dockerfile docs
# then: docker run --rm -v "$PWD":/work -w /work whydbg-vhs vhs docs/guard.tape
Set Shell "bash"
Set FontSize 14
Set Width 1280
Set Height 820
Set Padding 18
Set Theme "Catppuccin Mocha"
Set TypingSpeed 42ms

Hide
Type "echo 'source /work/src/whydbg/gdbinit.py' > ~/.gdbinit && gcc -g -O0 -w -o /tmp/session /work/tests/integration/guard_deep.c && cd /tmp && export PS1='$ ' && clear" Enter
Sleep 1s
Show

Type "# a use-after-free that never crashes: it reads a freed struct that is" Enter
Sleep 500ms
Type "# still mapped, prints garbage, and exits 0. gdb would see nothing." Enter
Sleep 900ms
Type "gdb -q ./session" Enter
Sleep 1.5s

Type "# arm the guard, then just run" Enter
Sleep 600ms
Type "why guard on" Enter
Sleep 1.2s
Type "run" Enter
Sleep 2.6s

Type "# caught live, at the access, before any crash. now the fix:" Enter
Sleep 1s
Type "why fix" Enter
Sleep 3.2s
