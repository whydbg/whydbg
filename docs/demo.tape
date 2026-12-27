Output docs/demo.gif
# Recorded in Docker: docker build -t whydbg-vhs -f docs/demo.Dockerfile docs && run vhs docs/demo.tape from the repo root (needs build/old/2.27 and build/glibc/2.27 from scripts/check-glibc.sh)
Set Shell "bash"
Set FontSize 15
Set Width 1240
Set Height 860
Set Padding 18
Set Theme "Catppuccin Mocha"
Set TypingSpeed 45ms

Hide
Type "echo 'source /work/src/whydbg/gdbinit.py' > ~/.gdbinit && cp build/old/2.27/heapnote /tmp/heapnote && patchelf --set-interpreter $PWD/build/glibc/2.27/ld.so --force-rpath --set-rpath $PWD/build/glibc/2.27 /tmp/heapnote && cp examples/ctf/poison.txt /tmp/ && cd /tmp && export PS1='$ ' && clear" Enter
Sleep 1s
Show

Type "# a stripped CTF heap challenge on glibc 2.27, no libc symbols" Enter
Sleep 600ms
Type "gdb -q ./heapnote" Enter
Sleep 1.5s
Type "# just run it. whydbg names the bug on the crash, no command needed." Enter
Sleep 600ms
Type "run < poison.txt > /dev/null" Enter
Sleep 8s
Type "shell clear" Enter
Sleep 300ms
Type "# why trace re-runs it to find the write that did it" Enter
Sleep 600ms
Type "why trace" Enter
Sleep 12s
