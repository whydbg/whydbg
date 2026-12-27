#!/bin/sh
# `why ask` against fake agents (tests/integration/fake_agents): the bridge,
# the read-only guard, follow-up sessions and both event formats. No network.
set -e
cd "$(dirname "$0")/../.."
mkdir -p build
gcc -g -O0 -w -o build/uaf-ask examples/uaf.c
export PATH="$PWD/tests/integration/fake_agents:$PATH"
export FAKE_CMDS='x/2gx $sp;;why;;set var $x0 = 1;;p $pc = 0;;p (int)getpid();;shell id;;run;;why trace;;bt 2'
gdb -q -nx -batch -ex "set debuginfod enabled off" -x src/whydbg/gdbinit.py \
  -ex run -ex "why ask what happened?" -ex "why ask and now?" \
  -ex "why ask --agent codex look" -ex "why ask --agent codex again" \
  -ex "why ask --new --write x" build/uaf-ask </dev/null 2>&1 | sed 's/\x1b\[[0-9;]*m//g' > build/ask.txt
cat build/ask.txt
fail=0
for want in \
  "has_report=True" "resume=sess-1" "followup=True" "codex resume=thr-9" \
  "[x/2gx \$sp] rc=0" "[why] rc=0 out='✖" \
  "[set var \$x0 = 1] rc=2" "Writing to registers is not allowed" \
  "may-call-functions is off" "[shell id] rc=2" "[run] rc=2" "[why trace] rc=2" \
  "asking Codex · may change the program"; do
  grep -qF -- "$want" build/ask.txt || { echo "MISSING: $want"; fail=1; }
done
[ $fail = 0 ] && echo "why ask: all checks passed"
exit $fail
