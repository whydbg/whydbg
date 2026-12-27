<!-- One change per PR. See CONTRIBUTING.md. -->

## What this improves
<!-- Which crash, case, or command does this fix or add? -->

## How it was tested
<!-- Pure test, integration script, or check-realbugs.py. Paste the relevant output. -->

## Checklist
- [ ] `pytest` passes
- [ ] Added a test for the change
- [ ] Default `why` still reads only the stopped process (no new re-run in the instant path)
- [ ] Linux, glibc, x86-64 / aarch64 only; no new runtime dependency
