# Security Policy

## Supported versions

whydbg is an early release. Security fixes land on the latest `0.1.x` and in
`main`; please test against the newest release before reporting.

| Version        | Supported                             |
|----------------|---------------------------------------|
| 0.1.2 (latest) | Yes                                   |
| 0.1.0 – 0.1.1  | Please upgrade to the latest `0.1.x`  |
| < 0.1          | No                                    |

## Reporting a vulnerability

Report privately through GitHub: on the repository's **Security** tab, use
**"Report a vulnerability"** (Security advisories → private reporting). That
opens a private advisory only the maintainers can see. Please do not open a
public issue for a security bug.

Include, as far as you can:

- what whydbg does wrong — unsafe behaviour in the plugin, not a bug in the
  program it is analysing;
- a crashing or malicious input and the exact `why` command;
- the GDB and glibc versions and the architecture (x86-64 or aarch64).

This is a volunteer, best-effort project: expect an acknowledgement within a
few days, and a fix or a plan once the report is confirmed. Coordinated
disclosure is appreciated — we will agree a timeline with you before any public
advisory.

## Scope

whydbg is a GDB plugin that inspects crashing C/C++ programs.

**In scope:** a flaw in whydbg's own code — for example, input from the
debuggee that makes the plugin execute attacker-controlled code, read or write
outside what it intends, or run shell/Python commands it should not.

**Out of scope:** vulnerabilities in the programs whydbg analyses, in GDB
itself, or in pwndbg/GEF.

`why ask` runs an external agent (Claude Code or Codex) that you installed and
logged in yourself; it is read-only by default and `--write` is opt-in. Issues
in those agents belong to their own projects.
