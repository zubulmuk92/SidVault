# Reporting a vulnerability

**English** · [Lire en français](SECURITY.fr.md)

Please report it **privately first**. Users of a password manager cannot
protect themselves from a flaw that is published before its fix: a public
issue exposes them without giving them any recourse.

Use GitHub's private reporting:
**Security → Report a vulnerability**, at
<https://github.com/zubulmuk92/SidVault/security/advisories/new>.

This channel needs no email address and makes nothing public until the
reporter and the maintainer agree on it. Reports in English or French are
both welcome.

This project has **no bounty budget**, and a single person maintains it.
Expect volunteer response times, not company ones. Say so if you plan to
publish on a given date: better to know early than to find out.

## What helps a report

- The version: `sidvault --version`, or the commit hash if you built it
  yourself.
- Which component: `sidvault` (command line), `sidvault-agent`,
  `sidvault-ui`, `sidvault-proxy`, the browser extension, or the file format
  itself.
- What an attacker gains, and what they must already have to get there. That
  second half is what decides the severity.
- How to reproduce. A sample vault helps, **but create a throwaway one**,
  never yours: do not send a file that holds your own passwords.

## In scope

- Recovering vault content without holding one of its secrets.
- Getting a login filled on an origin that is not the entry's origin. That is
  the anti-phishing defence, and it is the heart of the matter.
- Getting a secret to a component that may not hold it: the master password,
  the key file bytes or the recovery key reaching a web rendering engine; a
  TOTP seed reaching the extension.
- A secret written to disk, to a log, an error message, a window title, a
  command line or a print job name.
- A panic, a hang or an oversized allocation caused by malformed input. The
  agent is built with `panic = "abort"`: a panic while serving a client kills
  the process that holds the vault key.
- Data loss: a vault made unopenable, a corrupted keyslot, a TOTP generator
  silently degraded.
- A non-atomic write leaving a half-written vault.

## Out of scope, and why

These points are **known and documented**, not discovered. Reporting them as
new will cost you time for nothing, but a report that **worsens** one of them,
or shows it reaches further than what is written, is very welcome.

- **Hostile code running under your account while the vault is unlocked.** It
  can read your processes' memory; that remains true, the README states it and
  nothing here changes it. Two concrete consequences are detailed in §5.2 of
  [`docs/design.md`](docs/design.md) (French) and have been partly closed
  since: the install root now lives under `%ProgramFiles%`, writable by
  administrators only, which stops a fake client from being dropped there; and
  launching the real `sidvault-proxy.exe` directly to obtain the `Browser`
  class now requires the parent process to be a known browser, a check
  prompted by a penetration test of this project, whose accepted limits
  (already compromised parent, legitimate intermediate launcher) are
  documented in `crates/sidvault-proxy/src/parent.rs`.
- **A determined local attacker rolling the file back.** Windows 11 exposes no
  tamper-proof monotonic counter to a standard user. The generation counter
  catches accidental rollbacks, not an attacker who knows how to update it.
- **WebView2's network connections.** The desktop window relies on Windows'
  rendering engine, whose browser process contacts Microsoft. No code from
  this project opens a connection; the disabling flags were tried and are not
  enough.
- **The internal buffer of the Win32 edit control.** It belongs to `user32`
  and nothing can clear it from outside the process.
- **A weak master password.** Argon2id is calibrated for about 1.5 s on the
  machine, but no derivation function saves a guessable password.
- **Theft of the key file *and* the master password.** Together they open the
  vault: that is the intended behaviour, not a flaw.

## Project status

This software has had **no external security audit**. The file format is
frozen and documented ([`docs/format-svault.md`](docs/format-svault.md)), and
that specification was validated blind by an independent reimplementation,
but there is no stable release, and the format may still change before 1.0.

There is no maintenance branch: fixes go to `main`.
