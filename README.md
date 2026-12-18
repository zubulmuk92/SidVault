<p align="center">
  <img src="logo.png" alt="SidVault" width="200">
</p>

<h1 align="center">SidVault</h1>

<p align="center"><strong>English</strong> · <a href="README.fr.md">Lire en français</a></p>

<p align="center">
  <strong>A local password manager for Windows.</strong><br>
  An encrypted vault on your own disk. No server, no account, no cloud.
</p>

<p align="center">
  <a href="LICENSE"><img alt="License GPL-3.0" src="https://img.shields.io/badge/license-GPL--3.0-0d7a5f"></a>
  <img alt="Windows 10 and 11" src="https://img.shields.io/badge/platform-Windows%2010%20%7C%2011-2f6f8f">
  <img alt="Rust 1.97" src="https://img.shields.io/badge/Rust-1.97-a85a2e">
  <img alt="In development" src="https://img.shields.io/badge/status-in%20development-a24f6a">
  <a href="https://zubulmuk92.github.io/SidVault/"><img alt="Website" src="https://img.shields.io/badge/website-zubulmuk92.github.io-4f5fb0"></a>
</p>

<p align="center">
  <img src="docs/captures/application.png" alt="SidVault desktop window: account list and an entry with its one-time code" width="640">
  &nbsp;
  <img src="docs/captures/extension.png" alt="SidVault browser extension: accounts for the current site and a one-time code" width="200">
</p>

SidVault keeps your passwords in a single encrypted file on your disk. There
is no server and no account, and no code in this project opens a network
connection, with one caveat about the desktop window explained
[below](#what-sidvault-protects-against-and-what-it-cannot-do).

> **Status: in development, not yet audited.**
> The file format and the cryptography are frozen and documented, but the
> project has had **no external security audit** and has no stable release.
> The `.svault` format may still change before 1.0. **Do not make it the only
> home of secrets you cannot afford to lose yet**: keep a second copy elsewhere
> until 1.0.

> **About the language.** The user interface, the source code (identifiers and
> comments) and the in-depth documentation in [`docs/`](docs/) are written in
> **French**. This page, [`CONTRIBUTING.md`](CONTRIBUTING.md) and
> [`SECURITY.md`](SECURITY.md) are the English entry points.

## At a glance

- **Serious cryptography**: XChaCha20-Poly1305, keys derived with Argon2id
  from a master password and a key file, in a documented format that can be
  read without this software.
- **Everything stays on your machine**: one file, timestamped backups, and a
  two-click restore from the desktop app.
- **Windows Hello**: unlock with fingerprint, face or PIN; the master password
  always keeps working.
- **Browser extension for Chrome, Edge and Opera**: fills only on an explicit
  click, only when the entry's origin matches the page *exactly*; one-time
  codes, a password generator, two-step sign-in support.
- **No master secret ever reaches a web rendering engine**: the master
  password is typed in a native window owned by the agent, never in a page.
- **Free software**: GPL-3.0, no telemetry, no account.

**Contents**:
[Why](#why) ·
[What works today](#what-works-today) ·
[Cryptography](#cryptography) ·
[Threat model](#what-sidvault-protects-against-and-what-it-cannot-do) ·
[Install](#install) ·
[Use](#use) ·
[Contributing](#contributing) ·
[License](#license)

## Why

Mainstream password managers sync your vault to their vendor's
infrastructure. The encryption is usually sound, but you depend on a third
party for availability, for the lifetime of the service and for the
integrity of the client it ships to you.

SidVault takes the opposite bet: the vault never leaves your machine, the
format is fully documented ([`docs/format-svault.md`](docs/format-svault.md)),
and an independent reference reader in Python
([`docs/reference-reader.py`](docs/reference-reader.py)) can recover your data
without this software. If this project disappears, your passwords remain
readable.

## What works today

SidVault is made of a few small programs, each with a narrow job.

**`sidvault`, the command line**: create the vault (`init`), add, edit, list
and remove entries, generate passwords and passphrases (EFF word list), read
TOTP codes, change the master password, renew the recovery key, reset a lost
master password with the recovery key, list and restore backups, and import
from Bitwarden, 1Password, KeePass, Chrome/Edge or any CSV.

**`sidvault-agent`, the resident agent**: holds the vault key in memory while
unlocked, so the master password is asked once per unlock rather than once
per command. It owns the native unlock window (plain Win32, no web engine),
the tray icon, the inactivity lock, and it is the only component that decides
what each client may do.

**`sidvault-ui`, the desktop window**: searchable list, reveal on explicit
click, live TOTP code with its countdown, create, edit and delete entries,
password and passphrase generation, immediate lock, and **backup restore**
(from the settings *and* from the home screen, since a vault that no longer
opens is exactly when you need it; confirmed in a native Windows dialog the
page cannot click for you). It has **no master password field by design**:
it is built on WebView2, and nothing that links a web engine may handle that
secret.

**Windows Hello**: enabled from the settings. The master password still
works, and becomes mandatory again seven days after the last password unlock.
Anyone who knows your Windows PIN can then open the vault on that machine:
that is the price of the convenience, and the window says so.

**Recovery kit**: shown by `init` in a native window, printable through the
Windows print dialog without writing any intermediate file. The recovery key
cannot be displayed again later; if you lose it, generate a new one.

**Browser extension for Chrome, Edge and Opera**, with its native relay
`sidvault-proxy`: lists the entries matching the current tab, fills only on an
explicit click, offers to save a login when a form is submitted, shows
one-time codes with a countdown, generates passwords locally, and follows
two-step sign-in pages (Google, Microsoft). It requests only `nativeMessaging`
and `activeTab`. It cannot enumerate your secrets: the agent only answers a
fill request when the entry's origin matches the page **exactly**, and it
refuses a form inside a third-party iframe even when that iframe matches.
Details in [`docs/extension.md`](docs/extension.md) (French).

**Not delivered yet**: changing the master password or renewing the recovery
kit from the desktop window or the extension (command line only, on purpose:
it requires holding the master password), and editing an entry from the
extension (a deliberate refusal: it cannot re-read a TOTP seed, so it could
only destroy it).

## Cryptography

- **Key derivation**: Argon2id, with parameters calibrated on your machine at
  setup (about 1.5 s, memory budget from available RAM) and stored in the
  file, so a vault still opens on a weaker machine.
- **Encryption**: XChaCha20-Poly1305; the 192-bit nonce allows random nonces
  without collision risk.
- **Key file**: mixed into the derivation as Argon2id's `secret` parameter
  (the `K` of RFC 9106), not concatenated to the password. It is **required**
  on first access from a new machine or profile.
- **LUKS-style keyslots**: the vault key is drawn once, then wrapped
  separately by each unlock method. Changing the master password does not
  re-encrypt the vault.
- **Recovery**: an offline recovery key opens its own keyslot, derived with
  HKDF-SHA256. It is a redundancy of the secret, never a backdoor: nothing
  opens a vault without one of its secrets.
- Every encrypted area is bound to its context by additional authenticated
  data, so a valid block moved elsewhere in the file no longer authenticates.

The full format, down to every byte offset and the exact AAD construction, is
specified in [`docs/format-svault.md`](docs/format-svault.md). That
specification was validated blind: an implementation written from the
document alone, without access to the Rust code or the reference reader,
correctly decrypts a sample vault.

Builds are reproducible: two builds of the same commit produce the same
SHA-256, even from two copies of the repository at different paths
([`docs/reproducible-builds.md`](docs/reproducible-builds.md)).

## What SidVault protects against, and what it cannot do

It is better to know where a security tool stops than to believe it complete.

**Protects against** theft or loss of the machine: the vault at rest is
useless without the master password and the key file.

**Protects against** phishing, for the logins you let SidVault fill: the
decision is bound to the site's origin, not its look, and it is made by the
agent, never by the extension. It does not protect a password you typed by
hand on a fake page.

**Does not protect against** malware already running under your account
while the vault is unlocked. Code running with your rights can read your
processes' memory. The mitigations (short-lived secrets in memory, inactivity
lock, clipboard history exclusion) raise the bar; they are not a security
boundary.

**The desktop window is not network-silent.** The command line and the agent
open no connection. The window relies on WebView2, whose browser process
contacts a Microsoft address about a second after start-up. That is not code
from this project, and the page itself cannot reach anything (all files are
embedded and its content security policy forbids remote loads), but the
process is started by the application. **If absolute zero network matters to
you, use the command line and do not install the window.**

**Does not protect against** a determined local attacker rolling the file back
to an older version: that would need a tamper-proof monotonic counter, which
Windows does not expose to a standard user. A generation counter in the file
catches accidental rollbacks only.

**A backup is worth the secrets of its time.** Each backup opens with the
master password that was valid when it was written, even after a password
change. That is why rotation is bounded (ten copies, ninety days): the bound
is what closes that window.

## Install

### From a release

Download `SidVault-<version>-installeur.exe` from the
[latest release](https://github.com/zubulmuk92/SidVault/releases) and run it,
no build required. The current one, **0.1.0, is a pre-release**: not audited,
read the warning at the top of this page first.

Windows will show **"Unknown publisher"**: the installer is not signed, and
will not be. Trust rests on being able to check what you run: each release
publishes the SHA-256 of every file, and the binaries are reproducible from
the release tag. Details (in French): [`docs/installation.md`](docs/installation.md).

### From source

Windows 10 or 11, and Rust (the version is pinned by
[`rust-toolchain.toml`](rust-toolchain.toml)).

```powershell
cargo build --release
```

Then, from an **administrator** PowerShell, the install script copies the four
programs to `%ProgramFiles%\SidVault`, writes a SHA-256 manifest of the trusted
clients, adds that folder to your `PATH`, starts the agent at sign-in and
registers the extension relay with Chrome and Edge (Opera reads Chrome's
registration). Administrator rights are only used to write under
`%ProgramFiles%`, which only administrators can modify: that is what stops a
program running under your account from impersonating a trusted client.

```powershell
.\scripts\install.ps1 -ExtensionId <id shown in chrome://extensions>
```

`-WhatIf` shows what it would do without doing it, and
`.\scripts\uninstall.ps1` undoes everything without ever touching the vault.
Details (in French): [`docs/installation.md`](docs/installation.md).

The extension is loaded unpacked from the `extension/` folder; see
[`docs/extension.md`](docs/extension.md).

## Use

The vault lives in `%LOCALAPPDATA%\SidVault\vault.svault` by default, with its
backups in the `backups` subfolder.

```powershell
sidvault init
```

`init` also writes the key file. **Copy it off this machine**, for example to
a USB drive kept elsewhere: without it, no access from another machine. Then
use the desktop window, the extension, or the command line:

```powershell
sidvault add --generer
sidvault list
sidvault generate
sidvault import --format bitwarden export.json
```

`sidvault add` asks for the fields interactively (`--generer` draws the
password for you). The command-line help (`sidvault --help`, in French) lists
every command.

## Contributing

Contributions are welcome: fixes, tests, security review, documentation. Read
[`CONTRIBUTING.md`](CONTRIBUTING.md) for the conventions, the check to run
before pushing, and the security rules no contribution may weaken.

A security vulnerability must **not** be reported in a public issue: see
[`SECURITY.md`](SECURITY.md). Everyone taking part follows the
[code of conduct](CODE_OF_CONDUCT.md).

## License

GNU General Public License, version 3 or later. Full text in
[`LICENSE`](LICENSE).

This choice is deliberate for a password manager: the GPL requires anyone who
distributes a modified version to publish its source code, so a closed
variant, possibly with a backdoor, cannot legally circulate under this name.
