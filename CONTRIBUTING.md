# Contributing to SidVault

**English** · [Lire en français](CONTRIBUTING.fr.md)

Thank you for wanting to help. SidVault is a password manager: a mistake here
costs exposed secrets, not a misaligned button. This guide explains how to
work on the project, and above all what no contribution may weaken.

**A security vulnerability is not reported here**: follow
[`SECURITY.md`](SECURITY.md), privately. Everyone taking part follows the
[code of conduct](CODE_OF_CONDUCT.md).

## The language of the project

The code (identifiers and comments), the commit messages, the user interface
and the in-depth documentation in [`docs/`](docs/) are written in **French**,
from end to end. New code follows that rule, so the codebase stays readable
as one piece.

You do not need to write French to help: issues, reviews and pull request
descriptions in English are welcome, and a French-speaking maintainer will
adapt identifiers or comments if needed.

## Before you start

- **For a small fix** (typo, test, obvious bug), open a pull request directly.
- **For a larger change**, open an issue first describing the need. A feature
  that touches security, the vault format or the protocol between components
  is discussed before it is written.

## Setting up

You need Windows 10 or 11, Rust (the version is pinned by
[`rust-toolchain.toml`](rust-toolchain.toml) and installs itself through
`rustup`) and Node.js for the extension tests.

```powershell
git clone https://github.com/zubulmuk92/SidVault.git
cd SidVault
cargo build --workspace --all-features
```

The extension has no build step: it is loaded unpacked from the `extension/`
folder (see [`docs/extension.md`](docs/extension.md)).

## Check before pushing

A single command replays everything CI used to check: formatting, `clippy`,
build, Rust tests, extension tests and `cargo deny`.

```powershell
.\scripts\verifier.ps1
```

To have it run on its own before every `git push`:

```powershell
.\scripts\verifier.ps1 -InstallerCrochet
```

A pull request must pass this check in full.

## Conventions

- **French everywhere in the code**, as explained above.
- **A comment says why**, never what the code already says. When a choice
  rules out a simpler or more obvious solution, the comment says which one and
  why.
- **Non-trivial logic comes with its test**, and that test must fail if the
  logic is removed. A bug fix comes with the test that reproduced it.
- **Focused changes**: one pull request does one thing. Reformatting or
  renaming a whole file is done separately.
- **Commit messages** follow `type(scope): message`, in French, present tense:
  `feat(extension): …`, `fix(agent): …`, `docs: …`, `test: …`, `chore: …`.
  The body explains why.
- **Documentation stays current**: a behaviour change is reflected in `docs/`
  and, when relevant, in both READMEs.

## Large changes

Major milestones follow a written path, kept in
[`docs/conception/`](docs/conception/):

1. a **specification** (`specs/`): the need, the options, the choice and its
   security trade-offs;
2. a **plan** (`plans/`): the steps, file by file;
3. the implementation;
4. a **report** (`rapports/`): what was done, deviations from the plan, and
   what remains unverified.

The existing documents are good models.

## Non-negotiable security rules

These rules are the reason the architecture looks the way it does. A
contribution that weakens one of them will be declined, even if it simplifies
the code.

- **No master secret in a web rendering engine.** The master password, the
  key file and the recovery key never go through the desktop window (WebView2)
  nor the extension. They are typed in the native windows of the agent or the
  command line ([`docs/design.md`](docs/design.md) §5.2 and §7.1).
- **Trust classes hold.** Each client of the agent has a class (`Terminal`,
  `Renderer`, `Browser`) and the agent alone decides what it may ask
  (`crates/sidvault-proto/src/policy.rs`). Widening a right is justified in the
  design, not in a commit.
- **The extension fills only on an explicit gesture**, and only when the
  entry's origin matches the page's **exactly**. Nothing fills on load or on
  hover.
- **No oracle.** Nothing a page can observe may depend on a vault secret (see
  the rejected example in [`docs/extension.md`](docs/extension.md), section
  « Création, entrée déjà connue »).
- **No network connection** from the project's code, and no remote resource
  in the interfaces (fonts, images, scripts).
- **No secret in logs**, nor in the extension console.
- **One more dependency has to be justified.** Prefer the standard library or
  what is already there; any new dependency must pass `cargo deny`.
- **The vault format** ([`docs/format-svault.md`](docs/format-svault.md)) does
  not change without updating the reference reader
  ([`docs/reference-reader.py`](docs/reference-reader.py)).

## Pull requests

A good pull request:

- explains **why**, and what was checked, including by hand;
- says what **could not** be checked;
- passes `.\scripts\verifier.ps1`;
- touches as few files as possible.

## License

By contributing, you agree that your contribution is published under the
[GNU General Public License, version 3 or later](LICENSE), like the rest of
the project.
