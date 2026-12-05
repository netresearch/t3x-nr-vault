<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
<!-- SPDX-FileCopyrightText: Lufox Digital GmbH -->
# Contributing to nr-vault

Thank you for your interest in contributing to nr-vault! This document provides guidelines and information for contributors.

## Code of Conduct

Please be respectful and constructive in all interactions. We welcome contributions from everyone.

## Getting Started

### Prerequisites

- PHP 8.2 or higher
- Composer 2.x
- TYPO3 v13.4 or v14
- Docker and DDEV (recommended for local development)

### Development Setup

1. Clone the repository:
   ```bash
   git clone https://github.com/lufox-digital/t3x-nr-vault.git
   cd t3x-nr-vault
   ```

2. Install dependencies:
   ```bash
   composer install
   ```

3. Start the development environment (if using DDEV):
   ```bash
   ddev start
   ddev composer install
   ```

## Development Workflow

### Branch Naming

Use descriptive branch names with prefixes:
- `feature/` - New features
- `fix/` - Bug fixes
- `docs/` - Documentation updates
- `refactor/` - Code refactoring
- `test/` - Test additions or fixes

### Commit Messages

The local `commit-msg` hook (CaptainHook, see `captainhook.json`)
enforces a **subject-style** policy, not Conventional-Commit type
prefixes. Each subject line must:

- be capitalized,
- stay within the length limit,
- not be empty,
- not end with a period.

Write the subject in the imperative mood ("Add", not "Added"/"Adds").
The hook does not check the mood; reviewers do.

```
Add secret rotation support
Fix memory leak in encryption service
Update installation instructions
Add unit tests for VaultService
```

> Note: lowercase Conventional-Commit prefixes (`feat:`, `fix:`) are
> **rejected** by the capitalize-subject rule. Write the subject as an
> imperative sentence instead.

#### Sign-off (DCO)

Every commit must carry a `Signed-off-by:` trailer (Developer
Certificate of Origin). Add it with `git commit -s`. This is **required
and enforced at the pull-request gate**; the local commit-msg hook does
not currently check for it, so always pass `-s`.

### Code Style

This project follows PER-CS 2.0 coding standards. Run the fixer before committing:

```bash
composer ci:cgl
```

Check for code style issues (dry-run, no changes written):

```bash
composer ci:test:php:cgl
```

### Static Analysis

We use PHPStan at the maximum level (10). Run analysis:

```bash
composer ci:test:php:phpstan
```

> **Git worktree note:** in a fresh git worktree, run
> `./Build/Scripts/runTests.sh -s composerUpdate` before trusting a PHPStan
> error. Without Docker, run it from the host with the default config:
>
> ```bash
> .Build/bin/phpstan analyse --configuration=phpstan.neon --memory-limit=2G
> ```
>
> `Build/phpstan.no-plugins.neon` is not a fallback: once
> `phpstan/extension-installer` is in `.Build`, it stops with "These files are
> included multiple times" and analyses nothing.

### Testing

Run the full CI suite (unit + fuzz + phpstan + architecture + code style):

```bash
composer ci
```

Run specific test suites:

```bash
# Unit tests
composer ci:test:php:unit

# Functional tests
composer ci:test:php:functional

# Unit + functional together
composer test:all
```

## Pull Request Process

1. **Fork and branch**: Create a feature branch from `main`

2. **Make changes**: Implement your changes following the coding standards

3. **Test**: Ensure all tests pass and add new tests for your changes

4. **Commit**: Use the subject-style commit messages described above, signed off with `git commit -s`

5. **Push**: Push your branch to your fork

6. **Open PR**: Create a pull request with:
   - Clear description of changes
   - Link to any related issues
   - Screenshots for UI changes

### PR Requirements

- [ ] All tests pass
- [ ] PHPStan reports no errors
- [ ] Code style is correct
- [ ] Documentation is updated (if applicable)
- [ ] A changelog fragment is added under `changelog.d/` (see `changelog.d/README.md`; do not edit `CHANGELOG.md` directly)
- [ ] For security-critical paths: a threat-model delta, and a second review where a reviewer is available (see below)

## Security-Critical Changes

This extension stores other people's credentials. A defect in the paths below
is not a bug report next week, it is a disclosure. Changes to them carry the
rules below on top of the normal PR process.

### Which paths

| Path | Why |
|------|-----|
| `Classes/Crypto/` | Envelope encryption, key wrapping, master-key providers |
| `Classes/Security/` | Access control, permissions, technical-actor context |
| `Classes/Audit/` | Tamper-evident audit log and its hash chain |
| `Classes/Http/` | Outbound credential path, SSRF/DNS-pin middleware, host allow-list, OAuth token leg |
| `infection-security.json5`, `.github/workflows/security-gates.yml` | The mutation ratchet that guards the above |
| `.github/workflows/release-evidence.yml`, `Build/Scripts/collect-evidence.php` | The release evidence bundle |
| `SECURITY.md` | The published security policy and its SLAs |

A change counts as security-critical if it touches any of these, **or** if it
changes how a secret, key, or audit record is produced, stored, transported, or
compared anywhere else in the codebase.

### Rule 1 — review

A security-critical PR needs the same one approval as every other PR, and a
single maintainer can merge it. The approval comes from a maintainer's review
or from the `pr-quality` auto-approval that `checks.yml` gives a non-draft pull
request an owner, member or collaborator opens from a branch of this
repository. What the merge cannot do without is green CI: the full test
matrix, `Security gates` with the mutation ratchet on `Classes/Crypto`,
`Classes/Security`, `Classes/Audit` and `Classes/Http`, and every other
required check.

The mutation ratchet and the invariant tests catch regressions in behaviour we
already thought of; a second reviewer finds the ones we did not. Where a second
reviewer is available, request one from the code owners of the touched path
(see `.github/CODEOWNERS`) before merging. A merge without a second review is
not a process incident.

### Rule 2 — threat-model delta

Every security-critical PR must state, in its description, what the change does
to the threat model. Three lines are enough when the answer is "nothing new":

```markdown
## Threat-model delta

- New or changed trust boundary: none — the DEK never leaves EncryptionService.
- New attacker capability required: none.
- Invariant added/removed: adds "a wrapped DEK is rejected when its identifier
  does not match" (covered by MasterKeyRotationAbortTest).
```

Answer these explicitly:

1. **Trust boundaries** — does data cross a new boundary (process, host,
   network, database, log sink, external provider)?
2. **Attacker capability** — what would an attacker now need, and did that get
   cheaper? Call out anything that weakens a constant-time comparison, widens a
   grant, or lengthens a plaintext's lifetime in memory.
3. **Invariants** — which security invariant does this add, change, or remove,
   and which test pins it? A removed invariant needs its own justification.

"No change to the threat model" is a valid answer. Silence is not — a reviewer
cannot tell the two apart, and the delta is what the release evidence bundle
and any future audit are read against.

### Release evidence

Tagged releases publish a security evidence bundle — test results per suite,
line, branch and path coverage over the unit and functional suites, overall and
for the security directories, the mutation score for the
whole codebase and for the security-critical scope, the dependency audit, the
reference `vault:doctor` posture, and pointers to the signed release artifacts.
It is assembled by `Build/Scripts/collect-evidence.php` and published by
`.github/workflows/release-evidence.yml`.

Every entry in the bundle carries a status of `pass`, `warn`, `fail` or
`absent`. `absent` means the producing step did not run in that build; it is
recorded rather than omitted, precisely so a gap cannot be mistaken for a pass.

The release workflow calls the evidence producer as a dependency, then checks
the actual evidence identity/digests and the latest qualifying exact-SHA runs of
CI, Checks, E2E, Security Gates, Template Drift, Harness Verification and Formal
Model. Pending
or failed prerequisites block publishing without occupying a polling runner;
retry only failed Release jobs once the prerequisite is resolved. Vet a candidate before tagging with
`gh workflow run release-evidence.yml -f ref=<commit-sha>`.

Two rules follow from that:

- **Do not describe a release as verified while any bundle entry is `fail`, and
  do not describe an `absent` entry as verified at all.** Fix the gap, or state
  plainly in the release notes what was not measured.
- **A release does not ship with unresolved High or Critical findings** — from
  the bundle, from CodeQL or Opengrep, or from `composer audit`. See the
  emergency-release rules in
  [SECURITY.md](SECURITY.md#emergency-releases) for the one narrow exception
  (a documented, mitigated finding published in the advisory) and how it is
  handled.

Build a bundle locally with `composer ci:evidence`; verify the collector itself
with `composer ci:test:evidence` (also part of `composer ci`). See
[SECURITY.md](SECURITY.md#release-evidence) for how to fetch and verify a
published bundle, and `Documentation/Developer/Index.rst` for the manifest
schema.

## Reporting Issues

### Bug Reports

When reporting bugs, please include:

- TYPO3 version
- PHP version
- Steps to reproduce
- Expected behavior
- Actual behavior
- Error messages (if any)

### Feature Requests

For feature requests, please describe:

- The problem you're trying to solve
- Your proposed solution
- Alternative solutions considered

## Security Vulnerabilities

**DO NOT** create public issues for security vulnerabilities.

Use GitHub's private security reporting feature:
**[Report a vulnerability](https://github.com/lufox-digital/t3x-nr-vault/security/advisories/new)**

See [SECURITY.md](SECURITY.md) for details.

## Documentation

- Update documentation for any user-facing changes
- Use RST format in `Documentation/` directory
- Keep README.md synchronized with documentation

## Governance and policies

This extension follows the organisation-wide Lufox policies:

- [Governance](https://github.com/lufox-digital/.github/blob/main/GOVERNANCE.md): ownership, roles, how decisions are made and conflicts resolved.
- [Roadmap](https://github.com/lufox-digital/.github/blob/main/ROADMAP.md): planned and excluded work for the next twelve months.
- [Handling of dependency and code analysis findings](https://github.com/lufox-digital/.github/blob/main/SECURITY.md#handling-of-dependency-and-code-analysis-findings): which vulnerability, licence and static-analysis findings must be fixed, by when, and how exceptions are recorded. It applies here in addition to this repository's [SECURITY.md](SECURITY.md#emergency-releases), which adds that a release does not ship with an unresolved High or Critical finding.
- [Secret management](https://github.com/lufox-digital/.github/blob/main/SECURITY.md#secret-management): where CI and release credentials are stored, who may use them, how committed secrets are detected, and when secrets are rotated.
- [Access roster](https://github.com/lufox-digital/.github/blob/main/docs/access-roster.md): the people and teams with administrative or write access to this repository.

Checks that the workflows in `.github/workflows/` run on pull requests:

- `.github/workflows/checks.yml`: Composer Audit (fails on any advisory for an installed package; `composer.json` lists no `config.audit.ignore` exceptions) and Opengrep SAST (fails a pull request as the [organisation rule](https://github.com/lufox-digital/.github/blob/main/SECURITY.md#static-analysis-sast) sets out; `.semgrepignore` lists the excluded paths), both through `typo3-ci-workflows`' `security.yml`; Dependency Review (fails on newly added dependencies with a vulnerability of severity high or higher); License Check (`license-check.yml`, fails when `composer licenses` reports a dependency licence of `SSPL`, `BSL` or `BUSL`, or an `SSPL-` or `BUSL-` identifier of any version; `BSL-1.0` passes); CodeQL with language auto-detection (JavaScript/TypeScript and the workflow files; CodeQL has no PHP analysis, PHPStan and Opengrep cover the PHP code); Betterleaks secret scanning with the root `.gitleaks.toml`, which the scanner loads from the checked-out repository when no configuration is passed; zizmor for the workflow files; the `Fuzz` suite of `Build/phpunit.xml`; `pr-quality` (on non-draft pull requests only: its Quality Gate job reports the size of the change and warns on large pull requests, its Auto-Approve job approves pull requests opened from this repository by authors GitHub associates with it as owner, member or collaborator); the aggregate gate `All security checks`, which fails when any of these jobs fails. The OpenSSF Scorecard job runs only on pushes to `main` and on the weekly schedule.
- `.github/workflows/ci.yml`: PHP lint, code style (PHP-CS-Fixer), PHPStan (level 10, `phpstan.neon`, and, advisory by default, once more against the newest PHPUnit as `PHPStan (unpinned PHPUnit)`), Rector, the repository checks (`composer ci:test:repo`), unit tests and functional tests (SQLite) on PHP 8.2 to 8.6 with TYPO3 ^13.4 and ^14.3, and the documentation rendering of `Documentation/`, summarised by the aggregate gate `ci / All CI checks`. Fractor is not part of the CI run.
- `.github/workflows/security-gates.yml`: the Infection mutation ratchet over `Classes/Crypto`, `Classes/Security`, `Classes/Audit` and `Classes/Http` (`infection-security.json5`); the mutation run starts when the pull request changes one of the paths the workflow's `detect` job lists, and the check reports on every pull request.
- `.github/workflows/e2e.yml`: the Playwright suite in `Tests/E2E` against TYPO3 13.4 and 14.3 installations.
- `.github/workflows/harness-verify.yml`: `Build/Scripts/verify-harness.sh`.
- `.github/workflows/check-template-drift.yml`: drift of the managed files from the `typo3-extension` template in netresearch/.github (`Template drift`).
- `.github/workflows/labeler.yml`: labels the pull request by the paths it changes; `.github/workflows/community.yml`: greets a contributor on their first pull request; `.github/workflows/auto-merge-deps.yml`: approves and enables auto-merge for Dependabot and Renovate pull requests that carry neither the `deps-no-automerge` nor the `deps-major` label, and is skipped for all others.

The reusable workflows also run helper jobs that decide which of their jobs apply, for example `Preflight (event gate)`, `Detect Documentation` and CodeQL's `Prepare languages`.

`.github/workflows/docs.yml` renders `Documentation/` on pull requests to `main` that change `Documentation/` or the workflow itself.

## License

By contributing, you agree that your contributions will be licensed under the GPL-2.0-or-later license.

## Questions?

If you have questions about contributing, please [open a discussion](https://github.com/lufox-digital/t3x-nr-vault/discussions) on GitHub.

---

Thank you for contributing to nr-vault!
