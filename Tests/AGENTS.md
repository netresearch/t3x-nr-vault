<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
<!-- SPDX-FileCopyrightText: Netresearch DTT GmbH -->
<!-- Managed by agent: keep sections and order; edit content, not structure -->
<!-- Last updated: 2026-08-19 | Last verified: 2026-08-19 -->

# AGENTS.md — Tests

## Overview
Unit, Functional, Fuzz, and Architecture tests for nr-vault.
Invoke skill **`typo3-testing`** for deeper guidance on fixtures, mocking, and CI setup.

## Setup
- All suites run through `Build/Scripts/runTests.sh` (containerized, brings its own ephemeral DB) — `make test-unit` / `make test-functional` wrap it. NEVER run tests inside DDEV; DDEV is the dev environment only.
- PHPUnit config at `Build/phpunit.xml` (unit + fuzz) and `Build/FunctionalTests.xml` (functional).

## Key Files
| File | Purpose |
|------|---------|
| `Tests/Unit/Service/VaultServiceTest.php` | Core vault service unit tests |
| `Tests/Unit/Crypto/FileMasterKeyProviderTest.php` | Master-key provider (file) |
| `Tests/Unit/Crypto/EnvironmentMasterKeyProviderTest.php` | Master-key provider (env) |
| `Tests/Unit/Audit/AuditLogServiceTest.php` | Audit log writer + HMAC chain |
| `Tests/Unit/Hook/FlexFormVaultHookTest.php` | FlexForm hook behavior |
| `Tests/Unit/Utility/IdentifierValidatorTest.php` | Identifier validation edge cases |
| `Tests/Functional/Crypto/MasterKeyRotationTest.php` | Full rotation end-to-end |
| `Tests/Functional/Controller/AjaxControllerTest.php` | AJAX reveal flow |
| `Tests/Functional/Controller/Fixtures/be_users.csv` | Test BE users |
| `Tests/Fuzz/` | Fuzz suite — identifiers, payloads |
| `Tests/Architecture/` | PHPat dependency rules |
| `Tests/E2E/` | Playwright browser tests (own scoped AGENTS.md) |

## Golden Samples
| Pattern | Reference |
|---------|-----------|
| Unit test with dataProvider | `Tests/Unit/Utility/IdentifierValidatorTest.php` |
| Unit test of crypto | `Tests/Unit/Crypto/FileMasterKeyProviderTest.php` |
| Functional with DB fixtures | `Tests/Functional/Controller/AjaxControllerTest.php` |
| Functional crypto integration | `Tests/Functional/Crypto/MasterKeyRotationTest.php` |
| Hook test with DataHandler | `Tests/Unit/Hook/FlexFormVaultHookTest.php` |

## Build/Tests
| Type | Command |
|------|---------|
| Unit only | `make test-unit` (or `composer ci:test:php:unit`) |
| Functional only | `make test-functional` (or `composer ci:test:php:functional`) |
| Fuzz | `composer ci:test:php:fuzz` |
| All CI (unit+fuzz+phpstan+arch+doc-cli+evidence+cgl) | `composer ci` |
| Mutation (Infection) | `make test-mutation` |
| Single file | `Build/Scripts/runTests.sh -s unit Tests/Unit/Path/ToTest.php` |
| Coverage | `make test-coverage` (line) / `make test-coverage-path` (path+branch) / `make test-coverage-functional` |
| Test-base convention check | `php Tests/scripts/check-test-base-class.php` |
| Regenerate legacy allow-list | `php Tests/scripts/check-test-base-class.php --update-allowlist` |

## Directory Structure
```
Tests/
├── Architecture/      # PHPat boundary rules
├── E2E/               # Playwright (see E2E/AGENTS.md)
├── Functional/        # DB-backed integration
│   ├── Controller/
│   │   └── Fixtures/  # CSV fixtures
│   └── Crypto/
├── Fuzz/              # Property / input fuzzing
└── Unit/              # Fast isolated tests (100+ files)
    ├── Adapter/  Audit/  Command/  Configuration/  Controller/
    ├── Crypto/  Domain/  EventListener/  Hook/  Http/
    ├── Service/  Task/  Upgrades/  Utility/
```

## Code Style
- **Unit tests MUST extend `\Netresearch\NrVault\Tests\Unit\TestCase`**
  (the project base; composes `TcaSchemaMockTrait` + `BackendUserMockTrait`).
  Direct extension of `UnitTestCase` or `PHPUnit\Framework\TestCase` is gated by
  `Tests/scripts/check-test-base-class.php` — existing files are allow-listed
  as tech debt and migrated in a separate PR.
- **Functional tests that need the master-key lifecycle MUST extend
  `\Netresearch\NrVault\Tests\Functional\AbstractVaultFunctionalTestCase`**
  (handles key generation, `$GLOBALS` wiring, tearDown zeroing, UUID v7
  helper). Pure "no-secret" functional tests may extend
  `FunctionalTestCase` directly.
- Test class name: `<SourceClass>Test`. Exception: a scenario test that drives
  several classes end to end (a functional test from record save to orphan
  cleanup, a reflection contract over many classes) is named after the
  scenario, e.g. `SecretRecordLinkCleanupTest` or
  `PlaintextParametersAreSensitiveTest`; a functional scenario test lists
  every class it drives in `#[CoversClass]`. Methods use the `#[Test]` PHPUnit attribute (`PHPUnit\Framework\Attributes\Test`) or a `test` prefix — never the legacy `@test` docblock annotation.
- Use `#[DataProvider]` (native PHPUnit 10 attribute) for parameterized cases.
- **Expect exception messages with `$this->expectExceptionMessageToContain()`**
  (`ExceptionMessageExpectationTrait`), never `expectExceptionMessage()` —
  PHPUnit 13.2 soft-deprecated the latter, and its replacement
  `expectExceptionMessageIsOrContains()` is a fatal error on the PHPUnit 11.5 /
  12.5 the matrix resolves for PHP 8.2 / 8.3. `expectExceptionMessageMatches()`
  stays correct where the expectation genuinely is a pattern.
- One assertion concept per test; split by behaviour, not by line count.
- No real HTTP / filesystem calls — mock adapters (`VaultAdapterInterface`).
- **A stubbed `ConnectionPool` proves the logic, never the SQL.** A stub answers
  any query shape, including one no database can parse, so a unit test built on
  one says nothing about the query the code assembles. `vault:doctor`'s
  inventory check shipped `count('DISTINCT audit.secret_identifier')` this way —
  TYPO3's QueryBuilder quotes the whole argument of `count()` as one identifier,
  every platform answered "no such column", and the control never compared
  anything. It reached a release; the release-evidence reference posture caught
  it, not the 3864 unit tests. **Anything that assembles a query needs a
  functional test that executes it** against the real schema, and that test is
  where the query-shape assertions belong (distinctness, a removed `deleted`
  restriction, sums across tables) — the unit test keeps what it is good at,
  which is what the code makes of the returned counts.
- Functional fixtures: `Tests/.../Fixtures/*.csv`, loaded via `$this->importCSVDataSet()`.
- **Switching the master key needs the file provider pinned.**
  `AbstractVaultFunctionalTestCase` sets `masterKeySource`/`autoKeyPath` but not
  `masterKeyProvider`, so `MasterKeyProviderFactory` auto-detects in the order
  typo3 → env → file and the test runs on `Typo3MasterKeyProvider`. Writing a
  new key to `$this->masterKeyPath` and calling
  `FileMasterKeyProvider::clearCachedKey()` then changes nothing, audit HMAC
  keys included. A test that must change the effective key belongs in a class
  that sets `'masterKeyProvider' => 'file'` (e.g.
  `Functional/Crypto/MasterKeyRotationTest.php`,
  `Functional/Audit/AuditChainRekeyServiceTest.php`). When a key switch "has no
  effect", assert the provider class first.
- **Functional tests on sqlite can fail locally on WSL2** with `SQLSTATE[HY000]
  [14] unable to open database file`: the runner mounts a tmpfs over
  `functional-sqlite-dbs` inside the bind-mounted project, which WSL2's Docker
  does not handle reliably. Run them with `Build/Scripts/runTests.sh -s
  functional -d mariadb`; CI on Linux is unaffected.

## Security
- **Never commit real secrets** — fixtures use clearly synthetic values. The `betterleaks` job in `.github/workflows/checks.yml` scans every PR against the root `.gitleaks.toml`, so a fixture that trips a rule fails CI. Automated scanning is a backstop, not a substitute: a synthetic value the config happens to allow is still your responsibility to review.
- **Master keys in tests** are generated per-test (`sodium_crypto_secretbox_keygen()`), never hard-coded.
- **Do not** test against production vault backends.
- **Audit logs** in tests must still verify HMAC chain integrity when the code path produces entries.

## Checklist
- [ ] `composer ci` passes (unit + fuzz + phpstan + cs)
- [ ] `make test-functional` passes
- [ ] New src file has a matching `Tests/Unit/...Test.php`
- [ ] Public API change has a functional test exercising it
- [ ] Code that assembles a query has a functional test that runs it (a stubbed `ConnectionPool` cannot fail on bad SQL)
- [ ] No hardcoded secrets — generate at runtime or use placeholders
- [ ] Fixtures are minimal (smallest CSV that reproduces the case)
- [ ] Mutation score not regressed on touched files (spot-check with `make test-mutation`)

## Examples
```php
// Unit test with DataProvider attribute, project base class
use Netresearch\NrVault\Tests\Unit\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;

final class IdentifierValidatorTest extends TestCase
{
    #[DataProvider('invalidIdentifierProvider')]
    public function testRejectsInvalidIdentifier(string $input, string $reason): void
    {
        $this->expectExceptionMessageToContain($reason);
        (new IdentifierValidator())->validate($input);
    }

    public static function invalidIdentifierProvider(): iterable
    {
        yield 'path-traversal' => ['../etc/passwd', 'control'];
        yield 'null-byte' => ["a\0b", 'control'];
    }
}
```

```php
// Functional test — extend the project abstract base
use Netresearch\NrVault\Tests\Functional\AbstractVaultFunctionalTestCase;

final class AuditLogServiceTest extends AbstractVaultFunctionalTestCase
{
    protected ?string $backendUserFixture = __DIR__ . '/Fixtures/be_users.csv';
    // backendUserUid defaults to 1; masterKeyPath is wired automatically.
}
```

## Shared Test Infrastructure
| Helper | Purpose |
|--------|---------|
| `Tests/Functional/AbstractVaultFunctionalTestCase.php` | Master-key lifecycle + UUID v7 helper (deduplicates ~17 functional tests) |
| `Tests/Unit/TestCase.php` | Project base composing the shared traits below |
| `Tests/Unit/Traits/TcaSchemaMockTrait.php` | `mockTcaSchemaForTable()` (was duplicated 4x) |
| `Tests/Unit/Traits/BackendUserMockTrait.php` | `createMockBackendUser()` (was duplicated 3x) |
| `Tests/Unit/Traits/EnvironmentSandboxTrait.php` | Throwaway project layout + initialised `Environment` for tests that resolve paths via `getVarPath()` / check the `getPublicPath()` boundary (audit file sink, extension-config path defaults) |
| `Tests/Unit/Traits/ErrorSuppressionTrait.php` | `withoutPhpDiagnostics()` — run one call with PHP diagnostics silenced, for code that handles a native failure by checking the return value (`fopen`/`mkdir` returning false) instead of using `@`, where the genuine warning would otherwise trip `failOnWarning` |
| `Tests/Unit/Traits/ExceptionMessageExpectationTrait.php` | `expectExceptionMessageToContain()` — the substring form of the exception-message expectation. PHPUnit 13.2 soft-deprecated `expectExceptionMessage()` and its replacement `expectExceptionMessageIsOrContains()` does not exist before 13.2, while the matrix still resolves PHPUnit 11.5 on PHP 8.2 and 12.5 on PHP 8.3. Use this instead of either |
| `Tests/Unit/Fixtures/SecretFixtureBuilder.php` | Fluent builder for `SecretDetails` / `SecretMetadata` / `Secret` DTOs (replaces ~6 hand-rolled factory methods) |
| `Tests/Unit/Fixtures/FailingStreamWrapper.php` | Stream wrapper that stats as a healthy writable file but fails at a chosen point (`fopen` refused/throwing, `flock` refused, short write) — the audit-sink write layers a real filesystem cannot reach |
| `Tests/Unit/Fixtures/AlwaysPublicDnsResolver.php` | Resolves every host to one TEST-NET-3 address, so a test that only needs to get past the SSRF host gate does not ask the machine's real DNS. Tests that are *about* resolution program an `InMemoryDnsResolver` instead |
| `Tests/Unit/Fixtures/AuditChainLockHost.php` | Host exposing `AuditChainLockTrait`'s private lock primitives so the raw-vs-savepoint lock protocol can be tested without a consumer's write path |
| `Tests/scripts/check-test-base-class.php` | Architecture check enforcing the project base on new unit tests |

## When Stuck
- Invoke skill: `typo3-testing`
- TYPO3 TestingFramework docs: <https://docs.typo3.org/other/typo3/testing-framework/main/en-us/>
- Check existing tests in the same directory for patterns
- Root AGENTS.md for project-wide conventions
