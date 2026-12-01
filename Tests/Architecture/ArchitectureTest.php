<?php

/*
 * Copyright (c) 2025-2026 Netresearch DTT GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Architecture;

use GuzzleHttp\Client;
use Netresearch\NrVault\Adapter\VaultAdapterInterface;
use Netresearch\NrVault\Audit\AuditLogEntry;
use Netresearch\NrVault\Audit\Sink\SinkDeliveryStateRepository;
use Netresearch\NrVault\Command\VaultRotateMasterKeyCommand;
use Netresearch\NrVault\Command\VaultRotationGapRepairCommand;
use Netresearch\NrVault\Configuration\SiteConfigurationVaultProcessor;
use Netresearch\NrVault\Domain\Repository\SecretRepositoryInterface;
use Netresearch\NrVault\Exception\VaultException;
use Netresearch\NrVault\Http\OAuth\OAuthConfig;
use Netresearch\NrVault\Http\OAuth\OAuthToken;
use Netresearch\NrVault\Http\SecretPlacement;
use Netresearch\NrVault\Http\SecureHttpClientFactory;
use Netresearch\NrVault\Http\VaultHttpClient;
use Netresearch\NrVault\Security\BreakGlassState;
use Netresearch\NrVault\Service\Detection\Severity;
use Netresearch\NrVault\Tests\Functional\AbstractVaultFunctionalTestCase;
use Netresearch\NrVault\Tests\Unit\TestCase;
use PHPat\Selector\Selector;
use PHPat\Test\Builder\BuildStep;
use PHPat\Test\PHPat;
use TYPO3\CMS\Core\Registry;

/**
 * Architecture tests for nr-vault extension.
 *
 * Enforces clean architecture boundaries and security patterns.
 *
 * Layer dependency rules (allowed dependencies flow downward):
 *
 *   Controller/Command (presentation)
 *          ↓
 *      Service (application)
 *          ↓
 *   Domain/Adapter (core)
 *          ↓
 *   Crypto/Security (infrastructure)
 *          ↓
 *   Exception/Event (shared kernel)
 */
final class ArchitectureTest
{
    private const NAMESPACE_CRYPTO = 'Netresearch\NrVault\Crypto';

    private const NAMESPACE_SERVICE = 'Netresearch\NrVault\Service';

    private const NAMESPACE_CONTROLLER = 'Netresearch\NrVault\Controller';

    private const NAMESPACE_COMMAND = 'Netresearch\NrVault\Command';

    private const NAMESPACE_HOOK = 'Netresearch\NrVault\Hook';

    private const SELECTOR_INTERFACE_REGEX = '/.*Interface$/';

    private const NAMESPACE_ROOT = 'Netresearch\NrVault';

    private const NAMESPACE_TESTS = 'Netresearch\NrVault\Tests';

    // =========================================================================
    // IMMUTABILITY RULES - Security-critical classes must be immutable
    // =========================================================================

    /**
     * Events must be readonly for immutability.
     *
     * PSR-14 events should never be modified after creation.
     */
    public function testEventsMustBeReadonly(): BuildStep
    {
        return PHPat::rule()
            ->classes(Selector::inNamespace('Netresearch\NrVault\Event'))
            ->should()->beReadonly()
            ->because('events must be immutable for security and predictability');
    }

    /**
     * Audit log entries must be readonly.
     *
     * Audit data must never be modified after creation for integrity.
     */
    public function testAuditLogEntryMustBeReadonly(): BuildStep
    {
        return PHPat::rule()
            ->classes(Selector::classname(AuditLogEntry::class))
            ->should()->beReadonly()
            ->because('audit entries must be immutable for tamper-evidence');
    }

    /**
     * OAuth value objects must be readonly.
     *
     * Token and config objects should be immutable.
     */
    public function testOAuthValueObjectsMustBeReadonly(): BuildStep
    {
        return PHPat::rule()
            ->classes(
                Selector::classname(OAuthConfig::class),
                Selector::classname(OAuthToken::class),
            )
            ->should()->beReadonly()
            ->because('OAuth value objects must be immutable');
    }

    /**
     * HTTP client must be readonly (immutable/fluent pattern).
     */
    public function testVaultHttpClientMustBeReadonly(): BuildStep
    {
        return PHPat::rule()
            ->classes(Selector::classname(VaultHttpClient::class))
            ->should()->beReadonly()
            ->because('HTTP client uses immutable fluent pattern');
    }

    // =========================================================================
    // FINALITY RULES - Security classes must not be extended
    // =========================================================================

    /**
     * Exceptions must be final.
     *
     * Prevents exception hierarchy manipulation attacks.
     *
     * `VaultException` is excluded: it is the base the extension's own domain
     * exceptions extend, so a final base would forbid the hierarchy itself.
     * Every class that extends it is still held to this rule.
     */
    public function testExceptionsMustBeFinal(): BuildStep
    {
        return PHPat::rule()
            ->classes(Selector::inNamespace('Netresearch\NrVault\Exception'))
            ->excluding(Selector::classname(VaultException::class))
            ->should()->beFinal()
            ->because('exceptions should not be extended for security');
    }

    /**
     * Crypto implementations must be final.
     *
     * Prevents override attacks on cryptographic operations.
     *
     * Abstract classes are excluded because they cannot be final.
     * `AbstractMasterKeyProvider` locks its template method instead
     * (`getMasterKey()` is `final`), and every concrete provider extending it
     * is still held to this rule.
     */
    public function testCryptoImplementationsMustBeFinal(): BuildStep
    {
        return PHPat::rule()
            ->classes(Selector::inNamespace(self::NAMESPACE_CRYPTO))
            ->excluding(
                Selector::classname(self::SELECTOR_INTERFACE_REGEX, true),
                Selector::isAbstract(),
            )
            ->should()->beFinal()
            ->because('crypto implementations must not be overridden');
    }

    /**
     * Security implementations must be final.
     */
    public function testSecurityImplementationsMustBeFinal(): BuildStep
    {
        return PHPat::rule()
            ->classes(Selector::inNamespace('Netresearch\NrVault\Security'))
            ->excluding(Selector::classname(self::SELECTOR_INTERFACE_REGEX, true))
            ->should()->beFinal()
            ->because('security implementations must not be overridden');
    }

    // =========================================================================
    // INTERFACE RULES - Ensure proper abstractions
    // =========================================================================

    /**
     * Services must implement an interface.
     *
     * Enables dependency injection and testing.
     */
    public function testServicesMustImplementInterface(): BuildStep
    {
        return PHPat::rule()
            ->classes(
                Selector::classname('/^Netresearch\\\\NrVault\\\\.*Service$/', true),
            )
            ->excluding(
                Selector::classname(self::SELECTOR_INTERFACE_REGEX, true),
                Selector::classname('/.*Factory$/', true),
            )
            ->should()->implement()
            ->classes(Selector::classname(self::SELECTOR_INTERFACE_REGEX, true))
            ->because('services should be injected via interfaces for testability');
    }

    /**
     * Only `SecureHttpClientFactory` may instantiate Guzzle's HTTP client.
     *
     * Architectural lock-in for the SSRF / DNS-rebinding / no-redirect
     * defences: every outbound HTTP path in the extension MUST construct
     * its client via `SecureHttpClientFactory::create()` so the
     * `ssrf-dns-pin` middleware, the proxy/TLS config, and the
     * `allow_redirects: false` default all apply.
     *
     * `OAuthTokenManager` previously defaulted its `$httpClient` parameter
     * to `new GuzzleHttp\Client(...)` and silently bypassed every guard.
     * PR #145 removed that default; this rule prevents the gap from
     * re-opening — and catches any other module that quietly stands up
     * a fresh client (e.g. an experiment, a debug script, copy-pasta
     * from upstream).
     *
     * @see https://github.com/netresearch/t3x-nr-vault/pull/145
     */
    public function testOnlySecureHttpClientFactoryInstantiatesGuzzleClient(): BuildStep
    {
        return PHPat::rule()
            ->classes(Selector::inNamespace(self::NAMESPACE_ROOT))
            ->excluding(
                Selector::classname(SecureHttpClientFactory::class),
                Selector::inNamespace(self::NAMESPACE_TESTS),
            )
            ->shouldNot()
            ->dependOn()
            ->classes(Selector::classname(Client::class))
            ->because(
                'all outbound HTTP must flow through SecureHttpClientFactory; '
                . 'instantiating GuzzleHttp\Client directly bypasses SSRF + '
                . 'DNS-rebinding + no-redirect defences (PR #145)',
            );
    }

    /**
     * Only the two documented state stores may depend on
     * `TYPO3\CMS\Core\Registry`; the audit chain tip anchor never does.
     *
     * The audit chain tip anchor is stored in the CORE table `sys_registry`,
     * but is read and written exclusively through our own Doctrine
     * QueryBuilder (`AuditChainAnchorStore`). The Registry API is off limits
     * because `Registry::get()` routes through `loadEntriesByNamespace()`,
     * which `unserialize()`s every row of a namespace with no
     * `allowed_classes` — an object-injection sink fed by bytes that a
     * database-write attacker controls. That is precisely the design an
     * earlier attempt at this feature was refuted for.
     *
     * Our read path is one `SELECT`, one anchored `preg_match()` and one
     * `hash_equals()`; a regex cannot emit a PHP object. This rule turns a
     * future "tidy-up" that routes the anchor back through the Registry API
     * from a hope into a build failure. Same allow-nothing shape as the
     * `SecureHttpClientFactory` Guzzle lock (ADR-028).
     *
     * Allow-listed by classname, as ADR-034 records: `BreakGlassState` and
     * `SinkDeliveryStateRepository` keep their serialized state in the
     * `tx_nrvault` namespace through the Registry API, which is exactly why the
     * raw anchor lives in a namespace of its own. Any further Registry consumer
     * has to be added here deliberately. Tests are excluded because they
     * double the Registry for those two stores (and this rule names the class).
     */
    public function testAuditAnchorNeverUsesCoreRegistry(): BuildStep
    {
        return PHPat::rule()
            ->classes(Selector::inNamespace(self::NAMESPACE_ROOT))
            ->excluding(
                Selector::classname(BreakGlassState::class),
                Selector::classname(SinkDeliveryStateRepository::class),
                Selector::inNamespace(self::NAMESPACE_TESTS),
            )
            ->shouldNot()
            ->dependOn()
            ->classes(Selector::classname(Registry::class))
            ->because(
                Registry::class . '::get() unserializes attacker-writable '
                . 'sys_registry bytes with no allowed_classes; the audit chain '
                . 'tip anchor must reach sys_registry only via our own '
                . 'QueryBuilder + anchored regex (ADR-034)',
            );
    }

    /**
     * Adapters must implement VaultAdapterInterface.
     */
    public function testAdaptersMustImplementInterface(): BuildStep
    {
        return PHPat::rule()
            ->classes(Selector::inNamespace('Netresearch\NrVault\Adapter'))
            ->excluding(Selector::classname(self::SELECTOR_INTERFACE_REGEX, true))
            ->should()->implement()
            ->classes(Selector::classname(VaultAdapterInterface::class))
            ->because('adapters must follow the adapter contract');
    }

    // =========================================================================
    // LAYER DEPENDENCY RULES - Enforce clean architecture
    // =========================================================================

    /**
     * Services must not depend on Controllers.
     *
     * Services are application layer, controllers are presentation.
     */
    public function testServicesDoNotDependOnControllers(): BuildStep
    {
        return PHPat::rule()
            ->classes(Selector::inNamespace(self::NAMESPACE_SERVICE))
            ->shouldNot()->dependOn()
            ->classes(Selector::inNamespace(self::NAMESPACE_CONTROLLER))
            ->because('services should be independent of the presentation layer');
    }

    /**
     * Services must not depend on Commands.
     *
     * CLI commands are presentation layer.
     */
    public function testServicesDoNotDependOnCommands(): BuildStep
    {
        return PHPat::rule()
            ->classes(Selector::inNamespace(self::NAMESPACE_SERVICE))
            ->shouldNot()->dependOn()
            ->classes(Selector::inNamespace(self::NAMESPACE_COMMAND))
            ->because('services should be independent of CLI commands');
    }

    /**
     * Domain layer must not depend on infrastructure.
     *
     * Domain models should be pure and framework-independent.
     */
    public function testDomainDoesNotDependOnInfrastructure(): BuildStep
    {
        return PHPat::rule()
            ->classes(Selector::inNamespace('Netresearch\NrVault\Domain'))
            ->shouldNot()->dependOn()
            ->classes(
                Selector::inNamespace(self::NAMESPACE_CONTROLLER),
                Selector::inNamespace(self::NAMESPACE_COMMAND),
                Selector::inNamespace(self::NAMESPACE_HOOK),
                Selector::inNamespace('Netresearch\NrVault\Form'),
                Selector::inNamespace('Netresearch\NrVault\Task'),
            )
            ->because('domain layer must be isolated from infrastructure concerns');
    }

    /**
     * Crypto layer must be isolated.
     *
     * Cryptographic operations must not depend on HTTP, presentation, or hooks.
     */
    public function testCryptoIsIsolated(): BuildStep
    {
        return PHPat::rule()
            ->classes(Selector::inNamespace(self::NAMESPACE_CRYPTO))
            ->shouldNot()->dependOn()
            ->classes(
                Selector::inNamespace('Netresearch\NrVault\Http'),
                Selector::inNamespace(self::NAMESPACE_CONTROLLER),
                Selector::inNamespace(self::NAMESPACE_COMMAND),
                Selector::inNamespace(self::NAMESPACE_HOOK),
                Selector::inNamespace('Netresearch\NrVault\Form'),
                Selector::inNamespace('Netresearch\NrVault\Audit'),
                Selector::inNamespace(self::NAMESPACE_SERVICE),
            )
            ->because('crypto operations must be independent of application context');
    }

    /**
     * Security layer must not depend on HTTP.
     *
     * Access control should work regardless of request context.
     */
    public function testSecurityDoesNotDependOnHttp(): BuildStep
    {
        return PHPat::rule()
            ->classes(Selector::inNamespace('Netresearch\NrVault\Security'))
            ->shouldNot()->dependOn()
            ->classes(
                Selector::inNamespace('Netresearch\NrVault\Http'),
                Selector::inNamespace(self::NAMESPACE_CONTROLLER),
            )
            ->because('security layer must be context-independent');
    }

    /**
     * Hooks must not depend on Controllers.
     *
     * TYPO3 hooks should call services, not controllers.
     */
    public function testHooksDoNotDependOnControllers(): BuildStep
    {
        return PHPat::rule()
            ->classes(Selector::inNamespace(self::NAMESPACE_HOOK))
            ->shouldNot()->dependOn()
            ->classes(Selector::inNamespace(self::NAMESPACE_CONTROLLER))
            ->because('hooks should use services, not controllers');
    }

    /**
     * Commands must not depend on Controllers.
     *
     * CLI and web are separate presentation channels.
     */
    public function testCommandsDoNotDependOnControllers(): BuildStep
    {
        return PHPat::rule()
            ->classes(Selector::inNamespace(self::NAMESPACE_COMMAND))
            ->shouldNot()->dependOn()
            ->classes(Selector::inNamespace(self::NAMESPACE_CONTROLLER))
            ->because('CLI commands should not use web controllers');
    }

    /**
     * Commands must not reach across the service layer into the
     * persistence repository — except the one blessed bulk operation.
     *
     * `VaultRotateMasterKeyCommand` legitimately bypasses `VaultService`
     * to re-wrap every secret's DEK in a single transaction without
     * per-secret ACL/audit (an admin re-keying the whole store); going
     * through `VaultService::retrieve/store` would be wrong there. That
     * one bypass is documented and allow-listed here (mirroring the
     * `SecureHttpClientFactory` Guzzle-lock allow-one pattern), so any
     * NEW command that injects the repository fails CI.
     *
     * `VaultRotationGapRepairCommand` is the second half of the same
     * operation: it re-wraps the DEKs a rotation left under the previous key
     * because they were written before the configuration switch, again in
     * one transaction with the audit chain. Unlike the rotation it writes a
     * `master_key_rewrap` audit row per secret.
     *
     * The rule targets both the `Domain\Repository` namespace (the
     * concrete `SecretRepository`) AND the `SecretRepositoryInterface`
     * by classname, because PHPat does not reliably trip on
     * constructor-injected *interface* dependencies via the namespace
     * selector alone (see the OverviewController -> Crypto miss noted in
     * the architecture review). Naming the interface explicitly closes
     * that gap, since the blessed command injects the interface, not the
     * concrete class.
     */
    public function testCommandsDoNotDependOnRepository(): BuildStep
    {
        return PHPat::rule()
            ->classes(Selector::inNamespace(self::NAMESPACE_COMMAND))
            ->excluding(
                Selector::classname(VaultRotateMasterKeyCommand::class),
                Selector::classname(VaultRotationGapRepairCommand::class),
            )
            ->shouldNot()
            ->dependOn()
            ->classes(
                Selector::inNamespace('Netresearch\NrVault\Domain\Repository'),
                Selector::classname(SecretRepositoryInterface::class),
            )
            ->because(
                'commands must go through the service layer; only the '
                . 'blessed master-key rotation commands may drive the '
                . 'repository directly to re-wrap DEKs in bulk',
            );
    }

    /**
     * Controllers must not depend on Crypto directly.
     *
     * Controllers should use services which handle crypto.
     */
    public function testControllersDoNotDependOnCrypto(): BuildStep
    {
        return PHPat::rule()
            ->classes(Selector::inNamespace(self::NAMESPACE_CONTROLLER))
            ->shouldNot()->dependOn()
            ->classes(Selector::inNamespace(self::NAMESPACE_CRYPTO))
            ->because('controllers should use services for crypto operations');
    }

    /**
     * Configuration must not depend on Services.
     *
     * Configuration is low-level infrastructure.
     *
     * `SiteConfigurationVaultProcessor` is excluded: resolving `%vault(...)%`
     * references in site configuration through `VaultServiceInterface` is its
     * whole purpose (ADR-030), and it is a documented public entry point, so
     * moving it out of the namespace would break its callers.
     */
    public function testConfigurationDoesNotDependOnServices(): BuildStep
    {
        return PHPat::rule()
            ->classes(Selector::inNamespace('Netresearch\NrVault\Configuration'))
            ->excluding(Selector::classname(SiteConfigurationVaultProcessor::class))
            ->shouldNot()->dependOn()
            ->classes(
                Selector::inNamespace(self::NAMESPACE_SERVICE),
                Selector::inNamespace(self::NAMESPACE_CONTROLLER),
                Selector::inNamespace(self::NAMESPACE_COMMAND),
            )
            ->because('configuration should be low-level infrastructure');
    }

    /**
     * EventListeners must not depend on Controllers or Commands.
     *
     * Event handlers should only use services.
     */
    public function testEventListenersDoNotDependOnPresentation(): BuildStep
    {
        return PHPat::rule()
            ->classes(Selector::inNamespace('Netresearch\NrVault\EventListener'))
            ->shouldNot()->dependOn()
            ->classes(
                Selector::inNamespace(self::NAMESPACE_CONTROLLER),
                Selector::inNamespace(self::NAMESPACE_COMMAND),
            )
            ->because('event listeners should use services, not presentation layer');
    }

    /**
     * Utilities must not depend on Services.
     *
     * Utilities should be stateless helper functions.
     */
    public function testUtilitiesDoNotDependOnServices(): BuildStep
    {
        return PHPat::rule()
            ->classes(Selector::inNamespace('Netresearch\NrVault\Utility'))
            ->shouldNot()->dependOn()
            ->classes(
                Selector::inNamespace(self::NAMESPACE_CONTROLLER),
                Selector::inNamespace(self::NAMESPACE_COMMAND),
                Selector::inNamespace(self::NAMESPACE_HOOK),
            )
            ->because('utilities should be stateless helpers');
    }

    // =========================================================================
    // ENUM RULES - Ensure enums are used properly
    // =========================================================================

    /**
     * Enums must be in appropriate namespaces.
     *
     * Severity enum is a value object in Service\Detection.
     * SecretPlacement enum is a value object in Http.
     */
    public function testEnumsMustBeFinal(): BuildStep
    {
        return PHPat::rule()
            ->classes(
                Selector::classname(Severity::class),
                Selector::classname(SecretPlacement::class),
            )
            ->should()->beFinal()
            ->because('enums are implicitly final but this documents intent');
    }

    // =========================================================================
    // TEST CONVENTION RULES - Ensure tests use the shared infrastructure
    // =========================================================================

    /**
     * Unit-test support classes (traits, fixtures, the project base) must
     * live under the dedicated `Tests\Unit\*` sub-namespaces.
     *
     * PHPat cannot directly express "every *Test must extend TestCase" (the
     * rule set exposes no `shouldExtend()` for concrete classes beyond
     * inheritance hierarchies); that invariant is enforced by the
     * lightweight static scanner at `Tests/scripts/check-test-base-class.php`,
     * wired into `composer ci:test:php:arch`. This rule covers the
     * complementary half: the shared infrastructure must not leak into
     * production code.
     */
    public function testSharedTestInfrastructureDoesNotLeakIntoProduction(): BuildStep
    {
        return PHPat::rule()
            ->classes(Selector::inNamespace(self::NAMESPACE_ROOT))
            ->excluding(Selector::inNamespace(self::NAMESPACE_TESTS))
            ->shouldNot()->dependOn()
            ->classes(
                Selector::inNamespace('Netresearch\NrVault\Tests\Unit\Traits'),
                Selector::inNamespace('Netresearch\NrVault\Tests\Unit\Fixtures'),
                Selector::classname(TestCase::class),
                Selector::classname(AbstractVaultFunctionalTestCase::class),
            )
            ->because('test-only helpers must not bleed into production code paths');
    }
}
