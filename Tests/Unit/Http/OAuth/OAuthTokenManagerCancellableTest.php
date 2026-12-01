<?php

/*
 * Copyright (c) 2025-2026 Netresearch DTT GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Http\OAuth;

use Closure;
use GuzzleHttp\Client;
use GuzzleHttp\Exception\RequestException;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Promise\Promise;
use GuzzleHttp\Promise\PromiseInterface;
use GuzzleHttp\Promise\Utils as PromiseUtils;
use GuzzleHttp\Psr7\Request;
use GuzzleHttp\Psr7\Response;
use Netresearch\NrVault\Audit\AuditContextInterface;
use Netresearch\NrVault\Audit\AuditLogServiceInterface;
use Netresearch\NrVault\Exception\OAuthException;
use Netresearch\NrVault\Exception\RequestCancelledException;
use Netresearch\NrVault\Http\CancellableTransport;
use Netresearch\NrVault\Http\CancellationSignalInterface;
use Netresearch\NrVault\Http\OAuth\OAuthConfig;
use Netresearch\NrVault\Http\OAuth\OAuthTokenManager;
use Netresearch\NrVault\Http\SecureHttpClientFactory;
use Netresearch\NrVault\Http\TransportTickerInterface;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Tests\Unit\Fixtures\AlwaysPublicDnsResolver;
use Netresearch\NrVault\Tests\Unit\TestCase;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\MockObject\Stub;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\StreamInterface;
use RuntimeException;

use function assert;
use function is_callable;
use function strlen;

/**
 * The cancellable OAuth token round trip (issue #303).
 *
 * Mirrors the determinism rules of `VaultHttpClientCancellableTest`: no
 * sockets, no sleeps — the transport's bottom handler is a stub whose promise
 * nobody settles, and the ticker is a closure that settles it on the Nth call.
 * The literals asserted below are copied from `OAuthTokenManager` rather than
 * read from it, so a change to the subject is a change to a test.
 *
 * Not covered here, by the same in-process limitation the other cancellable
 * suite documents: the degraded branch where `createCancellable()` returns
 * null (no `curl_multi_*` on the platform) — `\function_exists()` cannot be
 * faked, and the branch is a two-line fallback to the blocking client.
 */
#[CoversClass(OAuthTokenManager::class)]
final class OAuthTokenManagerCancellableTest extends TestCase
{
    private const TOKEN_ENDPOINT = 'https://auth.example.com/token';

    private const CLIENT_ID_SECRET = 'oauth/client-id';

    private const CLIENT_SECRET_SECRET = 'oauth/client-secret';

    /** Copied from OAuthTokenManager — see the class docblock above. */
    private const CANCELLED_BEFORE_SEND_MESSAGE
        = 'OAuth token request cancelled before send: nothing egressed';

    private const CANCELLED_IN_FLIGHT_MESSAGE
        = 'OAuth token request cancelled after send began: the client credential was handed to the transport';

    private const TICK_BUDGET_EXHAUSTED_MESSAGE
        = 'Cancellable OAuth token transfer exceeded its wall-clock budget and was aborted';

    private const IDLE_EXHAUSTED_MESSAGE
        = 'Cancellable OAuth token transfer received nothing within its idle limit and was aborted';

    /** A stub by default; tests that pin a call count swap in a mock before building the manager. */
    private VaultServiceInterface&Stub $vaultService;

    /** A stub by default; tests that pin a call count swap in a mock before building the manager. */
    private ClientInterface&Stub $blockingClient;

    private mixed $originalGlobals;

    protected function setUp(): void
    {
        parent::setUp();

        $this->vaultService   = self::createStub(VaultServiceInterface::class);
        $this->blockingClient = self::createStub(ClientInterface::class);

        $this->originalGlobals      = $GLOBALS['TYPO3_CONF_VARS'] ?? null;
        $GLOBALS['TYPO3_CONF_VARS'] = ['HTTP' => []];
    }

    protected function tearDown(): void
    {
        if ($this->originalGlobals === null) {
            unset($GLOBALS['TYPO3_CONF_VARS']);
        } else {
            $GLOBALS['TYPO3_CONF_VARS'] = $this->originalGlobals;
        }

        parent::tearDown();
    }

    #[Test]
    public function aCompletedCancellableTokenFetchReturnsTheTokenAndAuditsSuccess(): void
    {
        $this->programCredentialReads();

        $transfer = new TokenTransfer();
        $ticker   = new TokenLoopTicker(static function (int $tick) use ($transfer): void {
            if ($tick >= 1) {
                $transfer->settleWith(self::tokenResponse('cancellable-access-token'));
            }
        });

        // The blocking client must not serve a signalled call — that it is
        // never consulted IS the proof the signal routed the send through the
        // cancellable transport.
        $blockingClient = $this->createMock(ClientInterface::class);
        $blockingClient->expects(self::never())->method('sendRequest');
        $this->blockingClient = $blockingClient;

        $rows    = [];
        $subject = $this->managerWith($transfer, $ticker, $rows);

        $token = $subject->getAccessToken($this->config(), new TokenNeverCancelledSignal());

        self::assertSame('cancellable-access-token', $token);
        self::assertTrue($transfer->wasReached());
        self::assertSame(0, $transfer->cancelCalls(), 'A completed transfer needs no teardown.');
        self::assertSame(0, $transfer->waitCalls(), 'The loop must never wait() the promise settled.');
        self::assertCount(1, $rows);
        [, $action, $success] = $rows[0];
        self::assertSame('oauth_token_request', $action);
        self::assertTrue($success);
    }

    /**
     * The token request carries the client credentials. An async send inherits
     * the CLIENT default for `allow_redirects`, and an install that enabled
     * redirects in TYPO3_CONF_VARS would otherwise replay those credentials at
     * whatever the token endpoint redirects to. Redirects and http_errors are
     * therefore pinned per request; the bottom handler sees the options after
     * the redirect middleware, which turns `true` into its settings array.
     */
    #[Test]
    public function theTokenRequestPinsRedirectsOffEvenWhenTheClientFollowsThem(): void
    {
        $this->programCredentialReads();
        $blockingClient = $this->createMock(ClientInterface::class);
        $blockingClient->expects(self::never())->method('sendRequest');
        $this->blockingClient = $blockingClient;

        $transfer = new TokenTransfer();
        $ticker   = new TokenLoopTicker(static function () use ($transfer): void {
            $transfer->settleWith(self::tokenResponse('pinned-access-token'));
        });

        $rows    = [];
        $subject = $this->managerWith($transfer, $ticker, $rows, clientFollowsRedirects: true);

        self::assertSame('pinned-access-token', $subject->getAccessToken($this->config(), new TokenNeverCancelledSignal()));

        $options = $transfer->options();
        self::assertArrayHasKey('allow_redirects', $options);
        self::assertFalse($options['allow_redirects']);
        self::assertArrayHasKey('http_errors', $options);
        self::assertFalse($options['http_errors']);
    }

    #[Test]
    public function anInFlightCancellationAbortsTheTokenTransferAndAuditsIt(): void
    {
        $this->programCredentialReads();

        $transfer = new TokenTransfer();
        // Never settles: the only way out of the loop is the signal.
        $ticker = new TokenLoopTicker($this->noOpTick());

        $rows    = [];
        $subject = $this->managerWith($transfer, $ticker, $rows);

        // Question 1: the pre-read check in getAccessToken(). Question 2: the
        // pre-send check in dispatchTokenRequest(). Question 3: the loop's
        // first pass. Three falses put the abort on the loop's second pass —
        // after the transfer was handed to the transport.
        try {
            $subject->getAccessToken($this->config(), new TokenCountdownSignal(3));
            self::fail('Expected the in-flight cancellation to throw.');
        } catch (RequestCancelledException $e) {
            self::assertSame(self::CANCELLED_IN_FLIGHT_MESSAGE, $e->getMessage());
            self::assertSame(1786579303, $e->getCode());
        }

        self::assertTrue($transfer->wasReached());
        self::assertSame(1, $transfer->cancelCalls(), 'The abort must tear the transfer down exactly once.');
        self::assertCount(1, $rows);
        [, $action, $success, $error] = $rows[0];
        self::assertSame('oauth_token_request', $action);
        self::assertFalse($success);
        self::assertSame(self::CANCELLED_IN_FLIGHT_MESSAGE, $error);
    }

    #[Test]
    public function aPreSendCancellationReadsCredentialsButEgressesNothing(): void
    {
        $this->programCredentialReads();

        $transfer = new TokenTransfer();

        $blockingClient = $this->createMock(ClientInterface::class);
        $blockingClient->expects(self::never())->method('sendRequest');
        $this->blockingClient = $blockingClient;

        $rows    = [];
        $subject = $this->managerWith($transfer, new TokenLoopTicker($this->noOpTick()), $rows);

        // Question 1 (pre-read): false. Question 2 (pre-send): true.
        try {
            $subject->getAccessToken($this->config(), new TokenCountdownSignal(1));
            self::fail('Expected the pre-send cancellation to throw.');
        } catch (RequestCancelledException $e) {
            self::assertSame(self::CANCELLED_BEFORE_SEND_MESSAGE, $e->getMessage());
            self::assertSame(1786579302, $e->getCode());
        }

        self::assertFalse($transfer->wasReached(), 'Nothing may reach the transport.');
        self::assertCount(1, $rows, 'The credentials were read, so the round trip leaves its row.');
        [, $action, $success, $error] = $rows[0];
        self::assertSame('oauth_token_request', $action);
        self::assertFalse($success);
        self::assertSame(self::CANCELLED_BEFORE_SEND_MESSAGE, $error);
    }

    #[Test]
    public function anAlreadyCancelledCallReadsNoSecretAndLeavesNoRow(): void
    {
        $vaultService = $this->createMock(VaultServiceInterface::class);
        $vaultService->expects(self::never())->method('retrieve');
        $this->vaultService = $vaultService;

        $transfer = new TokenTransfer();
        $rows     = [];
        $subject  = $this->managerWith($transfer, new TokenLoopTicker($this->noOpTick()), $rows);

        try {
            $subject->getAccessToken($this->config(), new TokenAlreadyCancelledSignal());
            self::fail('Expected the pre-read cancellation to throw.');
        } catch (RequestCancelledException $e) {
            self::assertSame(self::CANCELLED_BEFORE_SEND_MESSAGE, $e->getMessage());
            self::assertSame(1786579301, $e->getCode());
        }

        self::assertFalse($transfer->wasReached());
        self::assertSame([], $rows, 'No credentials in hand, no round trip, no row.');
    }

    #[Test]
    public function anExhaustedWallClockBudgetIsAFailureNotACancellation(): void
    {
        $this->programCredentialReads();

        $transfer = new TokenTransfer();
        $rows     = [];
        // Budget zero: the deadline has passed on the loop's first check.
        $subject = $this->managerWith(
            $transfer,
            new TokenLoopTicker($this->noOpTick()),
            $rows,
            wallClockBudgetSeconds: 0.0,
        );

        try {
            $subject->getAccessToken($this->config(), new TokenNeverCancelledSignal());
            self::fail('Expected the wall-clock bound to throw.');
        } catch (OAuthException $e) {
            self::assertSame(self::TICK_BUDGET_EXHAUSTED_MESSAGE, $e->getMessage());
            self::assertSame(1786579304, $e->getCode());
        }

        self::assertSame(1, $transfer->cancelCalls(), 'The bound must still tear the transfer down.');
        self::assertCount(1, $rows);
        [, $action, $success, $error] = $rows[0];
        self::assertSame('oauth_token_request', $action);
        self::assertFalse($success);
        self::assertSame(self::TICK_BUDGET_EXHAUSTED_MESSAGE, $error);
    }

    /**
     * Issue #394, token leg: without a total timeout the transport carries an
     * idle bound instead of a wall-clock budget. The zero budget below would
     * end the call on the first pass if it were applied; a head and a byte
     * every 20 ms keep it inside the 50 ms idle bound until it completes.
     */
    #[Test]
    public function withoutATotalTimeoutASlowTokenEndpointStillCompletes(): void
    {
        $this->programCredentialReads();

        $transfer = new TokenTransfer();
        $ticker   = new TokenLoopTicker(static function (int $tick) use ($transfer): void {
            usleep(20_000);
            match (true) {
                $tick === 1  => $transfer->deliverHead(200),
                $tick === 13 => $transfer->settleWith(self::tokenResponse('slow-access-token')),
                default      => $transfer->deliverBytes('x'),
            };
        });

        $rows    = [];
        $subject = $this->managerWith($transfer, $ticker, $rows, wallClockBudgetSeconds: 0.0, idleBudgetSeconds: 0.05);

        self::assertSame('slow-access-token', $subject->getAccessToken($this->config(), new TokenNeverCancelledSignal()));
        self::assertSame(0, $transfer->cancelCalls());
        self::assertCount(1, $rows);
        self::assertTrue($rows[0][2]);
    }

    #[Test]
    public function withoutATotalTimeoutASilentTokenEndpointEndsAtTheIdleBound(): void
    {
        $this->programCredentialReads();

        $transfer = new TokenTransfer();
        $ticker   = new TokenLoopTicker(static function (): void {
            usleep(20_000);
        });

        $this->assertTokenIdleAbort($transfer, $ticker);
    }

    #[Test]
    public function aRepeatedInterimHeadBuysTheTokenLegNoTime(): void
    {
        $this->programCredentialReads();

        $transfer = new TokenTransfer();
        $ticker   = new TokenLoopTicker(static function () use ($transfer): void {
            usleep(20_000);
            $transfer->deliverHead(100);
        });

        $this->assertTokenIdleAbort($transfer, $ticker);
    }

    #[Test]
    public function aCancelledRefreshNeverFallsBackToClientCredentials(): void
    {
        // Cancellation must end the whole fetch, not read as "the refresh
        // token was rejected": the fallback catch is typed OAuthException,
        // and RequestCancelledException is its sibling under VaultException.
        // One round trip, one row, no oauth_refresh_failed and no
        // oauth_fallback_client_credentials.
        $this->vaultService
            ->method('retrieve')
            ->willReturnCallback(fn (string $id): ?string => match ($id) {
                self::CLIENT_ID_SECRET     => 'my-client-id',
                self::CLIENT_SECRET_SECRET => 'my-client-secret',
                'oauth/refresh-token'      => 'old-refresh-token',
                default                    => null,
            });

        $transfer = new TokenTransfer();
        $rows     = [];
        $subject  = $this->managerWith($transfer, new TokenLoopTicker($this->noOpTick()), $rows);

        $config = OAuthConfig::refreshToken(
            tokenEndpoint: self::TOKEN_ENDPOINT,
            clientIdSecret: self::CLIENT_ID_SECRET,
            clientSecretSecret: self::CLIENT_SECRET_SECRET,
            refreshTokenSecret: 'oauth/refresh-token',
        );

        try {
            $subject->getAccessToken($config, new TokenCountdownSignal(3));
            self::fail('Expected the in-flight cancellation to throw.');
        } catch (RequestCancelledException $e) {
            self::assertSame(1786579303, $e->getCode());
        }

        self::assertSame(1, $transfer->cancelCalls());
        self::assertCount(1, $rows, 'Exactly one round trip was attempted — the fallback leg must not run.');
        self::assertSame('oauth_token_request', $rows[0][1]);
        $actions = array_column($rows, 1);
        self::assertNotContains('oauth_refresh_failed', $actions);
        self::assertNotContains('oauth_fallback_client_credentials', $actions);
    }

    #[Test]
    public function aRejectedTransferSurfacesLikeABlockingFailureWithRedaction(): void
    {
        $this->programCredentialReads();

        $transfer = new TokenTransfer();
        $ticker   = new TokenLoopTicker(static function (int $tick) use ($transfer): void {
            if ($tick >= 1) {
                $transfer->rejectWith(new RequestException(
                    'cURL error 7 while sending client_secret=super-secret-value',
                    $transfer->request() ?? new Request('POST', self::TOKEN_ENDPOINT),
                ));
            }
        });

        $rows    = [];
        $subject = $this->managerWith($transfer, $ticker, $rows);

        try {
            $subject->getAccessToken($this->config(), new TokenNeverCancelledSignal());
            self::fail('Expected the rejected transfer to throw.');
        } catch (OAuthException $e) {
            self::assertStringContainsString('[REDACTED]', $e->getMessage());
            self::assertStringNotContainsString('super-secret-value', $e->getMessage());
        }

        self::assertCount(1, $rows);
        [, $action, $success, $error] = $rows[0];
        self::assertSame('oauth_token_request', $action);
        self::assertFalse($success);
        self::assertIsString($error);
        self::assertStringContainsString('[REDACTED]', $error);
        self::assertStringNotContainsString('super-secret-value', $error);
    }

    // =========================================================================
    // Harness
    // =========================================================================

    private function config(): OAuthConfig
    {
        return OAuthConfig::clientCredentials(
            tokenEndpoint: self::TOKEN_ENDPOINT,
            clientIdSecret: self::CLIENT_ID_SECRET,
            clientSecretSecret: self::CLIENT_SECRET_SECRET,
        );
    }

    private function programCredentialReads(): void
    {
        $this->vaultService
            ->method('retrieve')
            ->willReturnCallback(fn (string $id): ?string => match ($id) {
                self::CLIENT_ID_SECRET     => 'my-client-id',
                self::CLIENT_SECRET_SECRET => 'my-client-secret',
                default                    => null,
            });
    }

    /**
     * The token fetch must end at the idle bound with its own literal, audited
     * as a failed round trip, and not at the zero budget or the ticker ceiling.
     */
    private function assertTokenIdleAbort(TokenTransfer $transfer, TokenLoopTicker $ticker): void
    {
        $rows    = [];
        $subject = $this->managerWith($transfer, $ticker, $rows, wallClockBudgetSeconds: 0.0, idleBudgetSeconds: 0.05);

        try {
            $subject->getAccessToken($this->config(), new TokenNeverCancelledSignal());
            self::fail('Expected the idle bound to throw.');
        } catch (OAuthException $e) {
            self::assertSame(self::IDLE_EXHAUSTED_MESSAGE, $e->getMessage());
            self::assertSame(1786579307, $e->getCode());
        }

        self::assertGreaterThan(0, $ticker->ticks());
        self::assertLessThan(20, $ticker->ticks(), 'The bound fired within a few 20 ms steps of a 50 ms window.');
        self::assertSame(1, $transfer->cancelCalls(), 'The bound must tear the transfer down.');
        self::assertCount(1, $rows);
        [, $action, $success, $error] = $rows[0];
        self::assertSame('oauth_token_request', $action);
        self::assertFalse($success);
        self::assertSame(self::IDLE_EXHAUSTED_MESSAGE, $error);
    }

    /**
     * A tick callback with no action, for tests where the signal, the
     * deadline or the transfer stub ends the loop.
     *
     * @return Closure(): void
     */
    private function noOpTick(): Closure
    {
        return static function (): void {
            // No action per tick: the loop must end for another reason.
        };
    }

    /**
     * A manager whose injected cancellable transport bottoms out in
     * `$transfer` and whose audit rows are captured into `$rows` as
     * `[identifier, action, success, error]`.
     *
     * @param list<array{0: string, 1: string, 2: bool, 3: ?string}> $rows
     *
     * @param-out list<array{0: string, 1: string, 2: bool, 3: ?string}> $rows
     */
    private function managerWith(
        TokenTransfer $transfer,
        TokenLoopTicker $ticker,
        array &$rows,
        float $wallClockBudgetSeconds = 45.0,
        bool $clientFollowsRedirects = false,
        ?float $idleBudgetSeconds = null,
    ): OAuthTokenManager {
        $rows            = [];
        $auditLogService = self::createStub(AuditLogServiceInterface::class);
        $auditLogService
            ->method('log')
            ->willReturnCallback(
                static function (
                    string $identifier,
                    string $action,
                    bool $success,
                    ?string $error = null,
                    ?string $reason = null,
                    ?string $hashBefore = null,
                    ?string $hashAfter = null,
                    ?AuditContextInterface $context = null,
                ) use (&$rows): void {
                    $rows[] = [$identifier, $action, $success, $error];
                },
            );

        $clientConfig = ['handler' => HandlerStack::create($transfer->handler())];
        if ($clientFollowsRedirects) {
            // What SecureHttpClientFactory builds on an install whose
            // TYPO3_CONF_VARS[HTTP][allow_redirects] turns redirects on.
            $clientConfig['allow_redirects'] = true;
        }

        $transport = new CancellableTransport(
            new Client($clientConfig),
            $ticker,
            $wallClockBudgetSeconds,
            $idleBudgetSeconds,
        );

        return new OAuthTokenManager(
            $this->vaultService,
            $this->blockingClient,
            new SecureHttpClientFactory(new AlwaysPublicDnsResolver()),
            null,
            null,
            null,
            $auditLogService,
            $transport,
        );
    }

    private static function tokenResponse(string $accessToken): Response
    {
        return new Response(200, ['Content-Type' => 'application/json'], json_encode([
            'access_token' => $accessToken,
            'token_type'   => 'Bearer',
            'expires_in'   => 3600,
        ], JSON_THROW_ON_ERROR));
    }
}

/**
 * The bottom handler of the token transport under test — the token-leg
 * sibling of `StubbedTransfer` in `VaultHttpClientCancellableTest`. Returns a
 * promise that never settles on its own; the ticker settles it, or the loop
 * cancels it.
 */
final class TokenTransfer
{
    private ?RequestInterface $request = null;

    private ?Promise $promise = null;

    private int $transferCount = 0;

    private int $cancelCalls = 0;

    private int $waitCalls = 0;

    /** @var array<int|string, mixed> */
    private array $options = [];

    /**
     * @return Closure(RequestInterface, array<int|string, mixed>): PromiseInterface
     */
    public function handler(): Closure
    {
        return function (RequestInterface $request, array $options): PromiseInterface {
            $this->request = $request;
            $this->options = $options;
            ++$this->transferCount;

            $promise = new Promise(
                function (): void {
                    ++$this->waitCalls;
                },
                function (): void {
                    ++$this->cancelCalls;
                },
            );
            $this->promise = $promise;

            return $promise;
        };
    }

    public function settleWith(Response $response): void
    {
        $this->promise?->resolve($response);
        PromiseUtils::queue()->run();
    }

    public function rejectWith(mixed $reason): void
    {
        $this->promise?->reject($reason);
        PromiseUtils::queue()->run();
    }

    /**
     * Hand a response head to the `on_headers` option, as the curl handler
     * does for every head it parses, interim ones included.
     */
    public function deliverHead(int $status): void
    {
        $onHeaders = $this->options['on_headers'] ?? null;
        $sink      = $this->options['sink'] ?? null;
        assert(is_callable($onHeaders) && $sink instanceof StreamInterface);

        $onHeaders(new Response($status, [], $sink));
    }

    /**
     * Write body bytes into the `sink` option, as curl's write callback does.
     */
    public function deliverBytes(string $bytes): void
    {
        $sink = $this->options['sink'] ?? null;
        assert($sink instanceof StreamInterface);

        if ($sink->write($bytes) !== strlen($bytes)) {
            throw new RuntimeException('The sink must accept every byte, or curl aborts the transfer.', 1790500103);
        }
    }

    public function request(): ?RequestInterface
    {
        return $this->request;
    }

    /**
     * The request options as they arrived at the bottom of the handler stack,
     * i.e. after every middleware (redirect, http_errors) has seen them.
     *
     * @return array<int|string, mixed>
     */
    public function options(): array
    {
        return $this->options;
    }

    public function wasReached(): bool
    {
        return $this->transferCount > 0;
    }

    public function cancelCalls(): int
    {
        return $this->cancelCalls;
    }

    public function waitCalls(): int
    {
        return $this->waitCalls;
    }
}

/**
 * Drives the token-leg loop from a closure instead of a curl multi handle.
 */
final class TokenLoopTicker implements TransportTickerInterface
{
    private int $ticks = 0;

    /**
     * @param Closure(int): void $onTick Receives the 1-based tick number
     */
    public function __construct(private readonly Closure $onTick) {}

    public function tick(): void
    {
        ++$this->ticks;

        // A loop that lost its bound would otherwise spin until the runner's
        // timeout; fail it as a test instead.
        if ($this->ticks > 250) {
            throw new RuntimeException('The token transport was ticked without end; nothing bounded the loop.', 1790500104);
        }

        ($this->onTick)($this->ticks);
    }

    public function ticks(): int
    {
        return $this->ticks;
    }
}

/**
 * False for the first `$falseAnswers` questions, true from then on.
 */
final class TokenCountdownSignal implements CancellationSignalInterface
{
    private int $asked = 0;

    public function __construct(private readonly int $falseAnswers) {}

    public function isCancelled(): bool
    {
        ++$this->asked;

        return $this->asked > $this->falseAnswers;
    }
}

final class TokenNeverCancelledSignal implements CancellationSignalInterface
{
    public function isCancelled(): bool
    {
        return false;
    }
}

final class TokenAlreadyCancelledSignal implements CancellationSignalInterface
{
    public function isCancelled(): bool
    {
        return true;
    }
}
