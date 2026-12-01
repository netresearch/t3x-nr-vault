<?php

/*
 * Copyright (c) 2025-2026 Netresearch DTT GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Http\OAuth;

use ArgumentCountError;
use GuzzleHttp\Psr7\Response;
use Netresearch\NrVault\Audit\AuditContextInterface;
use Netresearch\NrVault\Audit\AuditLogServiceInterface;
use Netresearch\NrVault\Audit\HttpCallContext;
use Netresearch\NrVault\Exception\OAuthException;
use Netresearch\NrVault\Exception\SecretNotFoundException;
use Netresearch\NrVault\Http\OAuth\OAuthConfig;
use Netresearch\NrVault\Http\OAuth\OAuthToken;
use Netresearch\NrVault\Http\OAuth\OAuthTokenManager;
use Netresearch\NrVault\Http\SecureHttpClientFactory;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Tests\Unit\Fixtures\AlwaysPublicDnsResolver;
use Netresearch\NrVault\Tests\Unit\TestCase;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\MockObject\MockObject;
use Psr\Http\Client\ClientExceptionInterface;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestFactoryInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\StreamFactoryInterface;
use Psr\Http\Message\StreamInterface;
use Psr\Log\LoggerInterface;
use ReflectionClass;
use ReflectionProperty;
use RuntimeException;

#[CoversClass(OAuthTokenManager::class)]
#[AllowMockObjectsWithoutExpectations]
final class OAuthTokenManagerTest extends TestCase
{
    private const TOKEN_ENDPOINT = 'https://auth.example.com/token';

    private const CLIENT_ID_SECRET = 'oauth/client-id';

    private const CLIENT_SECRET_SECRET = 'oauth/client-secret';

    private const REFRESH_TOKEN_SECRET = 'oauth/refresh-token';

    private const AUDIENCE = 'https://api.example.com';

    private const JSON_CONTENT_TYPE = 'application/json';

    private OAuthTokenManager $subject;

    private VaultServiceInterface&MockObject $vaultService;

    private ClientInterface&MockObject $httpClient;

    private RequestFactoryInterface&MockObject $requestFactory;

    private StreamFactoryInterface&MockObject $streamFactory;

    private LoggerInterface&MockObject $logger;

    protected function setUp(): void
    {
        parent::setUp();

        $this->vaultService   = $this->createMock(VaultServiceInterface::class);
        $this->httpClient     = $this->createMock(ClientInterface::class);
        $this->requestFactory = $this->createMock(RequestFactoryInterface::class);
        $this->streamFactory  = $this->createMock(StreamFactoryInterface::class);
        $this->logger         = $this->createMock(LoggerInterface::class);

        // Configure request factory to return a mock request
        $this->setupRequestFactory();

        $this->subject = new OAuthTokenManager(
            $this->vaultService,
            $this->httpClient,
            new SecureHttpClientFactory(new AlwaysPublicDnsResolver()),
            $this->logger,
            $this->requestFactory,
            $this->streamFactory,
        );
    }

    #[Test]
    public function getAccessTokenFetchesNewToken(): void
    {
        $config = OAuthConfig::clientCredentials(
            tokenEndpoint: self::TOKEN_ENDPOINT,
            clientIdSecret: self::CLIENT_ID_SECRET,
            clientSecretSecret: self::CLIENT_SECRET_SECRET,
        );

        $this->vaultService
            ->method('retrieve')
            ->willReturnCallback(fn (string $id): ?string => match ($id) {
                self::CLIENT_ID_SECRET     => 'my-client-id',
                self::CLIENT_SECRET_SECRET => 'my-client-secret',
                default                    => null,
            });

        $response = $this->createSuccessfulTokenResponse([
            'access_token' => 'new-access-token',
            'token_type'   => 'Bearer',
            'expires_in'   => 3600,
        ]);

        $this->httpClient
            ->expects(self::once())
            ->method('sendRequest')
            ->willReturn($response);

        $token = $this->subject->getAccessToken($config);

        self::assertSame('new-access-token', $token);
    }

    #[Test]
    public function getAccessTokenReturnsCachedToken(): void
    {
        $config = OAuthConfig::clientCredentials(
            tokenEndpoint: self::TOKEN_ENDPOINT,
            clientIdSecret: self::CLIENT_ID_SECRET,
            clientSecretSecret: self::CLIENT_SECRET_SECRET,
        );

        $this->vaultService
            ->method('retrieve')
            ->willReturnCallback(fn (string $id): ?string => match ($id) {
                self::CLIENT_ID_SECRET     => 'my-client-id',
                self::CLIENT_SECRET_SECRET => 'my-client-secret',
                default                    => null,
            });

        $response = $this->createSuccessfulTokenResponse([
            'access_token' => 'cached-token',
            'token_type'   => 'Bearer',
            'expires_in'   => 3600,
        ]);

        $this->httpClient
            ->expects(self::once())
            ->method('sendRequest')
            ->willReturn($response);

        // First call fetches token
        $token1 = $this->subject->getAccessToken($config);
        // Second call returns cached token (no HTTP request)
        $token2 = $this->subject->getAccessToken($config);

        self::assertSame('cached-token', $token1);
        self::assertSame('cached-token', $token2);
    }

    /**
     * Regression for PR #145/#148: the cache key MUST include
     * `clientSecretSecret`. Two configs identical except for their
     * client-secret vault handle must fetch separate tokens — otherwise
     * a credential rotation that points the config at a new vault entry
     * would silently keep serving the pre-rotation token.
     */
    #[Test]
    public function cacheKeyFragmentsOnClientSecretSecret(): void
    {
        $configA = OAuthConfig::clientCredentials(
            tokenEndpoint: self::TOKEN_ENDPOINT,
            clientIdSecret: self::CLIENT_ID_SECRET,
            clientSecretSecret: 'oauth/client-secret-v1',
        );
        $configB = OAuthConfig::clientCredentials(
            tokenEndpoint: self::TOKEN_ENDPOINT,
            clientIdSecret: self::CLIENT_ID_SECRET,
            clientSecretSecret: 'oauth/client-secret-v2',
        );

        $this->vaultService
            ->method('retrieve')
            ->willReturnCallback(fn (string $id): ?string => match ($id) {
                self::CLIENT_ID_SECRET   => 'same-client-id',
                'oauth/client-secret-v1' => 'old-secret',
                'oauth/client-secret-v2' => 'rotated-secret',
                default                  => null,
            });

        $this->httpClient
            ->expects(self::exactly(2))
            ->method('sendRequest')
            ->willReturnOnConsecutiveCalls(
                $this->createSuccessfulTokenResponse([
                    'access_token' => 'token-from-v1',
                    'token_type'   => 'Bearer',
                    'expires_in'   => 3600,
                ]),
                $this->createSuccessfulTokenResponse([
                    'access_token' => 'token-from-v2',
                    'token_type'   => 'Bearer',
                    'expires_in'   => 3600,
                ]),
            );

        $tokenA = $this->subject->getAccessToken($configA);
        $tokenB = $this->subject->getAccessToken($configB);

        self::assertSame('token-from-v1', $tokenA);
        self::assertSame(
            'token-from-v2',
            $tokenB,
            "configB must NOT reuse configA's cached token — cache key collision means a "
            . 'credential rotation never takes effect at runtime',
        );
    }

    /**
     * Cross-audience token confusion guard: two configs identical except for
     * `additionalParams` (e.g. a different `audience`/`resource`) MUST produce
     * distinct cache keys. Otherwise a token minted for audience A would be
     * served from cache to a request that asked for audience B.
     */
    #[Test]
    public function cacheKeyFragmentsOnAdditionalParams(): void
    {
        $configA = new OAuthConfig(
            tokenEndpoint: self::TOKEN_ENDPOINT,
            clientIdSecret: self::CLIENT_ID_SECRET,
            clientSecretSecret: self::CLIENT_SECRET_SECRET,
            additionalParams: ['audience' => 'https://api-a.example.com'],
        );
        $configB = new OAuthConfig(
            tokenEndpoint: self::TOKEN_ENDPOINT,
            clientIdSecret: self::CLIENT_ID_SECRET,
            clientSecretSecret: self::CLIENT_SECRET_SECRET,
            additionalParams: ['audience' => 'https://api-b.example.com'],
        );

        self::assertNotSame(
            $this->cacheKeyFor($configA),
            $this->cacheKeyFor($configB),
            'Configs differing only in additionalParams (audience) must not share a cache slot',
        );
    }

    /**
     * Deterministic-key guard: the cache key must NOT depend on the array order
     * of `additionalParams` — `ksort` normalises it. Two configs with the same
     * params in different order are the same identity and must share a slot.
     */
    #[Test]
    public function cacheKeyIsStableAcrossAdditionalParamsOrder(): void
    {
        $configA = new OAuthConfig(
            tokenEndpoint: self::TOKEN_ENDPOINT,
            clientIdSecret: self::CLIENT_ID_SECRET,
            clientSecretSecret: self::CLIENT_SECRET_SECRET,
            additionalParams: ['audience' => self::AUDIENCE, 'resource' => 'r1'],
        );
        $configB = new OAuthConfig(
            tokenEndpoint: self::TOKEN_ENDPOINT,
            clientIdSecret: self::CLIENT_ID_SECRET,
            clientSecretSecret: self::CLIENT_SECRET_SECRET,
            additionalParams: ['resource' => 'r1', 'audience' => self::AUDIENCE],
        );

        self::assertSame(
            $this->cacheKeyFor($configA),
            $this->cacheKeyFor($configB),
            'additionalParams order must not change the cache key (ksort normalises it)',
        );
    }

    #[Test]
    public function getAccessTokenRefreshesExpiredToken(): void
    {
        $config = OAuthConfig::clientCredentials(
            tokenEndpoint: self::TOKEN_ENDPOINT,
            clientIdSecret: self::CLIENT_ID_SECRET,
            clientSecretSecret: self::CLIENT_SECRET_SECRET,
        );
        $config = new OAuthConfig(
            tokenEndpoint: $config->tokenEndpoint,
            clientIdSecret: $config->clientIdSecret,
            clientSecretSecret: $config->clientSecretSecret,
            tokenExpiryBuffer: 120, // 2 minute buffer
        );

        $this->vaultService
            ->method('retrieve')
            ->willReturnCallback(fn (string $id): ?string => match ($id) {
                self::CLIENT_ID_SECRET     => 'my-client-id',
                self::CLIENT_SECRET_SECRET => 'my-client-secret',
                default                    => null,
            });

        // First response: token expires in 60 seconds (within 120 second buffer)
        $response1 = $this->createSuccessfulTokenResponse([
            'access_token' => 'expiring-token',
            'token_type'   => 'Bearer',
            'expires_in'   => 60,
        ]);

        // Second response: new token
        $response2 = $this->createSuccessfulTokenResponse([
            'access_token' => 'refreshed-token',
            'token_type'   => 'Bearer',
            'expires_in'   => 3600,
        ]);

        $this->httpClient
            ->expects(self::exactly(2))
            ->method('sendRequest')
            ->willReturnOnConsecutiveCalls($response1, $response2);

        // First call: gets expiring token
        $token1 = $this->subject->getAccessToken($config);
        // Second call: token within buffer, fetches new one
        $token2 = $this->subject->getAccessToken($config);

        self::assertSame('expiring-token', $token1);
        self::assertSame('refreshed-token', $token2);
    }

    #[Test]
    public function getAccessTokenThrowsForMissingClientId(): void
    {
        $config = OAuthConfig::clientCredentials(
            tokenEndpoint: self::TOKEN_ENDPOINT,
            clientIdSecret: self::CLIENT_ID_SECRET,
            clientSecretSecret: self::CLIENT_SECRET_SECRET,
        );

        $this->vaultService
            ->expects(self::atLeastOnce())
            ->method('retrieve')
            ->with(self::CLIENT_ID_SECRET)
            ->willReturn(null);

        $this->expectException(SecretNotFoundException::class);

        $this->subject->getAccessToken($config);
    }

    #[Test]
    public function getAccessTokenThrowsForMissingClientSecret(): void
    {
        $config = OAuthConfig::clientCredentials(
            tokenEndpoint: self::TOKEN_ENDPOINT,
            clientIdSecret: self::CLIENT_ID_SECRET,
            clientSecretSecret: self::CLIENT_SECRET_SECRET,
        );

        $this->vaultService
            ->method('retrieve')
            ->willReturnCallback(fn (string $id): ?string => match ($id) {
                self::CLIENT_ID_SECRET => 'my-client-id',
                default                => null,
            });

        $this->expectException(SecretNotFoundException::class);

        $this->subject->getAccessToken($config);
    }

    #[Test]
    public function getAccessTokenThrowsForFailedRequest(): void
    {
        $config = OAuthConfig::clientCredentials(
            tokenEndpoint: self::TOKEN_ENDPOINT,
            clientIdSecret: self::CLIENT_ID_SECRET,
            clientSecretSecret: self::CLIENT_SECRET_SECRET,
        );

        $this->vaultService
            ->method('retrieve')
            ->willReturnCallback(fn (string $id): ?string => match ($id) {
                self::CLIENT_ID_SECRET     => 'my-client-id',
                self::CLIENT_SECRET_SECRET => 'my-client-secret',
                default                    => null,
            });

        $response = $this->createMock(ResponseInterface::class);
        $response->method('getStatusCode')->willReturn(401);

        $this->httpClient
            ->method('sendRequest')
            ->willReturn($response);

        $this->expectException(OAuthException::class);
        $this->expectExceptionMessageToContain('OAuth token request failed with status 401');

        $this->subject->getAccessToken($config);
    }

    #[Test]
    public function getAccessTokenThrowsForMissingAccessToken(): void
    {
        $config = OAuthConfig::clientCredentials(
            tokenEndpoint: self::TOKEN_ENDPOINT,
            clientIdSecret: self::CLIENT_ID_SECRET,
            clientSecretSecret: self::CLIENT_SECRET_SECRET,
        );

        $this->vaultService
            ->method('retrieve')
            ->willReturnCallback(fn (string $id): ?string => match ($id) {
                self::CLIENT_ID_SECRET     => 'my-client-id',
                self::CLIENT_SECRET_SECRET => 'my-client-secret',
                default                    => null,
            });

        $response = $this->createSuccessfulTokenResponse([
            'token_type' => 'Bearer',
            // Missing access_token
        ]);

        $this->httpClient
            ->method('sendRequest')
            ->willReturn($response);

        $this->expectException(OAuthException::class);
        $this->expectExceptionMessageToContain('OAuth response missing access_token');

        $this->subject->getAccessToken($config);
    }

    #[Test]
    public function getAccessTokenHandlesHttpException(): void
    {
        $config = OAuthConfig::clientCredentials(
            tokenEndpoint: self::TOKEN_ENDPOINT,
            clientIdSecret: self::CLIENT_ID_SECRET,
            clientSecretSecret: self::CLIENT_SECRET_SECRET,
        );

        $this->vaultService
            ->method('retrieve')
            ->willReturnCallback(fn (string $id): ?string => match ($id) {
                self::CLIENT_ID_SECRET     => 'my-client-id',
                self::CLIENT_SECRET_SECRET => 'my-client-secret',
                default                    => null,
            });

        $exception = new class ('Connection timeout') extends RuntimeException implements ClientExceptionInterface {};

        $this->httpClient
            ->method('sendRequest')
            ->willThrowException($exception);

        $this->expectException(OAuthException::class);
        $this->expectExceptionMessageToContain('OAuth token request failed: Connection timeout');

        $this->subject->getAccessToken($config);
    }

    /**
     * Regression for PR #148 (Gemini HIGH): when the token request raises a
     * `ClientExceptionInterface`, we must NOT attach the original exception as
     * `previous`. Guzzle exceptions for token requests routinely embed the
     * request/response body in their message — which carries the very
     * credentials `redactCredentials()` just stripped from the outer message.
     * Chaining the unredacted previous gives any
     * `getPrevious()->getMessage()`-walking error handler a free pass to the
     * secret. Keep the diagnostic value by including the previous class name
     * in the outer message instead.
     */
    #[Test]
    public function getAccessTokenDropsUnredactedPreviousOnClientException(): void
    {
        $config = OAuthConfig::clientCredentials(
            tokenEndpoint: self::TOKEN_ENDPOINT,
            clientIdSecret: self::CLIENT_ID_SECRET,
            clientSecretSecret: self::CLIENT_SECRET_SECRET,
        );

        $this->vaultService
            ->method('retrieve')
            ->willReturnCallback(fn (string $id): ?string => match ($id) {
                self::CLIENT_ID_SECRET     => 'my-client-id',
                self::CLIENT_SECRET_SECRET => 'my-client-secret',
                default                    => null,
            });

        // Guzzle-like exception whose message would leak a credential if a
        // logger walked the chain.
        $exception = new class ('client_secret=topSecr3t was rejected') extends RuntimeException implements ClientExceptionInterface {};

        $this->httpClient
            ->method('sendRequest')
            ->willThrowException($exception);

        try {
            $this->subject->getAccessToken($config);
            self::fail('Expected OAuthException');
        } catch (OAuthException $oauthException) {
            self::assertNull(
                $oauthException->getPrevious(),
                'OAuthException must not chain the original exception — its message '
                . 'carries credentials that redactCredentials() already scrubbed from '
                . 'the outer message',
            );
            self::assertStringContainsString(
                'client_secret=[REDACTED]',
                $oauthException->getMessage(),
                'Outer message must carry the redacted form so operators still see what failed',
            );
            self::assertStringNotContainsString(
                'topSecr3t',
                $oauthException->getMessage(),
                'Outer message must NOT carry the raw credential',
            );
            self::assertStringContainsString(
                '(caused by ',
                $oauthException->getMessage(),
                'Outer message must include the previous-class hint for diagnostics',
            );
        }
    }

    #[Test]
    public function getAccessTokenIncludesScopes(): void
    {
        $config = OAuthConfig::clientCredentials(
            tokenEndpoint: self::TOKEN_ENDPOINT,
            clientIdSecret: self::CLIENT_ID_SECRET,
            clientSecretSecret: self::CLIENT_SECRET_SECRET,
            scopes: ['read', 'write'],
        );
        $this->programCredentialReads();
        $this->subject = $this->managerUsingRealFactories();
        $sent          = null;
        $this->httpClient
            ->expects(self::once())
            ->method('sendRequest')
            ->willReturnCallback(
                static function (
                    RequestInterface $request,
                ) use (&$sent): ResponseInterface {
                    $sent = $request;

                    return new Response(
                        200,
                        ['Content-Type' => self::JSON_CONTENT_TYPE],
                        '{"access_token":"token-with-scope","expires_in":3600}',
                    );
                },
            );
        $actual = $this->subject->getAccessToken($config);
        self::assertSame('token-with-scope', $actual);
        self::assertInstanceOf(RequestInterface::class, $sent);
        $this->assertTokenRequestForm(
            $sent,
            [
                'grant_type'    => 'client_credentials',
                'client_id'     => 'my-client-id',
                'client_secret' => 'my-client-secret',
                'scope'         => 'read write',
            ],
        );
    }

    #[Test]
    public function clearCacheClearsSpecificConfig(): void
    {
        $first = OAuthConfig::clientCredentials(
            'https://auth1.example.com/token',
            'oauth1/client-id',
            'oauth1/client-secret',
        );
        $second = OAuthConfig::clientCredentials(
            'https://auth2.example.com/token',
            'oauth2/client-id',
            'oauth2/client-secret',
        );
        $this->vaultService
            ->method('retrieve')
            ->willReturnCallback(
                static fn (string $id): ?string => match ($id) {
                    'oauth1/client-id'     => 'client-1',
                    'oauth1/client-secret' => 'secret-1',
                    'oauth2/client-id'     => 'client-2',
                    'oauth2/client-secret' => 'secret-2',
                    default                => null,
                },
            );
        $calls = 0;
        $this->httpClient
            ->method('sendRequest')
            ->willReturnCallback(
                static function () use (&$calls): ResponseInterface {
                    ++$calls;

                    return new Response(
                        200,
                        ['Content-Type' => self::JSON_CONTENT_TYPE],
                        '{"access_token":"token-' . $calls . '","expires_in":3600}',
                    );
                },
            );
        $initialFirst  = $this->subject->getAccessToken($first);
        $initialSecond = $this->subject->getAccessToken($second);
        $this->subject->clearCache($first);
        $newFirst          = $this->subject->getAccessToken($first);
        $stillCachedSecond = $this->subject->getAccessToken($second);
        self::assertSame('token-1', $initialFirst);
        self::assertSame('token-2', $initialSecond);
        self::assertSame('token-3', $newFirst);
        self::assertSame('token-2', $stillCachedSecond);
        self::assertSame(
            3,
            $calls,
            'Clearing one configuration must preserve the other cached answer.',
        );
    }

    #[Test]
    public function clearCacheClearsAllConfigs(): void
    {
        $config = OAuthConfig::clientCredentials(
            tokenEndpoint: self::TOKEN_ENDPOINT,
            clientIdSecret: self::CLIENT_ID_SECRET,
            clientSecretSecret: self::CLIENT_SECRET_SECRET,
        );

        $this->vaultService
            ->method('retrieve')
            ->willReturnCallback(fn (string $id): ?string => match ($id) {
                self::CLIENT_ID_SECRET     => 'my-client-id',
                self::CLIENT_SECRET_SECRET => 'my-client-secret',
                default                    => null,
            });

        $this->httpClient
            ->expects(self::exactly(2))
            ->method('sendRequest')
            ->willReturn($this->createSuccessfulTokenResponse([
                'access_token' => 'token',
                'token_type'   => 'Bearer',
                'expires_in'   => 3600,
            ]));

        // First call: fetch
        $this->subject->getAccessToken($config);

        // Clear all
        $this->subject->clearCache();

        // Second call: fetch again (not from cache)
        $this->subject->getAccessToken($config);
    }

    #[Test]
    public function getAccessTokenThrowsForInvalidJsonResponse(): void
    {
        $config = OAuthConfig::clientCredentials(
            tokenEndpoint: self::TOKEN_ENDPOINT,
            clientIdSecret: self::CLIENT_ID_SECRET,
            clientSecretSecret: self::CLIENT_SECRET_SECRET,
        );

        $this->vaultService
            ->method('retrieve')
            ->willReturnCallback(fn (string $id): ?string => match ($id) {
                self::CLIENT_ID_SECRET     => 'my-client-id',
                self::CLIENT_SECRET_SECRET => 'my-client-secret',
                default                    => null,
            });

        // Create response with invalid JSON
        $stream = $this->createMock(StreamInterface::class);
        $stream->method('__toString')->willReturn('not valid json {');

        $response = $this->createMock(ResponseInterface::class);
        $response->method('getStatusCode')->willReturn(200);
        $response->method('getBody')->willReturn($stream);

        $this->httpClient
            ->method('sendRequest')
            ->willReturn($response);

        $this->expectException(OAuthException::class);
        $this->expectExceptionMessageToContain('Invalid JSON response from OAuth server');

        $this->subject->getAccessToken($config);
    }

    #[Test]
    public function getAccessTokenUsesRefreshTokenGrant(): void
    {
        $config = OAuthConfig::refreshToken(
            tokenEndpoint: self::TOKEN_ENDPOINT,
            clientIdSecret: self::CLIENT_ID_SECRET,
            clientSecretSecret: self::CLIENT_SECRET_SECRET,
            refreshTokenSecret: self::REFRESH_TOKEN_SECRET,
        );
        $this->vaultService
            ->method('retrieve')
            ->willReturnCallback(
                static fn (string $id): ?string => match ($id) {
                    self::CLIENT_ID_SECRET     => 'my-client-id',
                    self::CLIENT_SECRET_SECRET => 'my-client-secret',
                    self::REFRESH_TOKEN_SECRET => 'my-refresh-token',
                    default                    => null,
                },
            );
        $this->subject = $this->managerUsingRealFactories();
        $sent          = null;
        $this->httpClient
            ->expects(self::once())
            ->method('sendRequest')
            ->willReturnCallback(
                static function (
                    RequestInterface $request,
                ) use (&$sent): ResponseInterface {
                    $sent = $request;

                    return new Response(
                        200,
                        ['Content-Type' => self::JSON_CONTENT_TYPE],
                        '{"access_token":"refreshed-access-token","expires_in":3600}',
                    );
                },
            );
        $actual = $this->subject->getAccessToken($config);
        self::assertSame('refreshed-access-token', $actual);
        self::assertInstanceOf(RequestInterface::class, $sent);
        $this->assertTokenRequestForm(
            $sent,
            [
                'grant_type'    => 'refresh_token',
                'client_id'     => 'my-client-id',
                'client_secret' => 'my-client-secret',
                'refresh_token' => 'my-refresh-token',
            ],
        );
    }

    #[Test]
    public function getAccessTokenThrowsForMissingRefreshToken(): void
    {
        $config = new OAuthConfig(
            tokenEndpoint: self::TOKEN_ENDPOINT,
            clientIdSecret: self::CLIENT_ID_SECRET,
            clientSecretSecret: self::CLIENT_SECRET_SECRET,
            grantType: 'refresh_token',
            refreshTokenSecret: self::REFRESH_TOKEN_SECRET,
        );

        $this->vaultService
            ->method('retrieve')
            ->willReturnCallback(fn (string $id): ?string => match ($id) {
                self::CLIENT_ID_SECRET     => 'my-client-id',
                self::CLIENT_SECRET_SECRET => 'my-client-secret',
                // refresh token returns null
                default => null,
            });

        $this->expectException(SecretNotFoundException::class);

        $this->subject->getAccessToken($config);
    }

    #[Test]
    public function getAccessTokenStoresNewRefreshToken(): void
    {
        $config = new OAuthConfig(
            tokenEndpoint: self::TOKEN_ENDPOINT,
            clientIdSecret: self::CLIENT_ID_SECRET,
            clientSecretSecret: self::CLIENT_SECRET_SECRET,
            refreshTokenSecret: self::REFRESH_TOKEN_SECRET,
        );

        $this->vaultService
            ->method('retrieve')
            ->willReturnCallback(fn (string $id): ?string => match ($id) {
                self::CLIENT_ID_SECRET     => 'my-client-id',
                self::CLIENT_SECRET_SECRET => 'my-client-secret',
                default                    => null,
            });

        // Expect store to be called with new refresh token
        $this->vaultService
            ->expects(self::once())
            ->method('store')
            ->with(
                self::REFRESH_TOKEN_SECRET,
                'new-refresh-token',
                self::callback(fn (array $meta): bool => $meta['source'] === 'oauth_refresh'),
            );

        $response = $this->createSuccessfulTokenResponse([
            'access_token'  => 'new-access-token',
            'token_type'    => 'Bearer',
            'expires_in'    => 3600,
            'refresh_token' => 'new-refresh-token',
        ]);

        $this->httpClient
            ->method('sendRequest')
            ->willReturn($response);

        $token = $this->subject->getAccessToken($config);

        self::assertSame('new-access-token', $token);
    }

    #[Test]
    public function getAccessTokenUsesDefaultExpiresIn(): void
    {
        $config = OAuthConfig::clientCredentials(
            self::TOKEN_ENDPOINT,
            self::CLIENT_ID_SECRET,
            self::CLIENT_SECRET_SECRET,
        );
        $this->programCredentialReads();
        $calls = 0;
        $this->httpClient
            ->method('sendRequest')
            ->willReturnCallback(
                static function () use (&$calls): ResponseInterface {
                    ++$calls;

                    return new Response(
                        200,
                        ['Content-Type' => self::JSON_CONTENT_TYPE],
                        '{"access_token":"token-without-expiry","token_type":"Bearer"}',
                    );
                },
            );
        $before = time();
        $first  = $this->subject->getAccessToken($config);
        $after  = time();
        $cached = $this->cachedTokenFor($config);
        $second = $this->subject->getAccessToken($config);
        self::assertSame('token-without-expiry', $first);
        self::assertSame('token-without-expiry', $second);
        self::assertSame(
            1,
            $calls,
            'The default lifetime must keep the returned token cached.',
        );
        self::assertGreaterThanOrEqual(
            $before + 3600,
            $cached->expiresAt->getTimestamp(),
        );
        self::assertLessThanOrEqual(
            $after + 3600,
            $cached->expiresAt->getTimestamp(),
        );
    }

    #[Test]
    public function getAccessTokenUsesDefaultTokenType(): void
    {
        $config = OAuthConfig::clientCredentials(
            self::TOKEN_ENDPOINT,
            self::CLIENT_ID_SECRET,
            self::CLIENT_SECRET_SECRET,
        );
        $this->programCredentialReads();
        $this->httpClient
            ->expects(self::once())
            ->method('sendRequest')
            ->willReturn(
                new Response(
                    200,
                    ['Content-Type' => self::JSON_CONTENT_TYPE],
                    '{"access_token":"token-without-type","expires_in":3600}',
                ),
            );
        $actual = $this->subject->getAccessToken($config);
        $cached = $this->cachedTokenFor($config);
        self::assertSame('token-without-type', $actual);
        self::assertSame('Bearer', $cached->tokenType);
        self::assertSame(
            'Bearer token-without-type',
            $cached->getAuthorizationHeader(),
        );
    }

    #[Test]
    public function getAccessTokenIncludesAdditionalParams(): void
    {
        $config = new OAuthConfig(
            tokenEndpoint: self::TOKEN_ENDPOINT,
            clientIdSecret: self::CLIENT_ID_SECRET,
            clientSecretSecret: self::CLIENT_SECRET_SECRET,
            additionalParams: ['audience' => self::AUDIENCE],
        );
        $this->programCredentialReads();
        $this->subject = $this->managerUsingRealFactories();
        $sent          = null;
        $this->httpClient
            ->expects(self::once())
            ->method('sendRequest')
            ->willReturnCallback(
                static function (
                    RequestInterface $request,
                ) use (&$sent): ResponseInterface {
                    $sent = $request;

                    return new Response(
                        200,
                        ['Content-Type' => self::JSON_CONTENT_TYPE],
                        '{"access_token":"token-with-audience","expires_in":3600}',
                    );
                },
            );
        $actual = $this->subject->getAccessToken($config);
        self::assertSame('token-with-audience', $actual);
        self::assertInstanceOf(RequestInterface::class, $sent);
        $this->assertTokenRequestForm(
            $sent,
            [
                'grant_type'    => 'client_credentials',
                'client_id'     => 'my-client-id',
                'client_secret' => 'my-client-secret',
                'audience'      => self::AUDIENCE,
            ],
        );
    }

    #[Test]
    public function getAccessTokenWithExpiryAtNowIsConsideredExpired(): void
    {
        // Token expiry = now (or slightly in the past), buffer = 0 → should be refreshed
        $config = new OAuthConfig(
            tokenEndpoint: self::TOKEN_ENDPOINT,
            clientIdSecret: self::CLIENT_ID_SECRET,
            clientSecretSecret: self::CLIENT_SECRET_SECRET,
            tokenExpiryBuffer: 0,
        );

        $this->vaultService
            ->method('retrieve')
            ->willReturnCallback(fn (string $id): ?string => match ($id) {
                self::CLIENT_ID_SECRET     => 'my-client-id',
                self::CLIENT_SECRET_SECRET => 'my-client-secret',
                default                    => null,
            });

        // First response: token expires in 0 seconds (already expired)
        $response1 = $this->createSuccessfulTokenResponse([
            'access_token' => 'first-token',
            'token_type'   => 'Bearer',
            'expires_in'   => 0,
        ]);
        // Second response: fresh token
        $response2 = $this->createSuccessfulTokenResponse([
            'access_token' => 'second-token',
            'token_type'   => 'Bearer',
            'expires_in'   => 3600,
        ]);

        $this->httpClient
            ->expects(self::exactly(2))
            ->method('sendRequest')
            ->willReturnOnConsecutiveCalls($response1, $response2);

        $token1 = $this->subject->getAccessToken($config);
        $token2 = $this->subject->getAccessToken($config);

        self::assertSame('first-token', $token1);
        self::assertSame('second-token', $token2);
    }

    #[Test]
    public function clearTokenClearsAllCachedTokens(): void
    {
        $config = OAuthConfig::clientCredentials(
            tokenEndpoint: self::TOKEN_ENDPOINT,
            clientIdSecret: self::CLIENT_ID_SECRET,
            clientSecretSecret: self::CLIENT_SECRET_SECRET,
        );

        $this->vaultService
            ->method('retrieve')
            ->willReturnCallback(fn (string $id): ?string => match ($id) {
                self::CLIENT_ID_SECRET     => 'my-client-id',
                self::CLIENT_SECRET_SECRET => 'my-client-secret',
                default                    => null,
            });

        $this->httpClient
            ->expects(self::exactly(2))
            ->method('sendRequest')
            ->willReturn($this->createSuccessfulTokenResponse([
                'access_token' => 'some-token',
                'token_type'   => 'Bearer',
                'expires_in'   => 3600,
            ]));

        // Populate cache
        $this->subject->getAccessToken($config);

        // Clear token (separate from clearCache)
        $this->subject->clearToken();

        // Should fetch again after clear
        $this->subject->getAccessToken($config);
    }

    #[Test]
    public function getAccessTokenWithRefreshTokenGrantStoresNewRefreshTokenWhenProvided(): void
    {
        $config = OAuthConfig::refreshToken(
            tokenEndpoint: self::TOKEN_ENDPOINT,
            clientIdSecret: self::CLIENT_ID_SECRET,
            clientSecretSecret: self::CLIENT_SECRET_SECRET,
            refreshTokenSecret: self::REFRESH_TOKEN_SECRET,
        );

        $this->vaultService
            ->method('retrieve')
            ->willReturnCallback(fn (string $id): ?string => match ($id) {
                self::CLIENT_ID_SECRET     => 'my-client-id',
                self::CLIENT_SECRET_SECRET => 'my-client-secret',
                self::REFRESH_TOKEN_SECRET => 'old-refresh-token',
                default                    => null,
            });

        $this->vaultService
            ->expects(self::once())
            ->method('store')
            ->with(
                self::REFRESH_TOKEN_SECRET,
                'new-refresh-token',
                self::callback(fn (array $meta): bool => $meta['source'] === 'oauth_refresh'),
            );

        $response = $this->createSuccessfulTokenResponse([
            'access_token'  => 'new-access-token',
            'token_type'    => 'Bearer',
            'expires_in'    => 3600,
            'refresh_token' => 'new-refresh-token',
        ]);

        $this->httpClient
            ->expects(self::once())
            ->method('sendRequest')
            ->willReturn($response);

        $token = $this->subject->getAccessToken($config);

        self::assertSame('new-access-token', $token);
    }

    #[Test]
    public function getAccessTokenReturnsAccessTokenEvenWhenRefreshTokenStorageFails(): void
    {
        // If the OAuth response includes a new refresh_token but `vaultService
        // ->store()` throws (DB down, audit lock failed, etc.), the manager
        // must NOT propagate. The OAuth server has already issued the new
        // tokens and (per RFC 6749 §6) typically invalidated the old refresh
        // token — propagating the throw would also lose the access_token we
        // just obtained. The caller's current request succeeds; the next
        // refresh attempt will fall back to client_credentials.
        $config = OAuthConfig::refreshToken(
            tokenEndpoint: self::TOKEN_ENDPOINT,
            clientIdSecret: self::CLIENT_ID_SECRET,
            clientSecretSecret: self::CLIENT_SECRET_SECRET,
            refreshTokenSecret: self::REFRESH_TOKEN_SECRET,
        );

        $this->vaultService
            ->method('retrieve')
            ->willReturnCallback(fn (string $id): ?string => match ($id) {
                self::CLIENT_ID_SECRET     => 'my-client-id',
                self::CLIENT_SECRET_SECRET => 'my-client-secret',
                self::REFRESH_TOKEN_SECRET => 'old-refresh-token',
                default                    => null,
            });

        $this->vaultService
            ->expects(self::once())
            ->method('store')
            ->willThrowException(new RuntimeException('vault write failed mid-OAuth-refresh'));

        $response = $this->createSuccessfulTokenResponse([
            'access_token'  => 'new-access-token',
            'token_type'    => 'Bearer',
            'expires_in'    => 3600,
            'refresh_token' => 'new-refresh-token',
        ]);

        $this->httpClient
            ->expects(self::once())
            ->method('sendRequest')
            ->willReturn($response);

        // The logger must report the storage failure at error level so ops
        // can notice and remediate.
        $this->logger
            ->expects(self::atLeastOnce())
            ->method('error')
            ->with(self::stringContains('vault store failed'));

        $token = $this->subject->getAccessToken($config);

        self::assertSame('new-access-token', $token, 'Access token must reach the caller even when vault store fails');
    }

    #[Test]
    public function getAccessTokenSurvivesAuditLogFailureDuringStorageFailure(): void
    {
        // Both `vaultService->store()` AND `auditLogService->log()` throw —
        // mimicking a full DB outage. The caller must still receive the
        // just-obtained access_token; neither secondary failure may
        // propagate.
        // Two writes reach the audit service on this path — the
        // `oauth_refresh_store_failed` row and the `oauth_token_request`
        // round-trip row (issue #303) — and BOTH throw here. Neither may
        // propagate.
        $auditLogService = $this->createMock(AuditLogServiceInterface::class);
        $auditLogService
            ->expects(self::exactly(2))
            ->method('log')
            ->willThrowException(new RuntimeException('audit log also down'));

        $subject = new OAuthTokenManager(
            $this->vaultService,
            $this->httpClient,
            new SecureHttpClientFactory(new AlwaysPublicDnsResolver()),
            $this->logger,
            $this->requestFactory,
            $this->streamFactory,
            $auditLogService,
        );

        $config = OAuthConfig::refreshToken(
            tokenEndpoint: self::TOKEN_ENDPOINT,
            clientIdSecret: self::CLIENT_ID_SECRET,
            clientSecretSecret: self::CLIENT_SECRET_SECRET,
            refreshTokenSecret: self::REFRESH_TOKEN_SECRET,
        );

        $this->vaultService
            ->method('retrieve')
            ->willReturnCallback(fn (string $id): ?string => match ($id) {
                self::CLIENT_ID_SECRET     => 'my-client-id',
                self::CLIENT_SECRET_SECRET => 'my-client-secret',
                self::REFRESH_TOKEN_SECRET => 'old-refresh-token',
                default                    => null,
            });
        $this->vaultService
            ->expects(self::once())
            ->method('store')
            ->willThrowException(new RuntimeException('vault write failed'));

        $this->httpClient
            ->expects(self::once())
            ->method('sendRequest')
            ->willReturn($this->createSuccessfulTokenResponse([
                'access_token'  => 'new-access-token',
                'token_type'    => 'Bearer',
                'expires_in'    => 3600,
                'refresh_token' => 'new-refresh-token',
            ]));

        // No exception should reach the test — caller must get access_token.
        $token = $subject->getAccessToken($config);

        self::assertSame('new-access-token', $token);
    }

    // =========================================================================
    // The oauth_token_request audit row — one per attempted round trip (#303)
    // =========================================================================

    #[Test]
    public function aSuccessfulTokenRoundTripLeavesAnAuditRow(): void
    {
        $rows    = [];
        $subject = $this->managerAuditingInto($rows);

        $config = OAuthConfig::clientCredentials(
            tokenEndpoint: self::TOKEN_ENDPOINT,
            clientIdSecret: self::CLIENT_ID_SECRET,
            clientSecretSecret: self::CLIENT_SECRET_SECRET,
        );
        $this->programCredentialReads();

        $this->httpClient
            ->expects(self::once())
            ->method('sendRequest')
            ->willReturn($this->createSuccessfulTokenResponse([
                'access_token' => 'new-access-token',
                'token_type'   => 'Bearer',
                'expires_in'   => 3600,
            ]));

        $subject->getAccessToken($config);

        self::assertCount(1, $rows, 'Exactly one row per round trip.');
        [$identifier, $action, $success, $error, $reason, $context] = $rows[0];
        self::assertSame(self::CLIENT_ID_SECRET, $identifier);
        self::assertSame('oauth_token_request', $action);
        self::assertTrue($success);
        self::assertNull($error);
        self::assertSame('OAuth2 token round trip', $reason);
        self::assertInstanceOf(HttpCallContext::class, $context);
        self::assertSame('POST', $context->method);
        self::assertSame('auth.example.com', $context->host);
        self::assertSame(200, $context->statusCode);
    }

    #[Test]
    public function aNon200AnswerLeavesAFailureRowCarryingTheRealStatus(): void
    {
        $rows    = [];
        $subject = $this->managerAuditingInto($rows);

        $config = OAuthConfig::clientCredentials(
            tokenEndpoint: self::TOKEN_ENDPOINT,
            clientIdSecret: self::CLIENT_ID_SECRET,
            clientSecretSecret: self::CLIENT_SECRET_SECRET,
        );
        $this->programCredentialReads();

        $errorResponse = $this->createMock(ResponseInterface::class);
        $errorResponse->method('getStatusCode')->willReturn(401);
        $errorBody = $this->createMock(StreamInterface::class);
        $errorBody->method('__toString')->willReturn('{"error":"invalid_client"}');
        $errorResponse->method('getBody')->willReturn($errorBody);
        $this->httpClient->method('sendRequest')->willReturn($errorResponse);

        try {
            $subject->getAccessToken($config);
            self::fail('Expected the non-200 answer to throw.');
        } catch (OAuthException) {
            // The exception itself is pinned elsewhere; the row is under test.
        }

        self::assertCount(1, $rows);
        [, $action, $success, $error, , $context] = $rows[0];
        self::assertSame('oauth_token_request', $action);
        self::assertFalse($success);
        self::assertIsString($error);
        self::assertStringContainsString('401', $error);
        self::assertInstanceOf(HttpCallContext::class, $context);
        self::assertSame(401, $context->statusCode, "The row must carry the endpoint's real answer, not 0.");
    }

    #[Test]
    public function anUnknownErrorCodeFromTheEndpointNeverReachesTheRowOrTheException(): void
    {
        // The `error` field is server-controlled free text. A compromised
        // endpoint echoing a credential there must not reach the
        // tamper-evident audit chain, where a row can never be deleted —
        // only RFC 6749/6750 error codes pass the whitelist.
        $rows    = [];
        $subject = $this->managerAuditingInto($rows);

        $config = OAuthConfig::clientCredentials(
            tokenEndpoint: self::TOKEN_ENDPOINT,
            clientIdSecret: self::CLIENT_ID_SECRET,
            clientSecretSecret: self::CLIENT_SECRET_SECRET,
        );
        $this->programCredentialReads();

        $errorResponse = $this->createMock(ResponseInterface::class);
        $errorResponse->method('getStatusCode')->willReturn(400);
        $errorBody = $this->createMock(StreamInterface::class);
        $errorBody->method('__toString')->willReturn('{"error":"echoed-bare-credential-value"}');
        $errorResponse->method('getBody')->willReturn($errorBody);
        $this->httpClient->method('sendRequest')->willReturn($errorResponse);

        try {
            $subject->getAccessToken($config);
            self::fail('Expected the non-200 answer to throw.');
        } catch (OAuthException $e) {
            self::assertNull($e->oauthError, 'An unlisted error code must collapse to null.');
            self::assertStringNotContainsString('echoed-bare-credential-value', $e->getMessage());
        }

        self::assertCount(1, $rows);
        [, , , $error] = $rows[0];
        self::assertIsString($error);
        self::assertStringNotContainsString('echoed-bare-credential-value', $error, 'The echoed value must not reach the audit chain.');
    }

    #[Test]
    public function aTransportFailureLeavesAFailureRowWithStatusZero(): void
    {
        $rows    = [];
        $subject = $this->managerAuditingInto($rows);

        $config = OAuthConfig::clientCredentials(
            tokenEndpoint: self::TOKEN_ENDPOINT,
            clientIdSecret: self::CLIENT_ID_SECRET,
            clientSecretSecret: self::CLIENT_SECRET_SECRET,
        );
        $this->programCredentialReads();

        $this->httpClient
            ->method('sendRequest')
            ->willThrowException(
                new class ('Connection refused for client_secret=super-secret-value') extends RuntimeException implements ClientExceptionInterface {},
            );

        try {
            $subject->getAccessToken($config);
            self::fail('Expected the transport failure to throw.');
        } catch (OAuthException) {
            // Expected: the call above throws; if it does not, self::fail() fails the test.
        }

        self::assertCount(1, $rows);
        [, $action, $success, $error, , $context] = $rows[0];
        self::assertSame('oauth_token_request', $action);
        self::assertFalse($success);
        self::assertIsString($error);
        self::assertStringContainsString('[REDACTED]', $error, 'The upstream message travels redacted.');
        self::assertStringNotContainsString('super-secret-value', $error);
        self::assertInstanceOf(HttpCallContext::class, $context);
        self::assertSame(0, $context->statusCode);
    }

    #[Test]
    public function aRejectedTokenEndpointHostLeavesARowBeforeAnythingEgressed(): void
    {
        $originalGlobals            = $GLOBALS['TYPO3_CONF_VARS'] ?? null;
        $GLOBALS['TYPO3_CONF_VARS'] = ['HTTP' => ['allowed_hosts' => ['api.partner.example']]];

        try {
            $rows    = [];
            $subject = $this->managerAuditingInto($rows);

            $config = OAuthConfig::clientCredentials(
                tokenEndpoint: self::TOKEN_ENDPOINT,
                clientIdSecret: self::CLIENT_ID_SECRET,
                clientSecretSecret: self::CLIENT_SECRET_SECRET,
            );
            $this->programCredentialReads();

            $this->httpClient->expects(self::never())->method('sendRequest');

            try {
                $subject->getAccessToken($config);
                self::fail('Expected the allowlist gate to refuse the token endpoint.');
            } catch (OAuthException $e) {
                self::assertStringContainsString('not in the allowed hosts list', $e->getMessage());
            }

            self::assertCount(1, $rows, 'The refused round trip is exactly the attempt an operator goes looking for.');
            [, $action, $success, $error] = $rows[0];
            self::assertSame('oauth_token_request', $action);
            self::assertFalse($success);
            self::assertIsString($error);
            self::assertStringContainsString('not in the allowed hosts list', $error);
        } finally {
            if ($originalGlobals !== null) {
                $GLOBALS['TYPO3_CONF_VARS'] = $originalGlobals;
            } else {
                unset($GLOBALS['TYPO3_CONF_VARS']);
            }
        }
    }

    #[Test]
    public function aCredentialThatCannotBeReadLeavesNoRoundTripRow(): void
    {
        // The row records round trips attempted with credentials in hand; a
        // failed vault read never got that far, and the vault writes its own
        // rows about the read. (On the VaultHttpClient path the CALL's row is
        // still written by injectAuthenticationAudited().)
        $auditLogService = $this->createMock(AuditLogServiceInterface::class);
        $auditLogService->expects(self::never())->method('log');
        $subject = $this->managerWith($auditLogService);

        $config = OAuthConfig::clientCredentials(
            tokenEndpoint: self::TOKEN_ENDPOINT,
            clientIdSecret: self::CLIENT_ID_SECRET,
            clientSecretSecret: self::CLIENT_SECRET_SECRET,
        );

        $this->vaultService->method('retrieve')->willReturn(null);

        $this->expectException(SecretNotFoundException::class);
        $subject->getAccessToken($config);
    }

    #[Test]
    public function getAccessTokenHashesVaultIdentifierInLogContext(): void
    {
        // The refresh-token secret PATH (vault identifier) is semi-sensitive —
        // it reveals which secrets the system uses. Log it as a short hash, not
        // the raw path.
        $config = OAuthConfig::refreshToken(
            tokenEndpoint: self::TOKEN_ENDPOINT,
            clientIdSecret: self::CLIENT_ID_SECRET,
            clientSecretSecret: self::CLIENT_SECRET_SECRET,
            refreshTokenSecret: 'oauth/refresh-token-sensitive-path',
        );

        $this->vaultService
            ->method('retrieve')
            ->willReturnCallback(fn (string $id): ?string => match ($id) {
                self::CLIENT_ID_SECRET               => 'my-client-id',
                self::CLIENT_SECRET_SECRET           => 'my-client-secret',
                'oauth/refresh-token-sensitive-path' => 'old-refresh-token',
                default                              => null,
            });
        $this->vaultService
            ->expects(self::once())
            ->method('store')
            ->willThrowException(new RuntimeException('vault write failed'));

        $this->httpClient
            ->method('sendRequest')
            ->willReturn($this->createSuccessfulTokenResponse([
                'access_token'  => 'new-access-token',
                'token_type'    => 'Bearer',
                'expires_in'    => 3600,
                'refresh_token' => 'new-refresh-token',
            ]));

        $loggedContext = null;
        $this->logger
            ->expects(self::atLeastOnce())
            ->method('error')
            ->willReturnCallback(function (string $message, array $context = []) use (&$loggedContext): void {
                $loggedContext = $context;
            });

        $this->subject->getAccessToken($config);

        self::assertIsArray($loggedContext);
        self::assertArrayHasKey('refresh_token_secret_hash', $loggedContext);
        self::assertArrayNotHasKey('refresh_token_secret', $loggedContext);
        // The hash must be 16 hex chars (16-char prefix of sha256).
        self::assertMatchesRegularExpression('/^[0-9a-f]{16}$/', (string) $loggedContext['refresh_token_secret_hash']);
        // The full path must NOT appear anywhere in the context.
        $contextString = var_export($loggedContext, true);
        self::assertStringNotContainsString('sensitive-path', $contextString);
    }

    #[Test]
    public function getAccessTokenWithNoRefreshTokenSecretConfigDoesNotStoreRefreshToken(): void
    {
        // refreshTokenSecret = null → even if response contains refresh_token, do not store
        $config = OAuthConfig::clientCredentials(
            tokenEndpoint: self::TOKEN_ENDPOINT,
            clientIdSecret: self::CLIENT_ID_SECRET,
            clientSecretSecret: self::CLIENT_SECRET_SECRET,
        );

        $this->vaultService
            ->method('retrieve')
            ->willReturnCallback(fn (string $id): ?string => match ($id) {
                self::CLIENT_ID_SECRET     => 'my-client-id',
                self::CLIENT_SECRET_SECRET => 'my-client-secret',
                default                    => null,
            });

        $this->vaultService->expects(self::never())->method('store');

        $response = $this->createSuccessfulTokenResponse([
            'access_token'  => 'new-access-token',
            'token_type'    => 'Bearer',
            'expires_in'    => 3600,
            'refresh_token' => 'should-not-be-stored',
        ]);

        $this->httpClient
            ->method('sendRequest')
            ->willReturn($response);

        $token = $this->subject->getAccessToken($config);

        self::assertSame('new-access-token', $token);
    }

    /**
     * Regression guard: the `httpClient` constructor parameter MUST be
     * required (no default value). The previous default
     * `new GuzzleHttp\Client(['timeout' => 30, ...])` silently bypassed
     * `SecureHttpClientFactory`'s SSRF / DNS-rebinding / no-redirect
     * defences; callers could forget to inject and OAuth token endpoints
     * would reach internal IPs unchecked. See PR #145 / the OAuth client
     * unification follow-up to PR #144.
     *
     * Behavioural assertion (not `ReflectionParameter::isOptional()`):
     * a future refactor could declare `?ClientInterface $httpClient = null`
     * + a body `?? new Client()` — `isOptional()` would return true while
     * the security regression returns. Constructing without the argument
     * MUST throw `ArgumentCountError` instead.
     */
    #[Test]
    public function constructorRequiresHttpClient(): void
    {
        $this->expectException(ArgumentCountError::class);

        // assertInstanceOf is unreachable (ctor throws before returning) but
        // uses the constructed value so Sonar's S1848 ("useless object
        // instantiation") doesn't fire on this throws-from-ctor test.
        self::assertInstanceOf(
            OAuthTokenManager::class,
            /** @phpstan-ignore arguments.count (intentional — proves the parameter is required) */
            new OAuthTokenManager($this->vaultService),
        );
    }

    /**
     * Security gate: the `tokenEndpoint` host MUST pass
     * `SecureHttpClientFactory::isHostAllowed()` BEFORE the request body
     * (containing the bearer `client_secret`) is built. The request-time
     * middleware already rejects dangerous IPs, but the `allowed_hosts`
     * allowlist is per-host and must apply to OAuth too.
     */
    #[Test]
    public function dispatchTokenRequestRejectsHostNotInAllowedHostsList(): void
    {
        $originalGlobals            = $GLOBALS['TYPO3_CONF_VARS'] ?? null;
        $GLOBALS['TYPO3_CONF_VARS'] = [
            'HTTP' => ['allowed_hosts' => ['only.this.example.com']],
        ];

        try {
            $config = OAuthConfig::clientCredentials(
                tokenEndpoint: 'https://elsewhere.example/token',
                clientIdSecret: self::CLIENT_ID_SECRET,
                clientSecretSecret: self::CLIENT_SECRET_SECRET,
            );

            $this->vaultService
                ->method('retrieve')
                ->willReturnCallback(fn (string $id): string => match ($id) {
                    self::CLIENT_ID_SECRET     => 'cid',
                    self::CLIENT_SECRET_SECRET => 'csec',
                    default                    => '',
                });

            // The middleware on $httpClient would also block — but the gate
            // we're testing runs first, BEFORE the request is built and
            // sent, so sendRequest must NEVER be called.
            $this->httpClient
                ->expects(self::never())
                ->method('sendRequest');

            $this->expectException(OAuthException::class);
            $this->expectExceptionMessageMatches('/not in the allowed hosts list/i');

            $this->subject->getAccessToken($config);
        } finally {
            if ($originalGlobals !== null) {
                $GLOBALS['TYPO3_CONF_VARS'] = $originalGlobals;
            } else {
                unset($GLOBALS['TYPO3_CONF_VARS']);
            }
        }
    }

    /**
     * Security gate: `redactCredentials()` must scrub bearer / basic auth /
     * client_secret / refresh_token from upstream error messages before they
     * reach the logger, audit log, or OAuthException. Cheap defence against
     * a future OAuth server (or refactor) that echoes credentials back in
     * its error responses.
     */
    #[Test]
    #[DataProvider('credentialPatternsProvider')]
    public function redactCredentialsScrubsKnownPatterns(string $raw, string $expected): void
    {
        // `redactCredentials` is private; invoke via reflection. Handles
        // both static and instance method forms so cgl / rector can flip
        // it freely without breaking the regression guard.
        $method = (new ReflectionClass(OAuthTokenManager::class))->getMethod('redactCredentials');
        $target = $method->isStatic() ? null : $this->subject;
        self::assertSame($expected, $method->invoke($target, $raw));
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function credentialPatternsProvider(): iterable
    {
        yield 'client_secret in form body' => [
            'POST /token grant_type=client_credentials&client_secret=topSecr3t&scope=read',
            'POST /token grant_type=client_credentials&client_secret=[REDACTED]&scope=read',
        ];
        yield 'refresh_token in form body' => [
            'grant_type=refresh_token&refresh_token=eyJabc.def.ghi&scope=read',
            'grant_type=refresh_token&refresh_token=[REDACTED]&scope=read',
        ];
        yield 'Bearer Authorization header' => [
            'response headers: Authorization: Bearer abc123def456 — rejected',
            'response headers: Authorization: Bearer [REDACTED] — rejected',
        ];
        yield 'Basic Authorization header' => [
            'sent: Authorization: Basic dXNlcjpwYXNz== to endpoint',
            'sent: Authorization: Basic [REDACTED] to endpoint',
        ];
        yield 'mixed multiple credentials' => [
            'client_secret=abc&refresh_token=def — Authorization: Bearer xyz',
            'client_secret=[REDACTED]&refresh_token=[REDACTED] — Authorization: Bearer [REDACTED]',
        ];
        yield 'case-insensitive Authorization header' => [
            'authorization: bearer ABC123',
            'authorization: bearer [REDACTED]',
        ];
        yield 'safe message passes through' => [
            'Connection refused (timeout after 10s)',
            'Connection refused (timeout after 10s)',
        ];
        yield 'client_secret in JSON error body' => [
            '{"error":"invalid_client","client_secret":"topSecr3t"}',
            '{"error":"invalid_client","client_secret":"[REDACTED]"}',
        ];
        yield 'refresh_token in JSON error body' => [
            '{"error":"invalid_grant","refresh_token":"eyJabc.def.ghi"}',
            '{"error":"invalid_grant","refresh_token":"[REDACTED]"}',
        ];
        yield 'access_token in JSON error body with spaces' => [
            '{ "access_token" : "leaked-bearer" }',
            '{ "access_token" : "[REDACTED]" }',
        ];
        yield 'client_secret with escaped quote in JSON error body' => [
            // JSON-escaped quote inside the secret (`top\"Secr3t`): a naive
            // `[^"]*` value match stops at the escape and leaks `Secr3t"`.
            '{"error":"invalid_client","client_secret":"top\"Secr3t"}',
            '{"error":"invalid_client","client_secret":"[REDACTED]"}',
        ];
        yield 'client_secret with escaped backslashes in JSON error body' => [
            '{"error":"invalid_client","client_secret":"a\\\\b\"c\\\\"}',
            '{"error":"invalid_client","client_secret":"[REDACTED]"}',
        ];
        yield 'client_secret echoed in single-quoted prose' => [
            "Invalid client_secret 'topSecr3t' supplied",
            "Invalid client_secret '[REDACTED]' supplied",
        ];
        yield 'client_secret echoed in double-quoted prose' => [
            'rejected client_secret "topSecr3t"',
            'rejected client_secret "[REDACTED]"',
        ];
    }

    /**
     * A manager whose audit writes are captured into `$rows` as
     * `[identifier, action, success, error, reason, context]`.
     *
     * @param list<array{0: string, 1: string, 2: bool, 3: ?string, 4: ?string, 5: ?AuditContextInterface}> $rows
     *
     * @param-out list<array{0: string, 1: string, 2: bool, 3: ?string, 4: ?string, 5: ?AuditContextInterface}> $rows
     */
    private function managerAuditingInto(array &$rows): OAuthTokenManager
    {
        $rows            = [];
        $auditLogService = $this->createMock(AuditLogServiceInterface::class);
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
                    $rows[] = [$identifier, $action, $success, $error, $reason, $context];
                },
            );

        return $this->managerWith($auditLogService);
    }

    private function managerWith(AuditLogServiceInterface $auditLogService): OAuthTokenManager
    {
        return new OAuthTokenManager(
            $this->vaultService,
            $this->httpClient,
            new SecureHttpClientFactory(new AlwaysPublicDnsResolver()),
            $this->logger,
            $this->requestFactory,
            $this->streamFactory,
            $auditLogService,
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
     * Invoke the private `getCacheKey()` via reflection. Handles static and
     * instance forms so cgl / rector can flip the method freely.
     */
    private function cacheKeyFor(OAuthConfig $config): string
    {
        $method = (new ReflectionClass(OAuthTokenManager::class))->getMethod('getCacheKey');
        $target = $method->isStatic() ? null : $this->subject;

        return (string) $method->invoke($target, $config);
    }

    private function setupRequestFactory(): void
    {
        $mockStream = $this->createMock(StreamInterface::class);
        $this->streamFactory
            ->method('createStream')
            ->willReturn($mockStream);

        $mockRequest = $this->createMock(RequestInterface::class);
        $mockRequest->method('withHeader')->willReturnSelf();
        $mockRequest->method('withBody')->willReturnSelf();

        $this->requestFactory
            ->method('createRequest')
            ->willReturn($mockRequest);
    }

    private function createSuccessfulTokenResponse(array $data): ResponseInterface&MockObject
    {
        $stream = $this->createMock(StreamInterface::class);
        $stream->method('__toString')->willReturn(json_encode($data));

        $response = $this->createMock(ResponseInterface::class);
        $response->method('getStatusCode')->willReturn(200);
        $response->method('getBody')->willReturn($stream);

        return $response;
    }

    private function managerUsingRealFactories(): OAuthTokenManager
    {
        return new OAuthTokenManager(
            $this->vaultService,
            $this->httpClient,
            new SecureHttpClientFactory(new AlwaysPublicDnsResolver()),
            $this->logger,
        );
    }

    /**
     * @param array<string, string> $expected
     */
    private function assertTokenRequestForm(
        RequestInterface $request,
        array $expected,
    ): void {
        self::assertSame('POST', $request->getMethod());
        self::assertSame(self::TOKEN_ENDPOINT, (string) $request->getUri());
        self::assertSame(
            'application/x-www-form-urlencoded',
            $request->getHeaderLine('Content-Type'),
        );
        self::assertSame(self::JSON_CONTENT_TYPE, $request->getHeaderLine('Accept'));
        parse_str((string) $request->getBody(), $actual);
        self::assertSame($expected, $actual);
    }

    private function cachedTokenFor(OAuthConfig $config): OAuthToken
    {
        $cache = (new ReflectionProperty(OAuthTokenManager::class, 'tokenCache'))->getValue(
            $this->subject,
        );
        self::assertIsArray($cache);
        $token = $cache[$this->cacheKeyFor($config)] ?? null;
        self::assertInstanceOf(OAuthToken::class, $token);

        return $token;
    }
}
