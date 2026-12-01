<?php

/*
 * Copyright (c) 2025-2026 Netresearch DTT GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Http;

use Exception;
use GuzzleHttp\Psr7\Request;
use GuzzleHttp\Psr7\Response;
use InvalidArgumentException;
use Netresearch\NrVault\Audit\AuditContextInterface;
use Netresearch\NrVault\Audit\AuditLogServiceInterface;
use Netresearch\NrVault\Audit\HttpCallContext;
use Netresearch\NrVault\Exception\SecretNotFoundException;
use Netresearch\NrVault\Exception\VaultException;
use Netresearch\NrVault\Http\OAuth\OAuthConfig;
use Netresearch\NrVault\Http\OAuth\OAuthTokenManager;
use Netresearch\NrVault\Http\SecretPlacement;
use Netresearch\NrVault\Http\SecureHttpClientFactory;
use Netresearch\NrVault\Http\VaultHttpClient;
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
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\StreamInterface;
use ReflectionClass;

#[CoversClass(VaultHttpClient::class)]
#[AllowMockObjectsWithoutExpectations]
final class VaultHttpClientTest extends TestCase
{
    use GuzzleClientConfigTrait;

    private const API_URL = 'https://api.example.com/data';

    private const TOKEN_ENDPOINT = 'https://auth.example.com/token';

    private const CONTENT_TYPE_JSON = 'application/json';

    private const NON_OBJECT_BODY_MESSAGE = 'request body must be a JSON object';

    private const UNTRUSTED_URL = 'https://untrusted.other.com/data';

    private const ALLOWLIST_REFUSAL_EXPECTED = 'Expected the allowlist to refuse the host.';

    /** @phpstan-ignore property.uninitialized */
    private VaultServiceInterface&MockObject $vaultService;

    /** @phpstan-ignore property.uninitialized */
    private AuditLogServiceInterface&MockObject $auditLogService;

    /** @phpstan-ignore property.uninitialized */
    private ClientInterface&MockObject $innerClient;

    private SecureHttpClientFactory $httpClientFactory;

    protected function setUp(): void
    {
        parent::setUp();

        $this->vaultService    = $this->createMock(VaultServiceInterface::class);
        $this->auditLogService = $this->createMock(AuditLogServiceInterface::class);
        $this->innerClient     = $this->createMock(ClientInterface::class);
        // Every request runs through the host gate, which requires a checked
        // address. These cases are about headers, audit rows and retries, not
        // about DNS — left to the production resolver they would ask the
        // machine's real DNS for `api.example.com` and measure the network the
        // suite runs on.
        $this->httpClientFactory = new SecureHttpClientFactory(new AlwaysPublicDnsResolver());
    }

    #[Test]
    public function implementsClientInterface(): void
    {
        $client = new VaultHttpClient(
            $this->vaultService,
            $this->auditLogService,
            $this->innerClient,
            secureHttpClientFactory: $this->httpClientFactory,
        );

        self::assertInstanceOf(ClientInterface::class, $client);
    }

    #[Test]
    public function sendRequestWithoutAuthPassesRequestUnmodified(): void
    {
        $this->innerClient
            ->expects(self::once())
            ->method('sendRequest')
            ->willReturnCallback(function (RequestInterface $request): Response {
                self::assertFalse($request->hasHeader('Authorization'));

                return new Response(200);
            });

        $this->auditLogService
            ->expects(self::once())
            ->method('log');

        $client = new VaultHttpClient(
            $this->vaultService,
            $this->auditLogService,
            $this->innerClient,
            secureHttpClientFactory: $this->httpClientFactory,
        );

        $request  = new Request('GET', self::API_URL);
        $response = $client->sendRequest($request);

        self::assertSame(200, $response->getStatusCode());
    }

    #[Test]
    public function withAuthenticationReturnNewInstance(): void
    {
        $client = new VaultHttpClient(
            $this->vaultService,
            $this->auditLogService,
            $this->innerClient,
            secureHttpClientFactory: $this->httpClientFactory,
        );

        $authenticatedClient = $client->withAuthentication('my_api_key', SecretPlacement::Bearer);

        self::assertNotSame($client, $authenticatedClient);
        self::assertInstanceOf(VaultHttpClient::class, $authenticatedClient);
    }

    #[Test]
    public function withAuthenticationInjectsBearerToken(): void
    {
        $this->vaultService
            ->expects(self::atLeastOnce())
            ->method('retrieve')
            ->with('my_api_key')
            ->willReturn('secret-token-123');

        $this->innerClient
            ->expects(self::once())
            ->method('sendRequest')
            ->willReturnCallback(function (RequestInterface $request): Response {
                self::assertSame('Bearer secret-token-123', $request->getHeaderLine('Authorization'));

                return new Response(200);
            });

        $client = new VaultHttpClient(
            $this->vaultService,
            $this->auditLogService,
            $this->innerClient,
            secureHttpClientFactory: $this->httpClientFactory,
        );

        $authenticatedClient = $client->withAuthentication('my_api_key', SecretPlacement::Bearer);

        $request  = new Request('GET', self::API_URL);
        $response = $authenticatedClient->sendRequest($request);

        self::assertSame(200, $response->getStatusCode());
    }

    #[Test]
    public function withAuthenticationInjectsApiKeyHeader(): void
    {
        $this->vaultService
            ->expects(self::atLeastOnce())
            ->method('retrieve')
            ->with('my_api_key')
            ->willReturn('key-abc-123');

        $this->innerClient
            ->expects(self::once())
            ->method('sendRequest')
            ->willReturnCallback(function (RequestInterface $request): Response {
                self::assertSame('key-abc-123', $request->getHeaderLine('X-API-Key'));

                return new Response(200);
            });

        $client = new VaultHttpClient(
            $this->vaultService,
            $this->auditLogService,
            $this->innerClient,
            secureHttpClientFactory: $this->httpClientFactory,
        );

        $authenticatedClient = $client->withAuthentication('my_api_key', SecretPlacement::ApiKey);

        $request = new Request('GET', self::API_URL);
        $authenticatedClient->sendRequest($request);
    }

    #[Test]
    public function withAuthenticationInjectsCustomHeader(): void
    {
        $this->vaultService
            ->expects(self::atLeastOnce())
            ->method('retrieve')
            ->with('my_api_key')
            ->willReturn('custom-value');

        $this->innerClient
            ->expects(self::once())
            ->method('sendRequest')
            ->willReturnCallback(function (RequestInterface $request): Response {
                self::assertSame('custom-value', $request->getHeaderLine('X-Custom-Auth'));

                return new Response(200);
            });

        $client = new VaultHttpClient(
            $this->vaultService,
            $this->auditLogService,
            $this->innerClient,
            secureHttpClientFactory: $this->httpClientFactory,
        );

        $authenticatedClient = $client->withAuthentication(
            'my_api_key',
            SecretPlacement::Header,
            ['headerName' => 'X-Custom-Auth'],
        );

        $request = new Request('GET', self::API_URL);
        $authenticatedClient->sendRequest($request);
    }

    #[Test]
    public function withAuthenticationAppliesSchemePrefixToHeader(): void
    {
        // FAL/DeepL-style "Authorization: <scheme> <secret>" schemes that Bearer can't express.
        $this->vaultService
            ->expects(self::atLeastOnce())
            ->method('retrieve')
            ->with('my_api_key')
            ->willReturn('fal-secret');

        $this->innerClient
            ->expects(self::once())
            ->method('sendRequest')
            ->willReturnCallback(function (RequestInterface $request): Response {
                self::assertSame('Key fal-secret', $request->getHeaderLine('Authorization'));

                return new Response(200);
            });

        $client = new VaultHttpClient(
            $this->vaultService,
            $this->auditLogService,
            $this->innerClient,
            secureHttpClientFactory: $this->httpClientFactory,
        );

        $authenticatedClient = $client->withAuthentication(
            'my_api_key',
            SecretPlacement::Header,
            ['headerName' => 'Authorization', 'prefix' => 'Key '],
        );

        $request = new Request('GET', self::API_URL);
        $authenticatedClient->sendRequest($request);
    }

    #[Test]
    public function withAuthenticationInjectsBasicAuthFromCombinedSecret(): void
    {
        $this->vaultService
            ->expects(self::atLeastOnce())
            ->method('retrieve')
            ->with('my_credentials')
            ->willReturn('user:pass123');

        $this->innerClient
            ->expects(self::once())
            ->method('sendRequest')
            ->willReturnCallback(function (RequestInterface $request): Response {
                $expected = 'Basic ' . base64_encode('user:pass123');
                self::assertSame($expected, $request->getHeaderLine('Authorization'));

                return new Response(200);
            });

        $client = new VaultHttpClient(
            $this->vaultService,
            $this->auditLogService,
            $this->innerClient,
            secureHttpClientFactory: $this->httpClientFactory,
        );

        $authenticatedClient = $client->withAuthentication('my_credentials', SecretPlacement::BasicAuth);

        $request = new Request('GET', self::API_URL);
        $authenticatedClient->sendRequest($request);
    }

    #[Test]
    public function withAuthenticationInjectsBasicAuthFromSeparateSecrets(): void
    {
        $this->vaultService
            ->method('retrieve')
            ->willReturnMap([
                ['my_username', 'john_doe'],
                ['my_password', 'secret123'],
            ]);

        $this->innerClient
            ->expects(self::once())
            ->method('sendRequest')
            ->willReturnCallback(function (RequestInterface $request): Response {
                $expected = 'Basic ' . base64_encode('john_doe:secret123');
                self::assertSame($expected, $request->getHeaderLine('Authorization'));

                return new Response(200);
            });

        $client = new VaultHttpClient(
            $this->vaultService,
            $this->auditLogService,
            $this->innerClient,
            secureHttpClientFactory: $this->httpClientFactory,
        );

        $authenticatedClient = $client->withAuthentication(
            'my_password',
            SecretPlacement::BasicAuth,
            ['usernameSecret' => 'my_username'],
        );

        $request = new Request('GET', self::API_URL);
        $authenticatedClient->sendRequest($request);
    }

    #[Test]
    public function withAuthenticationInjectsQueryParam(): void
    {
        $this->vaultService
            ->expects(self::atLeastOnce())
            ->method('retrieve')
            ->with('my_api_key')
            ->willReturn('query-key-value');

        $this->innerClient
            ->expects(self::once())
            ->method('sendRequest')
            ->willReturnCallback(function (RequestInterface $request): Response {
                self::assertStringContainsString('api_key=query-key-value', $request->getUri()->getQuery());

                return new Response(200);
            });

        $client = new VaultHttpClient(
            $this->vaultService,
            $this->auditLogService,
            $this->innerClient,
            secureHttpClientFactory: $this->httpClientFactory,
        );

        $authenticatedClient = $client->withAuthentication('my_api_key', SecretPlacement::QueryParam);

        $request = new Request('GET', self::API_URL);
        $authenticatedClient->sendRequest($request);
    }

    /**
     * The exact query string matters, not just that the pair is somewhere in
     * it. `assertStringContainsString` passes on a query that dropped the `&`
     * separator or emitted the pair before the caller's own parameters, and
     * both of those silently change which request the server sees.
     *
     * @return iterable<string, array{0: string, 1: string}>
     */
    public static function queryParamInjectionProvider(): iterable
    {
        yield 'empty query gets no leading separator' => ['', 'api_key=query-key-value'];
        yield 'existing query keeps its order and gains a separator' => [
            '?page=2&sort=name',
            'page=2&sort=name&api_key=query-key-value',
        ];
    }

    #[Test]
    #[DataProvider('queryParamInjectionProvider')]
    public function queryParamInjectionProducesTheExactQueryString(string $suffix, string $expected): void
    {
        $this->vaultService
            ->expects(self::atLeastOnce())
            ->method('retrieve')
            ->with('my_api_key')
            ->willReturn('query-key-value');

        $this->innerClient
            ->expects(self::once())
            ->method('sendRequest')
            ->willReturnCallback(function (RequestInterface $request) use ($expected): Response {
                self::assertSame($expected, $request->getUri()->getQuery());

                return new Response(200);
            });

        $client = new VaultHttpClient(
            $this->vaultService,
            $this->auditLogService,
            $this->innerClient,
            secureHttpClientFactory: $this->httpClientFactory,
        );

        $authenticatedClient = $client->withAuthentication('my_api_key', SecretPlacement::QueryParam);

        $authenticatedClient->sendRequest(new Request('GET', self::API_URL . $suffix));
    }

    #[Test]
    public function withAuthenticationInjectsCustomQueryParam(): void
    {
        $this->vaultService
            ->expects(self::atLeastOnce())
            ->method('retrieve')
            ->with('my_api_key')
            ->willReturn('token123');

        $this->innerClient
            ->expects(self::once())
            ->method('sendRequest')
            ->willReturnCallback(function (RequestInterface $request): Response {
                self::assertStringContainsString('access_token=token123', $request->getUri()->getQuery());

                return new Response(200);
            });

        $client = new VaultHttpClient(
            $this->vaultService,
            $this->auditLogService,
            $this->innerClient,
            secureHttpClientFactory: $this->httpClientFactory,
        );

        $authenticatedClient = $client->withAuthentication(
            'my_api_key',
            SecretPlacement::QueryParam,
            ['queryParam' => 'access_token'],
        );

        $request = new Request('GET', self::API_URL);
        $authenticatedClient->sendRequest($request);
    }

    #[Test]
    public function withAuthenticationAppendsToExistingQueryParams(): void
    {
        $this->vaultService
            ->expects(self::atLeastOnce())
            ->method('retrieve')
            ->with('my_api_key')
            ->willReturn('key123');

        $this->innerClient
            ->expects(self::once())
            ->method('sendRequest')
            ->willReturnCallback(function (RequestInterface $request): Response {
                $query = $request->getUri()->getQuery();
                self::assertStringContainsString('existing=value', $query);
                self::assertStringContainsString('api_key=key123', $query);

                return new Response(200);
            });

        $client = new VaultHttpClient(
            $this->vaultService,
            $this->auditLogService,
            $this->innerClient,
            secureHttpClientFactory: $this->httpClientFactory,
        );

        $authenticatedClient = $client->withAuthentication('my_api_key', SecretPlacement::QueryParam);

        $request = new Request('GET', 'https://api.example.com/data?existing=value');
        $authenticatedClient->sendRequest($request);
    }

    #[Test]
    public function sendRequestThrowsOnMissingSecret(): void
    {
        $this->vaultService
            ->expects(self::atLeastOnce())
            ->method('retrieve')
            ->with('nonexistent_key')
            ->willReturn(null);

        $client = new VaultHttpClient(
            $this->vaultService,
            $this->auditLogService,
            $this->innerClient,
            secureHttpClientFactory: $this->httpClientFactory,
        );

        $authenticatedClient = $client->withAuthentication('nonexistent_key', SecretPlacement::Bearer);

        $request = new Request('GET', self::API_URL);

        $this->expectException(SecretNotFoundException::class);
        $authenticatedClient->sendRequest($request);
    }

    #[Test]
    public function withReasonSetsAuditReason(): void
    {
        $this->vaultService
            ->method('retrieve')
            ->willReturn('secret');

        $this->innerClient
            ->method('sendRequest')
            ->willReturn(new Response(200));

        $this->auditLogService
            ->expects(self::once())
            ->method('log')
            ->willReturnCallback(function (
                string $identifier,
                string $action,
                bool $success,
                ?string $error,
                string $reason,
            ): void {
                self::assertSame('Custom audit reason', $reason);
            });

        $client = new VaultHttpClient(
            $this->vaultService,
            $this->auditLogService,
            $this->innerClient,
            secureHttpClientFactory: $this->httpClientFactory,
        );

        $authenticatedClient = $client
            ->withAuthentication('my_key', SecretPlacement::Bearer)
            ->withReason('Custom audit reason');

        $request = new Request('GET', self::API_URL);
        $authenticatedClient->sendRequest($request);
    }

    #[Test]
    public function withTimeoutReturnsNewInstanceAndLeavesOriginalUntouched(): void
    {
        $this->innerClient
            ->expects(self::once())
            ->method('sendRequest')
            ->willReturn(new Response(200));

        $client = new VaultHttpClient(
            $this->vaultService,
            $this->auditLogService,
            $this->innerClient,
            secureHttpClientFactory: $this->httpClientFactory,
        );

        $timeoutClient = $client->withTimeout(300);

        self::assertNotSame($client, $timeoutClient);
        self::assertInstanceOf(VaultHttpClient::class, $timeoutClient);

        // The original instance still sends through the injected inner client.
        $response = $client->sendRequest(new Request('GET', self::API_URL));
        self::assertSame(200, $response->getStatusCode());
    }

    #[Test]
    public function withTimeoutAppliesOverrideToInnerClientOptions(): void
    {
        $client = new VaultHttpClient(
            $this->vaultService,
            $this->auditLogService,
            $this->innerClient,
            secureHttpClientFactory: $this->httpClientFactory,
        );

        $config = $this->getInnerGuzzleConfig($client->withTimeout(300));

        self::assertSame(300, $config['timeout']);
    }

    #[Test]
    #[DataProvider('nonPositiveTimeoutProvider')]
    public function withTimeoutNonPositiveFallsBackToPlatformDefault(int $seconds): void
    {
        $client = new VaultHttpClient(
            $this->vaultService,
            $this->auditLogService,
            $this->innerClient,
            secureHttpClientFactory: $this->httpClientFactory,
        );

        $platformConfig = $this->getGuzzleConfig((new SecureHttpClientFactory(new AlwaysPublicDnsResolver()))->create());
        $config         = $this->getInnerGuzzleConfig($client->withTimeout($seconds));

        self::assertSame($platformConfig['timeout'], $config['timeout']);
    }

    /**
     * @return iterable<string, array{int}>
     */
    public static function nonPositiveTimeoutProvider(): iterable
    {
        yield 'zero' => [0];
        yield 'negative' => [-300];
    }

    #[Test]
    public function withTimeoutSurvivesSubsequentWitherCalls(): void
    {
        $client = new VaultHttpClient(
            $this->vaultService,
            $this->auditLogService,
            $this->innerClient,
            secureHttpClientFactory: $this->httpClientFactory,
        );

        $chained = $client
            ->withTimeout(300)
            ->withAuthentication('my_key', SecretPlacement::Bearer)
            ->withReason('Long-running generation');

        $config = $this->getInnerGuzzleConfig($chained);

        self::assertSame(300, $config['timeout']);
    }

    #[Test]
    public function withTimeoutPreservesAuthenticationConfiguration(): void
    {
        $client = (new VaultHttpClient(
            $this->vaultService,
            $this->auditLogService,
            $this->innerClient,
            secureHttpClientFactory: $this->httpClientFactory,
        ))
            ->withAuthentication('my_key', SecretPlacement::Bearer, ['reason' => 'API call'])
            ->withTimeout(300);

        $reflection = new ReflectionClass(VaultHttpClient::class);

        self::assertSame('my_key', $reflection->getProperty('secretIdentifier')->getValue($client));
        self::assertSame(SecretPlacement::Bearer, $reflection->getProperty('placement')->getValue($client));
        self::assertSame('API call', $reflection->getProperty('reason')->getValue($client));
    }

    #[Test]
    public function sendRequestPreservesOriginalRequestHeaders(): void
    {
        $this->vaultService
            ->method('retrieve')
            ->willReturn('token');

        $this->innerClient
            ->expects(self::once())
            ->method('sendRequest')
            ->willReturnCallback(function (RequestInterface $request): Response {
                // Original headers should be preserved
                self::assertSame(self::CONTENT_TYPE_JSON, $request->getHeaderLine('Content-Type'));
                self::assertSame('CustomAgent', $request->getHeaderLine('User-Agent'));
                // Auth header should be added
                self::assertSame('Bearer token', $request->getHeaderLine('Authorization'));

                return new Response(200);
            });

        $client = new VaultHttpClient(
            $this->vaultService,
            $this->auditLogService,
            $this->innerClient,
            secureHttpClientFactory: $this->httpClientFactory,
        );

        $authenticatedClient = $client->withAuthentication('my_key', SecretPlacement::Bearer);

        $request = new Request('POST', self::API_URL, [
            'Content-Type' => self::CONTENT_TYPE_JSON,
            'User-Agent'   => 'CustomAgent',
        ]);

        $authenticatedClient->sendRequest($request);
    }

    #[Test]
    public function auditLogsSuccessfulRequest(): void
    {
        $this->vaultService
            ->method('retrieve')
            ->willReturn('secret');

        $this->innerClient
            ->method('sendRequest')
            ->willReturn(new Response(201));

        $this->auditLogService
            ->expects(self::once())
            ->method('log')
            ->willReturnCallback(function (
                string $identifier,
                string $action,
                bool $success,
                ?string $error,
                ?string $reason,
                ?string $hashBefore,
                ?string $hashAfter,
                ?AuditContextInterface $context,
            ): void {
                self::assertSame('my_key', $identifier);
                self::assertSame('http_call', $action);
                self::assertTrue($success);
                self::assertNull($error);
                self::assertInstanceOf(HttpCallContext::class, $context);
                self::assertSame('POST', $context->method);
                self::assertSame(201, $context->statusCode);
            });

        $client = new VaultHttpClient(
            $this->vaultService,
            $this->auditLogService,
            $this->innerClient,
            secureHttpClientFactory: $this->httpClientFactory,
        );

        $authenticatedClient = $client->withAuthentication('my_key', SecretPlacement::Bearer);

        $request = new Request('POST', self::API_URL);
        $authenticatedClient->sendRequest($request);
    }

    #[Test]
    public function fluentChainingWorks(): void
    {
        $this->vaultService
            ->method('retrieve')
            ->willReturn('secret');

        $this->innerClient
            ->method('sendRequest')
            ->willReturn(new Response(200));

        $client = new VaultHttpClient(
            $this->vaultService,
            $this->auditLogService,
            $this->innerClient,
            secureHttpClientFactory: $this->httpClientFactory,
        );

        // Should be able to chain fluently
        $response = $client
            ->withAuthentication('my_key', SecretPlacement::Bearer)
            ->withReason('API call for order processing')
            ->sendRequest(new Request('GET', 'https://api.example.com'));

        self::assertSame(200, $response->getStatusCode());
    }

    #[Test]
    public function withAuthenticationInjectsBodyFieldJson(): void
    {
        $this->vaultService
            ->expects(self::atLeastOnce())
            ->method('retrieve')
            ->with('my_api_key')
            ->willReturn('secret-value');

        $this->innerClient
            ->expects(self::once())
            ->method('sendRequest')
            ->willReturnCallback(function (RequestInterface $request): Response {
                $body    = (string) $request->getBody();
                $decoded = json_decode($body, true);
                self::assertSame('secret-value', $decoded['api_key']);
                self::assertSame('existing', $decoded['field']);

                return new Response(200);
            });

        $client = new VaultHttpClient(
            $this->vaultService,
            $this->auditLogService,
            $this->innerClient,
            secureHttpClientFactory: $this->httpClientFactory,
        );

        $authenticatedClient = $client->withAuthentication('my_api_key', SecretPlacement::BodyField);

        $request = new Request('POST', self::API_URL, [
            'Content-Type' => self::CONTENT_TYPE_JSON,
        ], json_encode(['field' => 'existing']));

        $authenticatedClient->sendRequest($request);
    }

    #[Test]
    public function withAuthenticationInjectsBodyFieldFormData(): void
    {
        $this->vaultService
            ->expects(self::atLeastOnce())
            ->method('retrieve')
            ->with('my_secret')
            ->willReturn('form-secret');

        $this->innerClient
            ->expects(self::once())
            ->method('sendRequest')
            ->willReturnCallback(function (RequestInterface $request): Response {
                $body = (string) $request->getBody();
                parse_str($body, $data);
                self::assertSame('form-secret', $data['api_key']);
                self::assertSame('existing_value', $data['other_field']);

                return new Response(200);
            });

        $client = new VaultHttpClient(
            $this->vaultService,
            $this->auditLogService,
            $this->innerClient,
            secureHttpClientFactory: $this->httpClientFactory,
        );

        $authenticatedClient = $client->withAuthentication('my_secret', SecretPlacement::BodyField);

        $request = new Request('POST', self::API_URL, [
            'Content-Type' => 'application/x-www-form-urlencoded',
        ], 'other_field=existing_value');

        $authenticatedClient->sendRequest($request);
    }

    #[Test]
    public function withAuthenticationInjectsCustomBodyField(): void
    {
        $this->vaultService
            ->expects(self::atLeastOnce())
            ->method('retrieve')
            ->with('my_api_key')
            ->willReturn('secret-token');

        $this->innerClient
            ->expects(self::once())
            ->method('sendRequest')
            ->willReturnCallback(function (RequestInterface $request): Response {
                $body    = (string) $request->getBody();
                $decoded = json_decode($body, true);
                self::assertSame('secret-token', $decoded['access_token']);

                return new Response(200);
            });

        $client = new VaultHttpClient(
            $this->vaultService,
            $this->auditLogService,
            $this->innerClient,
            secureHttpClientFactory: $this->httpClientFactory,
        );

        $authenticatedClient = $client->withAuthentication(
            'my_api_key',
            SecretPlacement::BodyField,
            ['bodyField' => 'access_token'],
        );

        $request = new Request('POST', self::API_URL, [
            'Content-Type' => self::CONTENT_TYPE_JSON,
        ], '{}');

        $authenticatedClient->sendRequest($request);
    }

    /**
     * A JSON request body that decodes to a list (not an object) cannot carry a
     * named secret field. The old code did `$data[$field] = ...` on the list,
     * silently reshaping it into a mixed-key structure. Reject it deterministically.
     */
    #[Test]
    public function injectBodyFieldRejectsJsonArrayBody(): void
    {
        $this->vaultService
            ->expects(self::atLeastOnce())
            ->method('retrieve')
            ->with('my_api_key')
            ->willReturn('secret-value');

        // The malformed body must be rejected BEFORE any HTTP call is made.
        $this->innerClient
            ->expects(self::never())
            ->method('sendRequest');

        $client = new VaultHttpClient(
            $this->vaultService,
            $this->auditLogService,
            $this->innerClient,
            secureHttpClientFactory: $this->httpClientFactory,
        );

        $authenticatedClient = $client->withAuthentication('my_api_key', SecretPlacement::BodyField);

        $request = new Request('POST', self::API_URL, [
            'Content-Type' => self::CONTENT_TYPE_JSON,
        ], json_encode([1, 2, 3]));

        $this->expectException(VaultException::class);
        $this->expectExceptionMessageToContain(self::NON_OBJECT_BODY_MESSAGE);

        $authenticatedClient->sendRequest($request);
    }

    /**
     * The list guard behind the leading-token check. A body of `[1,2,3]` never
     * reaches it — it is rejected for not starting with `{` — so the only way
     * to exercise the guard is the case its own comment describes: an object
     * whose keys are the consecutive numeric strings PHP decodes back into a
     * list. Injecting a named field there would re-encode a reshaped
     * structure, which is why it is refused rather than silently accepted.
     */
    #[Test]
    public function injectBodyFieldRejectsJsonObjectThatDecodesToAList(): void
    {
        $this->vaultService
            ->expects(self::atLeastOnce())
            ->method('retrieve')
            ->with('my_api_key')
            ->willReturn('secret-value');

        $this->innerClient
            ->expects(self::never())
            ->method('sendRequest');

        $client = new VaultHttpClient(
            $this->vaultService,
            $this->auditLogService,
            $this->innerClient,
            secureHttpClientFactory: $this->httpClientFactory,
        );

        $authenticatedClient = $client->withAuthentication('my_api_key', SecretPlacement::BodyField);

        $request = new Request('POST', self::API_URL, [
            'Content-Type' => self::CONTENT_TYPE_JSON,
        ], '{"0":"a","1":"b"}');

        $this->expectException(VaultException::class);
        $this->expectExceptionMessageToContain(self::NON_OBJECT_BODY_MESSAGE);

        $authenticatedClient->sendRequest($request);
    }

    /**
     * The two body-field refusals carry distinct codes, and a consumer that
     * wants to tell "not an object" from "not parseable" has nothing else to
     * match on — the messages are prose. Pin both.
     *
     * @return iterable<string, array{0: string, 1: int}>
     */
    public static function bodyFieldRefusalCodeProvider(): iterable
    {
        yield 'not an object' => ['[1,2,3]', 1735858524];
        yield 'not valid json' => ['{"broken": ', 1781076764];
    }

    #[Test]
    #[DataProvider('bodyFieldRefusalCodeProvider')]
    public function injectBodyFieldRefusalsCarryTheirDistinctCode(string $body, int $expectedCode): void
    {
        $this->vaultService
            ->expects(self::atLeastOnce())
            ->method('retrieve')
            ->with('my_api_key')
            ->willReturn('secret-value');

        $client = new VaultHttpClient(
            $this->vaultService,
            $this->auditLogService,
            $this->innerClient,
            secureHttpClientFactory: $this->httpClientFactory,
        );

        $authenticatedClient = $client->withAuthentication('my_api_key', SecretPlacement::BodyField);

        $request = new Request('POST', self::API_URL, [
            'Content-Type' => self::CONTENT_TYPE_JSON,
        ], $body);

        try {
            $authenticatedClient->sendRequest($request);
            self::fail('Expected the body-field injection to be refused.');
        } catch (VaultException $exception) {
            self::assertSame($expectedCode, $exception->getCode());
        }
    }

    /**
     * A scalar JSON body (`"value"`, `42`, `true`) is even worse — the old
     * `$data[$field] = ...` on a string/int would fatally error after the
     * secret was already retrieved. Reject it with a clear exception instead.
     */
    #[Test]
    public function injectBodyFieldRejectsJsonScalarBody(): void
    {
        $this->vaultService
            ->expects(self::atLeastOnce())
            ->method('retrieve')
            ->with('my_api_key')
            ->willReturn('secret-value');

        $this->innerClient
            ->expects(self::never())
            ->method('sendRequest');

        $client = new VaultHttpClient(
            $this->vaultService,
            $this->auditLogService,
            $this->innerClient,
            secureHttpClientFactory: $this->httpClientFactory,
        );

        $authenticatedClient = $client->withAuthentication('my_api_key', SecretPlacement::BodyField);

        $request = new Request('POST', self::API_URL, [
            'Content-Type' => self::CONTENT_TYPE_JSON,
        ], json_encode('just-a-string'));

        $this->expectException(VaultException::class);
        $this->expectExceptionMessageToContain(self::NON_OBJECT_BODY_MESSAGE);

        $authenticatedClient->sendRequest($request);
    }

    /**
     * An empty JSON array body (`[]`) decodes to the same PHP value as `{}`,
     * so it used to slip through the list guard and get silently reshaped
     * into an object once the secret field was assigned. The leading-token
     * check (`{`) must reject it deterministically before any HTTP call.
     */
    #[Test]
    public function injectBodyFieldRejectsEmptyJsonArrayBody(): void
    {
        $this->vaultService
            ->expects(self::atLeastOnce())
            ->method('retrieve')
            ->with('my_api_key')
            ->willReturn('secret-value');

        $this->innerClient
            ->expects(self::never())
            ->method('sendRequest');

        $client = new VaultHttpClient(
            $this->vaultService,
            $this->auditLogService,
            $this->innerClient,
            secureHttpClientFactory: $this->httpClientFactory,
        );

        $authenticatedClient = $client->withAuthentication('my_api_key', SecretPlacement::BodyField);

        $request = new Request('POST', self::API_URL, [
            'Content-Type' => self::CONTENT_TYPE_JSON,
        ], '[]');

        $this->expectException(VaultException::class);
        $this->expectExceptionMessageToContain(self::NON_OBJECT_BODY_MESSAGE);

        $authenticatedClient->sendRequest($request);
    }

    /**
     * Behavioural change guard: a syntactically INVALID JSON body used to be
     * silently coerced to `[]` (`json_decode(...) ?: []`), so the request went
     * out as `{"field":"secret"}` and the caller's original payload was
     * dropped. Now it must be rejected before any HTTP call — with the
     * explicit malformed-JSON message, not the generic non-object one.
     */
    #[Test]
    public function injectBodyFieldRejectsMalformedJsonBody(): void
    {
        $this->vaultService
            ->expects(self::atLeastOnce())
            ->method('retrieve')
            ->with('my_api_key')
            ->willReturn('secret-value');

        $this->innerClient
            ->expects(self::never())
            ->method('sendRequest');

        $client = new VaultHttpClient(
            $this->vaultService,
            $this->auditLogService,
            $this->innerClient,
            secureHttpClientFactory: $this->httpClientFactory,
        );

        $authenticatedClient = $client->withAuthentication('my_api_key', SecretPlacement::BodyField);

        $request = new Request('POST', self::API_URL, [
            'Content-Type' => self::CONTENT_TYPE_JSON,
        ], '{"broken": ');

        $this->expectException(VaultException::class);
        $this->expectExceptionMessageToContain('request body is not valid JSON');

        $authenticatedClient->sendRequest($request);
    }

    #[Test]
    public function auditLogsFailedRequest(): void
    {
        $this->vaultService
            ->method('retrieve')
            ->willReturn('secret');

        $clientException = new class ('Connection failed') extends Exception implements ClientExceptionInterface {};

        $this->innerClient
            ->method('sendRequest')
            ->willThrowException($clientException);

        $this->auditLogService
            ->expects(self::once())
            ->method('log')
            ->willReturnCallback(function (
                string $identifier,
                string $action,
                bool $success,
                ?string $error,
            ): void {
                self::assertSame('my_key', $identifier);
                self::assertSame('http_call', $action);
                self::assertFalse($success);
                self::assertSame('Connection failed', $error);
            });

        $client = new VaultHttpClient(
            $this->vaultService,
            $this->auditLogService,
            $this->innerClient,
            secureHttpClientFactory: $this->httpClientFactory,
        );

        $authenticatedClient = $client->withAuthentication('my_key', SecretPlacement::Bearer);

        $request = new Request('GET', self::API_URL);

        $this->expectException(ClientExceptionInterface::class);
        $authenticatedClient->sendRequest($request);
    }

    /**
     * The OAuth send path had no assertion on what it actually puts on the
     * wire. Both halves are load-bearing and neither is observable from the
     * `withOAuth()` construction tests: the header must be exactly
     * `Bearer <token>` — a bare token, or the scheme without the token, is a
     * request the API rejects or one that leaks nothing but also authenticates
     * nothing — and the audit row must name the OAuth client-id secret under
     * the `oauth2:` prefix, which is what separates an OAuth call from a
     * static-secret call in the audit trail.
     */
    #[Test]
    public function oauthSendSetsBearerHeaderAndAuditsUnderTheOauth2Identifier(): void
    {
        $tokenResponseBody = $this->createMock(StreamInterface::class);
        $tokenResponseBody->method('__toString')->willReturn(json_encode([
            'access_token' => 'issued-access-token',
            'token_type'   => 'Bearer',
            'expires_in'   => 3600,
        ], JSON_THROW_ON_ERROR));

        $tokenResponse = $this->createMock(ResponseInterface::class);
        $tokenResponse->method('getStatusCode')->willReturn(200);
        $tokenResponse->method('getBody')->willReturn($tokenResponseBody);

        $tokenEndpointClient = $this->createMock(ClientInterface::class);
        $tokenEndpointClient->method('sendRequest')->willReturn($tokenResponse);

        $this->vaultService
            ->method('retrieve')
            ->willReturnCallback(fn (string $id): ?string => match ($id) {
                'oauth_client_id'     => 'my-client-id',
                'oauth_client_secret' => 'my-client-secret',
                default               => null,
            });

        $this->auditLogService
            ->expects(self::once())
            ->method('log')
            ->with('oauth2:oauth_client_id');

        $this->innerClient
            ->expects(self::once())
            ->method('sendRequest')
            ->willReturnCallback(function (RequestInterface $request): Response {
                self::assertSame(
                    'Bearer issued-access-token',
                    $request->getHeaderLine('Authorization'),
                );

                return new Response(200);
            });

        $client = new VaultHttpClient(
            $this->vaultService,
            $this->auditLogService,
            $this->innerClient,
            oauthManager: new OAuthTokenManager(
                $this->vaultService,
                $tokenEndpointClient,
                new SecureHttpClientFactory(new AlwaysPublicDnsResolver()),
            ),
            secureHttpClientFactory: $this->httpClientFactory,
        );

        $oauthClient = $client->withOAuth(OAuthConfig::clientCredentials(
            tokenEndpoint: self::TOKEN_ENDPOINT,
            clientIdSecret: 'oauth_client_id',
            clientSecretSecret: 'oauth_client_secret',
        ));

        $oauthClient->sendRequest(new Request('GET', self::API_URL));
    }

    #[Test]
    public function withOAuthReturnsNewInstance(): void
    {
        $client = new VaultHttpClient(
            $this->vaultService,
            $this->auditLogService,
            $this->innerClient,
            secureHttpClientFactory: $this->httpClientFactory,
        );

        $oauthConfig = OAuthConfig::clientCredentials(
            tokenEndpoint: self::TOKEN_ENDPOINT,
            clientIdSecret: 'oauth/client-id',
            clientSecretSecret: 'oauth/client-secret',
        );

        $oauthClient = $client->withOAuth($oauthConfig);

        self::assertNotSame($client, $oauthClient);
        self::assertInstanceOf(VaultHttpClient::class, $oauthClient);
    }

    #[Test]
    public function withOAuthReasonCanBeCustomized(): void
    {
        $client = new VaultHttpClient(
            $this->vaultService,
            $this->auditLogService,
            $this->innerClient,
            secureHttpClientFactory: $this->httpClientFactory,
        );

        $oauthConfig = OAuthConfig::clientCredentials(
            tokenEndpoint: self::TOKEN_ENDPOINT,
            clientIdSecret: 'oauth/client-id',
            clientSecretSecret: 'oauth/client-secret',
        );

        $oauthClient = $client->withOAuth($oauthConfig, 'Custom OAuth reason');

        self::assertInstanceOf(VaultHttpClient::class, $oauthClient);
    }

    #[Test]
    public function sendRequestWithoutAuthenticationPassesUnmodified(): void
    {
        $this->innerClient
            ->expects(self::once())
            ->method('sendRequest')
            ->willReturnCallback(function (RequestInterface $request): Response {
                // No Authorization header should be added
                self::assertFalse($request->hasHeader('Authorization'));
                self::assertFalse($request->hasHeader('X-API-Key'));

                return new Response(200);
            });

        $client = new VaultHttpClient(
            $this->vaultService,
            $this->auditLogService,
            $this->innerClient,
            secureHttpClientFactory: $this->httpClientFactory,
        );

        $request  = new Request('GET', self::API_URL);
        $response = $client->sendRequest($request);

        self::assertSame(200, $response->getStatusCode());
    }

    #[Test]
    public function auditLogShowsNoneWhenNoAuthentication(): void
    {
        $this->innerClient
            ->method('sendRequest')
            ->willReturn(new Response(200));

        $this->auditLogService
            ->expects(self::once())
            ->method('log')
            ->willReturnCallback(function (
                string $identifier,
                string $action,
            ): void {
                self::assertSame('none', $identifier);
                self::assertSame('http_call', $action);
            });

        $client = new VaultHttpClient(
            $this->vaultService,
            $this->auditLogService,
            $this->innerClient,
            secureHttpClientFactory: $this->httpClientFactory,
        );

        $request = new Request('GET', self::API_URL);
        $client->sendRequest($request);
    }

    #[Test]
    public function withAuthenticationDefaultHeaderNameForHeaderPlacement(): void
    {
        $this->vaultService
            ->expects(self::atLeastOnce())
            ->method('retrieve')
            ->with('my_api_key')
            ->willReturn('header-secret');

        $this->innerClient
            ->expects(self::once())
            ->method('sendRequest')
            ->willReturnCallback(function (RequestInterface $request): Response {
                // Default header name should be X-API-Key
                self::assertSame('header-secret', $request->getHeaderLine('X-API-Key'));

                return new Response(200);
            });

        $client = new VaultHttpClient(
            $this->vaultService,
            $this->auditLogService,
            $this->innerClient,
            secureHttpClientFactory: $this->httpClientFactory,
        );

        // Header placement without custom headerName
        $authenticatedClient = $client->withAuthentication('my_api_key', SecretPlacement::Header);

        $request = new Request('GET', self::API_URL);
        $authenticatedClient->sendRequest($request);
    }

    #[Test]
    public function withAuthenticationInjectsBodyFieldWithEmptyBody(): void
    {
        $this->vaultService
            ->expects(self::atLeastOnce())
            ->method('retrieve')
            ->with('my_api_key')
            ->willReturn('secret-value');

        $this->innerClient
            ->expects(self::once())
            ->method('sendRequest')
            ->willReturnCallback(function (RequestInterface $request): Response {
                $body    = (string) $request->getBody();
                $decoded = json_decode($body, true);
                self::assertSame('secret-value', $decoded['api_key']);

                return new Response(200);
            });

        $client = new VaultHttpClient(
            $this->vaultService,
            $this->auditLogService,
            $this->innerClient,
            secureHttpClientFactory: $this->httpClientFactory,
        );

        $authenticatedClient = $client->withAuthentication('my_api_key', SecretPlacement::BodyField);

        // JSON request with empty body
        $request = new Request('POST', self::API_URL, [
            'Content-Type' => self::CONTENT_TYPE_JSON,
        ], '');

        $authenticatedClient->sendRequest($request);
    }

    #[Test]
    public function withAuthenticationInjectsBodyFieldWithEmptyFormData(): void
    {
        $this->vaultService
            ->expects(self::atLeastOnce())
            ->method('retrieve')
            ->with('my_api_key')
            ->willReturn('form-secret');

        $this->innerClient
            ->expects(self::once())
            ->method('sendRequest')
            ->willReturnCallback(function (RequestInterface $request): Response {
                $body = (string) $request->getBody();
                parse_str($body, $data);
                self::assertSame('form-secret', $data['api_key']);

                return new Response(200);
            });

        $client = new VaultHttpClient(
            $this->vaultService,
            $this->auditLogService,
            $this->innerClient,
            secureHttpClientFactory: $this->httpClientFactory,
        );

        $authenticatedClient = $client->withAuthentication('my_api_key', SecretPlacement::BodyField);

        // Form request with empty body
        $request = new Request('POST', self::API_URL, [
            'Content-Type' => 'application/x-www-form-urlencoded',
        ], '');

        $authenticatedClient->sendRequest($request);
    }

    #[Test]
    public function sendRequestThrowsForUnsupportedUriScheme(): void
    {
        $client = new VaultHttpClient(
            $this->vaultService,
            $this->auditLogService,
            $this->innerClient,
            secureHttpClientFactory: $this->httpClientFactory,
        );

        $request = new Request('GET', 'ftp://files.example.com/data');

        $this->expectException(VaultException::class);
        $this->expectExceptionMessageMatches('/Unsupported URI scheme/');

        $client->sendRequest($request);
    }

    #[Test]
    public function sendRequestThrowsForFileScheme(): void
    {
        $client = new VaultHttpClient(
            $this->vaultService,
            $this->auditLogService,
            $this->innerClient,
            secureHttpClientFactory: $this->httpClientFactory,
        );

        $request = new Request('GET', 'file:///etc/passwd');

        $this->expectException(VaultException::class);

        $client->sendRequest($request);
    }

    #[Test]
    public function sendRequestThrowsWhenHostNotInAllowList(): void
    {
        $GLOBALS['TYPO3_CONF_VARS']['HTTP']['allowed_hosts'] = ['trusted.example.com'];

        try {
            $client = new VaultHttpClient(
                $this->vaultService,
                $this->auditLogService,
                $this->innerClient,
                secureHttpClientFactory: $this->httpClientFactory,
            );

            $request = new Request('GET', self::UNTRUSTED_URL);

            $this->expectException(VaultException::class);
            $this->expectExceptionMessageMatches('/not in the allowed hosts list/');

            $client->sendRequest($request);
        } finally {
            unset($GLOBALS['TYPO3_CONF_VARS']['HTTP']['allowed_hosts']);
        }
    }

    #[Test]
    public function sendRequestAllowsWildcardHostMatch(): void
    {
        $GLOBALS['TYPO3_CONF_VARS']['HTTP']['allowed_hosts'] = ['*.example.com'];

        try {
            $this->innerClient
                ->expects(self::once())
                ->method('sendRequest')
                ->willReturn(new Response(200));

            $client = new VaultHttpClient(
                $this->vaultService,
                $this->auditLogService,
                $this->innerClient,
                secureHttpClientFactory: $this->httpClientFactory,
            );

            $request  = new Request('GET', self::API_URL);
            $response = $client->sendRequest($request);

            self::assertSame(200, $response->getStatusCode());
        } finally {
            unset($GLOBALS['TYPO3_CONF_VARS']['HTTP']['allowed_hosts']);
        }
    }

    // =========================================================================
    // Characterization of the three refusals that happen before the send
    //
    // Written BEFORE those refusals were audited and unchanged since: an audit
    // row is additive, and what a caller receives must be byte-for-byte the
    // exception it received before. Each pins the concrete class, the code and
    // the exact message. The rows themselves are asserted separately, below.
    // =========================================================================

    #[Test]
    public function sendRequestRefusesAnUnsupportedSchemeWithAnUnchangedException(): void
    {
        $this->innerClient->expects(self::never())->method('sendRequest');

        $client = new VaultHttpClient(
            $this->vaultService,
            $this->auditLogService,
            $this->innerClient,
            secureHttpClientFactory: $this->httpClientFactory,
        );

        try {
            $client->sendRequest(new Request('GET', 'ftp://files.example.com/data'));
            self::fail('Expected the scheme guard to refuse an ftp:// URI.');
        } catch (VaultException $e) {
            self::assertSame(VaultException::class, $e::class);
            self::assertSame(1735858523, $e->getCode());
            self::assertSame(
                'Unsupported URI scheme "ftp"; only https and http are allowed',
                $e->getMessage(),
            );
        }
    }

    #[Test]
    public function sendRequestRefusesAHostOutsideTheAllowlistWithAnUnchangedException(): void
    {
        $GLOBALS['TYPO3_CONF_VARS']['HTTP']['allowed_hosts'] = ['trusted.example.com'];

        try {
            $this->innerClient->expects(self::never())->method('sendRequest');

            $client = new VaultHttpClient(
                $this->vaultService,
                $this->auditLogService,
                $this->innerClient,
                secureHttpClientFactory: $this->httpClientFactory,
            );

            try {
                $client->sendRequest(new Request('GET', self::UNTRUSTED_URL));
                self::fail(self::ALLOWLIST_REFUSAL_EXPECTED);
            } catch (VaultException $e) {
                self::assertSame(VaultException::class, $e::class);
                self::assertSame(1735858522, $e->getCode());
                self::assertSame(
                    'Host "untrusted.other.com" is not in the allowed hosts list',
                    $e->getMessage(),
                );
            }
        } finally {
            unset($GLOBALS['TYPO3_CONF_VARS']['HTTP']['allowed_hosts']);
        }
    }

    #[Test]
    public function sendRequestRefusesAMissingSecretWithAnUnchangedException(): void
    {
        $this->vaultService
            ->method('retrieve')
            ->willReturn(null);

        $this->innerClient->expects(self::never())->method('sendRequest');

        $client = new VaultHttpClient(
            $this->vaultService,
            $this->auditLogService,
            $this->innerClient,
            secureHttpClientFactory: $this->httpClientFactory,
        );

        try {
            $client
                ->withAuthentication('nonexistent_key', SecretPlacement::Bearer)
                ->sendRequest(new Request('GET', self::API_URL));
            self::fail('Expected the missing secret to refuse the send.');
        } catch (SecretNotFoundException $e) {
            // The catch type is half the assertion: a different exception class
            // would leave this block unentered and hit the fail() above.
            self::assertSame(1735858521, $e->getCode());
            self::assertSame('nonexistent_key', $e->getMessage());
        }
    }

    // =========================================================================
    // The audit rows those three refusals now leave
    // =========================================================================

    #[Test]
    public function aRefusedSchemeIsAuditedAsAFailedHttpCall(): void
    {
        // Somebody tried `file://` is exactly the row an operator goes looking
        // for, and the scheme reaches the log only through this message:
        // HttpCallContext records method, host, path and status, not the scheme.
        $rows = [];
        $this->recordAuditRows($rows);

        $client = new VaultHttpClient(
            $this->vaultService,
            $this->auditLogService,
            $this->innerClient,
            secureHttpClientFactory: $this->httpClientFactory,
        );

        try {
            $client->sendRequest(new Request('GET', 'file:///etc/passwd'));
            self::fail('Expected the scheme guard to refuse a file:// URI.');
        } catch (VaultException) {
            // Expected: the call above throws; if it does not, self::fail() fails the test.
        }

        self::assertSame(
            [[
                'http_call',
                false,
                'Request refused before any secret was read: unsupported URI scheme "file"',
            ]],
            $rows,
        );
    }

    #[Test]
    public function aRefusedHostIsAuditedAsAFailedHttpCall(): void
    {
        $GLOBALS['TYPO3_CONF_VARS']['HTTP']['allowed_hosts'] = ['trusted.example.com'];

        try {
            $rows = [];
            $this->recordAuditRows($rows);

            $client = new VaultHttpClient(
                $this->vaultService,
                $this->auditLogService,
                $this->innerClient,
                secureHttpClientFactory: $this->httpClientFactory,
            );

            try {
                $client->sendRequest(new Request('GET', self::UNTRUSTED_URL));
                self::fail(self::ALLOWLIST_REFUSAL_EXPECTED);
            } catch (VaultException) {
                // Expected: the call above throws; if it does not, self::fail() fails the test.
            }

            self::assertSame(
                [[
                    'http_call',
                    false,
                    'Request refused before any secret was read: host is not in the allowed hosts list',
                ]],
                $rows,
            );
        } finally {
            unset($GLOBALS['TYPO3_CONF_VARS']['HTTP']['allowed_hosts']);
        }
    }

    #[Test]
    public function aFailedCredentialInjectionIsAuditedAsAFailedHttpCall(): void
    {
        $this->vaultService
            ->method('retrieve')
            ->willReturn(null);

        $rows     = [];
        $contexts = [];
        $this->auditLogService
            ->expects(self::once())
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
                ) use (&$rows, &$contexts): void {
                    $rows[]     = [$action, $success, $error];
                    $contexts[] = $context;
                },
            );

        $client = new VaultHttpClient(
            $this->vaultService,
            $this->auditLogService,
            $this->innerClient,
            secureHttpClientFactory: $this->httpClientFactory,
        );

        try {
            $client
                ->withAuthentication('nonexistent_key', SecretPlacement::Bearer)
                ->sendRequest(new Request('POST', self::API_URL));
            self::fail('Expected the missing secret to refuse the send.');
        } catch (SecretNotFoundException) {
            // Expected: the call above throws; if it does not, self::fail() fails the test.
        }

        self::assertCount(1, $rows);
        self::assertSame('http_call', $rows[0][0]);
        self::assertFalse($rows[0][1]);
        self::assertSame(
            'Credential injection failed; nothing was sent: nonexistent_key',
            $rows[0][2],
        );

        // Status 0 says "nothing came back", which is the whole point of the
        // row: the request was never sent. A real status here would read as a
        // completed call in every count over the log.
        self::assertInstanceOf(HttpCallContext::class, $contexts[0]);
        self::assertSame(
            [
                'method'      => 'POST',
                'host'        => 'api.example.com',
                'path'        => '/data',
                'status_code' => 0,
            ],
            $contexts[0]->toArray(),
        );
    }

    #[Test]
    public function theRefusalRowCarriesTheRequestItRefused(): void
    {
        // The row has to be findable by what was attempted, or "who tried to
        // reach a host nobody approved?" is unanswerable from the log.
        $GLOBALS['TYPO3_CONF_VARS']['HTTP']['allowed_hosts'] = ['trusted.example.com'];

        try {
            $context = null;
            $this->auditLogService
                ->expects(self::once())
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
                        ?AuditContextInterface $auditContext = null,
                    ) use (&$context): void {
                        $context = $auditContext;
                    },
                );

            $client = new VaultHttpClient(
                $this->vaultService,
                $this->auditLogService,
                $this->innerClient,
                secureHttpClientFactory: $this->httpClientFactory,
            );

            try {
                $client->sendRequest(new Request('POST', self::UNTRUSTED_URL));
                self::fail(self::ALLOWLIST_REFUSAL_EXPECTED);
            } catch (VaultException) {
                // Expected: the call above throws; if it does not, self::fail() fails the test.
            }

            self::assertInstanceOf(HttpCallContext::class, $context);
            self::assertSame(
                [
                    'method'      => 'POST',
                    'host'        => 'untrusted.other.com',
                    'path'        => '/data',
                    'status_code' => 0,
                ],
                $context->toArray(),
            );
        } finally {
            unset($GLOBALS['TYPO3_CONF_VARS']['HTTP']['allowed_hosts']);
        }
    }

    #[Test]
    public function withReasonPreservesOtherConfiguration(): void
    {
        $this->vaultService
            ->method('retrieve')
            ->willReturn('secret');

        $this->innerClient
            ->method('sendRequest')
            ->willReturn(new Response(200));

        $this->auditLogService
            ->expects(self::once())
            ->method('log')
            ->willReturnCallback(function (
                string $identifier,
                string $action,
                bool $success,
                ?string $error,
                string $reason,
            ): void {
                self::assertSame('my_key', $identifier);
                self::assertSame('Updated reason', $reason);
            });

        $client = new VaultHttpClient(
            $this->vaultService,
            $this->auditLogService,
            $this->innerClient,
            secureHttpClientFactory: $this->httpClientFactory,
        );

        // Chain withAuthentication and withReason
        $authenticatedClient = $client
            ->withAuthentication('my_key', SecretPlacement::Bearer)
            ->withReason('Updated reason');

        $request = new Request('GET', self::API_URL);
        $authenticatedClient->sendRequest($request);
    }

    /**
     * Regression guard: the OAuth token manager (and therefore its token
     * cache) MUST survive `withAuthentication()` / `withOAuth()` /
     * `withReason()` clones.
     *
     * Before the fix, every clone built a fresh `OAuthTokenManager` via
     * `new self(...)` in the constructor — meaning each fluent chain
     * re-hit the IdP for a new token, plus extra audit-log writes and
     * `client_secret` decryptions. Reflection-based identity check is
     * the most robust assertion: even if a future caching change moves
     * tokens elsewhere, the manager instance equality still proves the
     * with-clones share state.
     */
    #[Test]
    public function oauthManagerSurvivesWithAuthenticationWithOAuthAndWithReasonClones(): void
    {
        $client = new VaultHttpClient(
            $this->vaultService,
            $this->auditLogService,
            $this->innerClient,
            secureHttpClientFactory: $this->httpClientFactory,
        );

        $originalManager = $this->extractOAuthManager($client);

        $afterAuth  = $client->withAuthentication('my_key', SecretPlacement::Bearer);
        $afterOAuth = $client->withOAuth(OAuthConfig::clientCredentials(
            tokenEndpoint: self::TOKEN_ENDPOINT,
            clientIdSecret: 'cid',
            clientSecretSecret: 'csec',
        ));
        $afterReason = $afterAuth->withReason('updated');
        $afterChain  = $afterOAuth->withReason('chained');

        self::assertSame(
            $originalManager,
            $this->extractOAuthManager($afterAuth),
            'withAuthentication() must forward the same OAuthTokenManager',
        );
        self::assertSame(
            $originalManager,
            $this->extractOAuthManager($afterOAuth),
            'withOAuth() must forward the same OAuthTokenManager',
        );
        self::assertSame(
            $originalManager,
            $this->extractOAuthManager($afterReason),
            'withReason() (after withAuthentication) must forward the same OAuthTokenManager',
        );
        self::assertSame(
            $originalManager,
            $this->extractOAuthManager($afterChain),
            'withReason() (after withOAuth) must forward the same OAuthTokenManager — token cache is dead if this fails',
        );
    }

    #[Test]
    public function withPinnedAddressesReplacesASuppliedClientAndLeavesTheOriginalAlone(): void
    {
        $client = new VaultHttpClient(
            $this->vaultService,
            $this->auditLogService,
            $this->innerClient,
            secureHttpClientFactory: $this->httpClientFactory,
        );

        $pinned = $client->withPinnedAddresses('api.example.com', ['93.184.216.34']);

        self::assertNotSame($client, $pinned);
        self::assertFalse($client->supportsStreaming(), 'Control: a supplied client stays the one that sends.');
        self::assertTrue(
            $pinned->supportsStreaming(),
            'Only a client built from the pinned factory carries the pin, so the supplied one is replaced.',
        );
        self::assertSame(
            $this->extractOAuthManager($client),
            $this->extractOAuthManager($pinned),
            'The token cache is forwarded.',
        );
    }

    #[Test]
    public function aPinnedPrivateAddressIsRefusedByTheHostGateBeforeAnySecretIsRead(): void
    {
        $this->vaultService->expects(self::never())->method('retrieve');
        $rows = [];
        $this->recordAuditRows($rows);

        $client = (new VaultHttpClient(
            $this->vaultService,
            $this->auditLogService,
            secureHttpClientFactory: $this->httpClientFactory,
        ))
            ->withAuthentication('api_token')
            ->withPinnedAddresses('api.example.com', ['10.0.0.5']);

        try {
            $client->sendRequest(new Request('GET', 'https://api.example.com/data'));
            self::fail('The pinned private address must fail the host gate.');
        } catch (VaultException $e) {
            self::assertStringContainsString('allowed hosts', $e->getMessage());
        }

        self::assertSame(
            [['http_call', false, 'Request refused before any secret was read: host is not in the allowed hosts list']],
            $rows,
        );
    }

    #[Test]
    public function anInvalidPinIsRefusedBeforeAnyClientIsBuilt(): void
    {
        $client = new VaultHttpClient(
            $this->vaultService,
            $this->auditLogService,
            secureHttpClientFactory: $this->httpClientFactory,
        );

        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionCode(1794317202);

        $client->withPinnedAddresses('api.example.com', ['api.example.com']);
    }

    /**
     * Record every audit row as `[action, success, errorMessage]`.
     *
     * @param list<array{0: string, 1: bool, 2: ?string}> $rows
     *
     * @param-out list<array{0: string, 1: bool, 2: ?string}> $rows
     */
    private function recordAuditRows(array &$rows): void
    {
        $this->auditLogService
            ->expects(self::once())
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
                    $rows[] = [$action, $success, $error];
                },
            );
    }

    /**
     * Read the request-option configuration of the inner Guzzle client that
     * withTimeout() bakes into a VaultHttpClient instance.
     *
     * @return array<string, mixed>
     */
    private function getInnerGuzzleConfig(VaultHttpClient $client): array
    {
        $inner = (new ReflectionClass(VaultHttpClient::class))
            ->getProperty('innerClient')
            ->getValue($client);

        self::assertInstanceOf(ClientInterface::class, $inner);

        return $this->getGuzzleConfig($inner);
    }

    private function extractOAuthManager(VaultHttpClient $client): OAuthTokenManager
    {
        $property = (new ReflectionClass(VaultHttpClient::class))->getProperty('oauthManager');
        $value    = $property->getValue($client);
        self::assertInstanceOf(OAuthTokenManager::class, $value);

        return $value;
    }
}
