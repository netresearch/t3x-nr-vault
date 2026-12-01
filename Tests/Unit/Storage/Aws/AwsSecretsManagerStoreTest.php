<?php

/*
 * Copyright (c) 2025-2026 Netresearch DTT GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Storage\Aws;

use GuzzleHttp\Client;
use GuzzleHttp\Exception\ConnectException;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Middleware;
use GuzzleHttp\Psr7\Request;
use GuzzleHttp\Psr7\Response;
use Netresearch\NrVault\Configuration\Dto\AwsSecretsConfig;
use Netresearch\NrVault\Configuration\ExtensionConfigurationInterface;
use Netresearch\NrVault\Exception\AwsSecretsManagerException;
use Netresearch\NrVault\Storage\Aws\AwsClientFactory;
use Netresearch\NrVault\Storage\Aws\AwsRestoreOutcome;
use Netresearch\NrVault\Storage\Aws\AwsSecretsManagerStore;
use Netresearch\NrVault\Tests\Unit\TestCase;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Psr\Http\Message\RequestInterface;
use Psr\Log\AbstractLogger;
use Psr\Log\LoggerInterface;
use Stringable;
use Throwable;

use function array_slice;
use function count;
use function is_string;

/**
 * The store against the real SDK, with the HTTP exchange scripted. The client
 * is built the way production builds it: `http_errors` off, as the hardened
 * factory does, so a rejected request only reaches the store as an error when
 * the SDK is told to treat statuses as errors.
 *
 * The conditional rollback (#567) runs against a stateful fake of one secret
 * instead ({@see FakeSecretsManagerSecret}), which follows the AWS API
 * reference; it is not verified against AWS itself.
 */
#[CoversClass(AwsSecretsManagerStore::class)]
#[AllowMockObjectsWithoutExpectations]
final class AwsSecretsManagerStoreTest extends TestCase
{
    use AccessKeyFixtures;

    private const SECRET_KEY = 'unit-test-secret-access-key-value';

    private const SECRET_NAME = 'typo3/api_key';

    private const OTHER_VERSION = '77777777-0000-4000-8000-777777777777';

    private const SECRET_STRING = '{"k":"v"}';

    private const NOTHING_WRITTEN = 'nothing was written';

    /** @var list<array{string, string, array<array-key, mixed>}> */
    private array $logged = [];

    /** @var list<RequestInterface> */
    private array $requests = [];

    /** @var list<int> */
    private array $sleeps = [];

    private LoggerInterface $logger;

    protected function setUp(): void
    {
        parent::setUp();

        $this->requests = [];
        $this->sleeps   = [];
        $this->logged   = [];
        $this->logger   = self::createStub(LoggerInterface::class);
        putenv('NR_VAULT_AWS_ACCESS_KEY_ID=' . self::akia('UNITTESTKEY00001'));
        putenv('NR_VAULT_AWS_SECRET_ACCESS_KEY=' . self::SECRET_KEY);
    }

    protected function tearDown(): void
    {
        putenv('NR_VAULT_AWS_ACCESS_KEY_ID');
        putenv('NR_VAULT_AWS_SECRET_ACCESS_KEY');

        parent::tearDown();
    }

    #[Test]
    public function readReturnsTheStoredFieldsAndSignsWithTheConfiguredKey(): void
    {
        $store = $this->store($this->json(200, ['Name' => self::SECRET_NAME, 'SecretString' => self::SECRET_STRING]));

        self::assertSame(['k' => 'v'], $store->read('api_key'));

        self::assertSame('secretsmanager.GetSecretValue', $this->request(0)->getHeaderLine('X-Amz-Target'));
        self::assertSame(['SecretId' => self::SECRET_NAME], $this->bodyOf(0));
        self::assertStringContainsString('Credential=' . self::akia('UNITTESTKEY00001') . '/', $this->request(0)->getHeaderLine('Authorization'));
        self::assertStringNotContainsString(self::SECRET_KEY, $this->request(0)->getHeaderLine('Authorization'));
    }

    #[Test]
    public function readReturnsNullForASecretThatDoesNotExist(): void
    {
        $store = $this->store($this->awsError(400, 'ResourceNotFoundException'));

        self::assertNull($store->read('api_key'));
    }

    #[Test]
    public function aRejectedRequestIsAnErrorEvenThoughTheHardenedClientReportsStatusesAsResponses(): void
    {
        $store = $this->store(new Response(403, [], '<ErrorResponse><Error><Code>InvalidClientTokenId</Code></Error></ErrorResponse>'));

        try {
            $store->read('api_key');
            self::fail('A 403 must not read as an empty success.');
        } catch (AwsSecretsManagerException $e) {
            self::assertSame(1794500006, $e->getCode());
            self::assertStringContainsString('HTTP 403', $e->getMessage());
        }
    }

    #[Test]
    public function aRejectionNamesTheOperationTheStatusAndTheAwsErrorCodeOnly(): void
    {
        $store = $this->store(new Response(400, [], json_encode([
            '__type'  => 'AccessDeniedException',
            'Message' => 'User arn:aws:iam::123456789012:user/secret-name is not authorized; token ABCDEF-LEAK',
        ], JSON_THROW_ON_ERROR)));

        try {
            $store->write('api_key', ['k' => 'sensitive-payload']);
            self::fail('A rejected write must throw.');
        } catch (AwsSecretsManagerException $e) {
            self::assertSame('AWS Secrets Manager write was rejected with HTTP 400 (AccessDeniedException).', $e->getMessage());
            self::assertNotInstanceOf(Throwable::class, $e->getPrevious(), 'the SDK exception holds the request and is not chained');
            self::assertStringNotContainsString('sensitive-payload', $e->getTraceAsString());
        }
    }

    #[Test]
    public function readRefusesAValueThatIsNotAJsonObject(): void
    {
        foreach (['not json', '"a string"', '7', ''] as $stored) {
            $store = $this->store($this->json(200, ['Name' => self::SECRET_NAME, 'SecretString' => $stored]));

            try {
                $store->read('api_key');
                self::fail(sprintf('"%s" must be refused.', $stored));
            } catch (AwsSecretsManagerException $e) {
                self::assertSame(1794500008, $e->getCode());
            }
        }
    }

    #[Test]
    public function readRefusesASecretThatHoldsBinaryInsteadOfAString(): void
    {
        $store = $this->store($this->json(200, ['Name' => self::SECRET_NAME, 'SecretBinary' => base64_encode('x')]));

        $this->expectException(AwsSecretsManagerException::class);
        $this->expectExceptionCode(1794500008);

        $store->read('api_key');
    }

    #[Test]
    public function writeAddsAVersionToTheExistingSecret(): void
    {
        $store = $this->store($this->json(200, ['Name' => self::SECRET_NAME, 'VersionId' => 'v1']));

        $store->write('api_key', ['k' => 'v']);

        self::assertCount(1, $this->requests);
        self::assertSame('secretsmanager.PutSecretValue', $this->request(0)->getHeaderLine('X-Amz-Target'));
        self::assertSame(self::SECRET_NAME, $this->bodyOf(0)['SecretId']);
        self::assertSame(self::SECRET_STRING, $this->bodyOf(0)['SecretString']);
    }

    #[Test]
    public function writeCreatesTheSecretWhenAwsSaysItDoesNotExist(): void
    {
        $store = $this->store(
            $this->awsError(400, 'ResourceNotFoundException'),
            $this->json(200, ['Name' => self::SECRET_NAME, 'VersionId' => 'v1']),
        );

        $store->write('api_key', ['k' => 'v']);

        self::assertCount(2, $this->requests);
        self::assertSame('secretsmanager.CreateSecret', $this->request(1)->getHeaderLine('X-Amz-Target'));
        self::assertSame(self::SECRET_NAME, $this->bodyOf(1)['Name']);
        self::assertSame(self::SECRET_STRING, $this->bodyOf(1)['SecretString']);
    }

    #[Test]
    public function writeRaisesTheConflictWhenAConcurrentCreateWonInBetween(): void
    {
        $store = $this->store(
            $this->awsError(400, 'ResourceNotFoundException'),
            $this->awsError(400, 'ResourceExistsException'),
            $this->json(200, ['Name' => self::SECRET_NAME, 'VersionId' => 'v2']),
        );

        try {
            $store->write('api_key', ['k' => 'v']);
            self::fail('A secret another writer created must not be written into.');
        } catch (AwsSecretsManagerException $e) {
            self::assertSame(1794500012, $e->getCode());
        }

        self::assertSame(
            ['PutSecretValue', 'CreateSecret'],
            array_map(static fn (RequestInterface $request): string => substr($request->getHeaderLine('X-Amz-Target'), strlen('secretsmanager.')), $this->requests),
        );
    }

    #[Test]
    public function writeDoesNotCreateAfterADifferentRejection(): void
    {
        $store = $this->store($this->awsError(400, 'AccessDeniedException'));

        try {
            $store->write('api_key', ['k' => 'v']);
            self::fail('A rejected write must throw.');
        } catch (AwsSecretsManagerException $e) {
            self::assertSame(1794500006, $e->getCode());
        }

        self::assertCount(1, $this->requests, 'a rejection is not a missing secret');
    }

    #[Test]
    public function createCreatesTheSecretAndReturnsItsVersionId(): void
    {
        $store = $this->store(self::json(200, ['Name' => self::SECRET_NAME, 'VersionId' => 'v-created']));

        self::assertSame('v-created', $store->create('api_key', ['k' => 'v']));

        self::assertCount(1, $this->requests);
        self::assertSame('secretsmanager.CreateSecret', $this->requests[0]->getHeaderLine('X-Amz-Target'));
    }

    #[Test]
    public function createRefusesAnExistingNameWithoutWritingAnything(): void
    {
        $store = $this->store(self::awsError(400, 'ResourceExistsException'));

        try {
            $store->create('api_key', ['k' => 'v']);
            self::fail('An existing name must be refused.');
        } catch (AwsSecretsManagerException $e) {
            self::assertSame(1794500012, $e->getCode());
        }

        self::assertCount(1, $this->requests);
    }

    #[Test]
    public function createReportsAnotherRejection(): void
    {
        $store = $this->store(self::awsError(400, 'AccessDeniedException'));

        $this->expectException(AwsSecretsManagerException::class);
        $this->expectExceptionCode(1794500006);

        $store->create('api_key', ['k' => 'v']);
    }

    #[Test]
    public function writeReturnsTheVersionIdItCreated(): void
    {
        $store = $this->store(
            self::awsError(400, 'ResourceNotFoundException'),
            self::json(200, ['Name' => self::SECRET_NAME, 'VersionId' => 'v-first']),
        );

        self::assertSame('v-first', $store->write('api_key', ['k' => 'v']));
    }

    #[Test]
    public function aResponseWithoutAVersionIdIsRefused(): void
    {
        $store = $this->store(self::json(200, ['Name' => self::SECRET_NAME]));

        $this->expectException(AwsSecretsManagerException::class);
        $this->expectExceptionCode(1794500008);

        $store->write('api_key', ['k' => 'v']);
    }

    #[Test]
    public function readWithVersionReportsNoVersionWhenTheResponseNamesNone(): void
    {
        $store = $this->store(self::json(200, ['Name' => self::SECRET_NAME, 'SecretString' => self::SECRET_STRING]));

        self::assertSame(['data' => ['k' => 'v'], 'versionId' => null], $store->readWithVersion('api_key'), 'the caller falls back to read-then-write; the write is not failed');
    }

    #[Test]
    public function restoreIfCurrentPutsTheFieldsBackOnlyWhileTheCurrentVersionIsTheGivenOne(): void
    {
        $store = $this->store(
            self::json(200, ['Name' => self::SECRET_NAME, 'VersionId' => 'v-ours', 'SecretString' => '{"x":"theirs-or-ours"}']),
            self::json(200, ['Name' => self::SECRET_NAME, 'VersionId' => 'v-restored']),
        );

        self::assertTrue($store->restoreIfCurrent('api_key', ['k' => 'previous'], 'v-ours'));

        self::assertSame(
            ['GetSecretValue', 'PutSecretValue'],
            array_map(static fn (RequestInterface $request): string => substr($request->getHeaderLine('X-Amz-Target'), strlen('secretsmanager.')), $this->requests),
        );
        self::assertSame('{"k":"previous"}', $this->bodyOf(1)['SecretString']);
    }

    #[Test]
    public function restoreIfCurrentChangesNothingWhenSomebodyWroteSince(): void
    {
        $store = $this->store(
            self::json(200, ['Name' => self::SECRET_NAME, 'VersionId' => 'v-theirs', 'SecretString' => '{}']),
            self::json(200, ['Name' => self::SECRET_NAME, 'VersionId' => 'v-theirs', 'SecretString' => '{}']),
            self::json(200, ['Name' => self::SECRET_NAME, 'VersionId' => 'v-theirs', 'SecretString' => '{}']),
        );

        self::assertFalse($store->restoreIfCurrent('api_key', ['k' => 'previous'], 'v-ours'));
        self::assertCount(3, $this->requests, 'three reads, nothing was written');
    }

    #[Test]
    public function restoreIfCurrentRetriesAReadThatHasNotCaughtUpWithTheWrite(): void
    {
        $store = $this->store(
            self::json(200, ['Name' => self::SECRET_NAME, 'VersionId' => 'v-older', 'SecretString' => '{}']),
            self::json(200, ['Name' => self::SECRET_NAME, 'VersionId' => 'v-ours', 'SecretString' => '{}']),
            self::json(200, ['Name' => self::SECRET_NAME, 'VersionId' => 'v-restored']),
        );

        self::assertTrue($store->restoreIfCurrent('api_key', ['k' => 'previous'], 'v-ours'));
        self::assertCount(3, $this->requests);
    }

    #[Test]
    public function destroyIfCurrentDeletesOnlyWhileTheCurrentVersionIsTheGivenOne(): void
    {
        $store = $this->store(
            self::json(200, ['Name' => self::SECRET_NAME, 'VersionId' => 'v-theirs', 'SecretString' => '{}']),
            self::json(200, ['Name' => self::SECRET_NAME, 'VersionId' => 'v-theirs', 'SecretString' => '{}']),
            self::json(200, ['Name' => self::SECRET_NAME, 'VersionId' => 'v-theirs', 'SecretString' => '{}']),
            self::json(200, ['Name' => self::SECRET_NAME, 'VersionId' => 'v-ours', 'SecretString' => '{}']),
            self::json(200, ['Name' => self::SECRET_NAME, 'DeletionDate' => 1_700_000_000]),
        );

        self::assertFalse($store->destroyIfCurrent('api_key', 'v-ours'));
        self::assertTrue($store->destroyIfCurrent('api_key', 'v-ours'));

        self::assertSame(
            ['GetSecretValue', 'GetSecretValue', 'GetSecretValue', 'GetSecretValue', 'DeleteSecret'],
            array_map(static fn (RequestInterface $request): string => substr($request->getHeaderLine('X-Amz-Target'), strlen('secretsmanager.')), $this->requests),
        );
    }

    #[Test]
    public function destroyIfCurrentOfAMissingSecretIsFalse(): void
    {
        $store = $this->store(
            self::awsError(400, 'ResourceNotFoundException'),
            self::awsError(400, 'ResourceNotFoundException'),
            self::awsError(400, 'ResourceNotFoundException'),
        );

        self::assertFalse($store->destroyIfCurrent('api_key', 'v-ours'));
        self::assertCount(3, $this->requests, 'not found is retried like a stale version');
    }

    #[Test]
    public function destroyIfCurrentRetriesASecretThatIsNotVisibleYet(): void
    {
        $store = $this->store(
            self::awsError(400, 'ResourceNotFoundException'),
            self::json(200, ['Name' => self::SECRET_NAME, 'VersionId' => 'v-ours', 'SecretString' => '{}']),
            self::json(200, ['Name' => self::SECRET_NAME, 'DeletionDate' => 1_700_000_000]),
        );

        self::assertTrue($store->destroyIfCurrent('api_key', 'v-ours'));
    }

    #[Test]
    public function destroyDeletesWithoutARecoveryWindowSoNoVersionSurvives(): void
    {
        $store = $this->store($this->json(200, ['Name' => self::SECRET_NAME, 'DeletionDate' => 1_700_000_000]));

        $store->destroy('api_key');

        self::assertSame('secretsmanager.DeleteSecret', $this->request(0)->getHeaderLine('X-Amz-Target'));
        self::assertSame(['SecretId' => self::SECRET_NAME, 'ForceDeleteWithoutRecovery' => true], $this->bodyOf(0));
    }

    #[Test]
    public function destroyOfASecretThatIsAlreadyGoneSucceeds(): void
    {
        $store = $this->store($this->awsError(400, 'ResourceNotFoundException'));

        $store->destroy('api_key');

        self::assertCount(1, $this->requests);
    }

    #[Test]
    public function destroyReportsARejection(): void
    {
        $store = $this->store($this->awsError(400, 'AccessDeniedException'));

        $this->expectException(AwsSecretsManagerException::class);
        $this->expectExceptionCode(1794500006);

        $store->destroy('api_key');
    }

    #[Test]
    public function aTransportFailureKeepsCredentialsOutOfTheMessage(): void
    {
        $failure = new ConnectException(
            'cURL error 7: could not connect. Authorization: AWS4-HMAC-SHA256 Credential=' . self::akia('SECRETKEY12345') . '/20261113/eu-central-1/secretsmanager/aws4_request, '
            . 'SignedHeaders=host, Signature=0123456789abcdef0123456789abcdef',
            new Request('POST', 'https://secretsmanager.eu-central-1.amazonaws.com/'),
        );
        $store = $this->store($failure, $failure);

        try {
            $store->read('api_key');
            self::fail('A transport failure must throw.');
        } catch (AwsSecretsManagerException $e) {
            self::assertSame(1794500007, $e->getCode());
            self::assertStringContainsString('could not connect', $e->getMessage());
            self::assertStringNotContainsString(self::akia('SECRETKEY12345'), $e->getMessage());
            self::assertStringNotContainsString('0123456789abcdef', $e->getMessage());
            self::assertNotInstanceOf(Throwable::class, $e->getPrevious());
        }
    }

    #[Test]
    public function redactRemovesEveryCredentialShape(): void
    {
        $redacted = AwsSecretsManagerStore::redact(
            'key ' . self::akia('ABCDEFGHIJKLMNOP') . ', temp ' . self::asia('ABCDEFGHIJKLMNOP') . ', Authorization: AWS4-HMAC-SHA256 Credential=x, '
            . 'X-Amz-Security-Token: tok123, ?X-Amz-Signature=deadbeefdeadbeefdeadbeef&X-Amz-Credential=AKIAZ%2F2026',
        );

        foreach ([self::akia('ABCDEFGHIJKLMNOP'), self::asia('ABCDEFGHIJKLMNOP'), 'tok123', 'deadbeef', 'AWS4-HMAC-SHA256'] as $secret) {
            self::assertStringNotContainsString($secret, $redacted);
        }
    }

    #[Test]
    public function redactKeepsTheHeaderAndParameterNames(): void
    {
        self::assertSame(
            "id [REDACTED]; Authorization: [REDACTED]\n?X-Amz-Credential=[REDACTED]&X-Amz-Signature=[REDACTED]&Signature=[REDACTED]",
            AwsSecretsManagerStore::redact(
                'id ' . self::akia('ABCDEFGHIJKLMNOP') . '; Authorization: AWS4-HMAC-SHA256 Credential=x'
                . "\n?X-Amz-Credential=AKIAZ%2F2026&X-Amz-Signature=abc123&Signature=0123456789abcdef0123",
            ),
        );
    }

    #[Test]
    public function reportsWhetherTheSdkIsInstalled(): void
    {
        self::assertTrue($this->store($this->json(200, []))->isSdkInstalled());
    }

    #[Test]
    public function referenceNamesTheRegionAndTheSecretName(): void
    {
        self::assertSame('eu-central-1:typo3/site+main+api', $this->store()->reference('site:main:api'));
    }

    /**
     * #539: AWS deletes a force-deleted secret asynchronously and asks for
     * "appropriate back off and retry logic" before creating the same name
     * again (API_DeleteSecret). The restore after a failed row delete creates
     * into exactly that window.
     */
    #[Test]
    public function createRetriesWhileAForceDeletedNameIsStillBeingDeleted(): void
    {
        $logger = $this->createMock(LoggerInterface::class);
        $logger->expects(self::once())->method('notice')
            ->with(self::stringContains('succeeded after'), ['retries' => 2]);
        $this->logger = $logger;

        $store = $this->store(
            $this->awsError(400, 'InvalidRequestException'),
            $this->awsError(400, 'InvalidRequestException'),
            $this->json(200, ['VersionId' => 'v-restored']),
        );

        self::assertSame('v-restored', $store->create('api_key', ['k' => 'v']));
        self::assertCount(3, $this->requests);
        self::assertSame([250_000, 500_000], $this->sleeps);
        foreach ($this->requests as $request) {
            self::assertSame('secretsmanager.CreateSecret', $request->getHeaderLine('X-Amz-Target'));
        }
    }

    #[Test]
    public function createGivesUpAfterFiveAttempts(): void
    {
        $store = $this->store(...array_fill(0, 5, $this->awsError(400, 'InvalidRequestException')));

        try {
            $store->create('api_key', ['k' => 'v']);
            self::fail('The last refusal must be reported.');
        } catch (AwsSecretsManagerException $e) {
            self::assertSame(1794500006, $e->getCode());
            self::assertStringContainsString('InvalidRequestException', $e->getMessage());
        }

        self::assertCount(5, $this->requests);
        self::assertSame([250_000, 500_000, 1_000_000, 2_000_000], $this->sleeps);
    }

    /**
     * @return array<string, array{list<Response|Throwable>, int, int}>
     */
    public static function notRetriedProvider(): array
    {
        $json = ['Content-Type' => 'application/x-amz-json-1.1'];
        $down = static fn (): ConnectException => new ConnectException('connection refused', new Request('POST', 'https://secretsmanager.eu-central-1.amazonaws.com'));

        return [
            'name exists'   => [[new Response(400, $json, '{"__type":"ResourceExistsException","Message":"x"}')], 1794500012, 1],
            'access denied' => [[new Response(400, $json, '{"__type":"AccessDeniedException","Message":"x"}')], 1794500006, 1],
            // The SDK client retries a transport failure once itself
            // (AwsClientFactory, retries => 1); the store adds nothing.
            'transport' => [[$down(), $down()], 1794500007, 2],
        ];
    }

    /**
     * @param list<Response|Throwable> $answers
     */
    #[Test]
    #[DataProvider('notRetriedProvider')]
    public function createRetriesNothingButTheDeletionWindow(array $answers, int $code, int $requests): void
    {
        $store = $this->store(...[...$answers, $this->json(200, ['VersionId' => 'never-reached'])]);

        try {
            $store->create('api_key', ['k' => 'v']);
            self::fail('The refusal must be reported.');
        } catch (AwsSecretsManagerException $e) {
            self::assertSame($code, $e->getCode());
        }

        self::assertCount($requests, $this->requests);
        self::assertSame([], $this->sleeps);
    }

    /**
     * write() is unchanged: after the put found no secret, its create is tried
     * once and a put is never sent again, so a secret another writer creates in
     * the meantime is never written into (#535).
     */
    #[Test]
    public function writeDoesNotRetryAndNeverPutsAgainAfterTheCreate(): void
    {
        $store = $this->store(
            $this->awsError(400, 'ResourceNotFoundException'),
            $this->awsError(400, 'InvalidRequestException'),
            $this->json(200, ['VersionId' => 'never-reached']),
        );

        try {
            $store->write('api_key', ['k' => 'v']);
            self::fail('The refused create must be reported.');
        } catch (AwsSecretsManagerException) {
            // Expected: the call above throws; if it does not, self::fail() fails the test.
        }

        self::assertCount(2, $this->requests);
        self::assertSame('secretsmanager.PutSecretValue', $this->request(0)->getHeaderLine('X-Amz-Target'));
        self::assertSame('secretsmanager.CreateSecret', $this->request(1)->getHeaderLine('X-Amz-Target'));
    }

    /**
     * AWS does not document the error of a mismatching RemoveFromVersionId;
     * moto answers InvalidParameterException. The store must not depend on it.
     *
     * @return array<string, array{string}>
     */
    public static function mismatchCodeProvider(): array
    {
        return [
            'InvalidParameterException (moto)' => ['InvalidParameterException'],
            'InvalidRequestException'          => ['InvalidRequestException'],
        ];
    }

    #[Test]
    #[DataProvider('mismatchCodeProvider')]
    public function aWriterLandingBetweenTheWriteAndTheRollbackKeepsItsValue(string $mismatchCode): void
    {
        $secret   = new FakeSecretsManagerSecret(self::SECRET_NAME, $mismatchCode);
        $previous = $secret->seed(['v' => 'previous']);
        $store    = $this->storeAgainst($secret);

        $ours = $store->write('api_key', ['v' => 'ours']);
        $secret->concurrentPutBeforeNextWrite(['v' => 'concurrent']);

        self::assertSame(AwsRestoreOutcome::OtherWriter, $store->restoreToVersionIfCurrent('api_key', ['v' => 'previous'], $ours, $previous));
        self::assertSame(['v' => 'concurrent'], $secret->currentData(), 'the concurrent value is not overwritten');
        self::assertSame([], $this->warnings(), 'the adapter logs the outcome');
    }

    #[Test]
    public function aRollbackMovesAwsCurrentBackToTheVersionTheWriteReplaced(): void
    {
        $secret   = new FakeSecretsManagerSecret(self::SECRET_NAME);
        $previous = $secret->seed(['v' => 'previous']);
        $store    = $this->storeAgainst($secret);

        $ours   = $store->write('api_key', ['v' => 'ours']);
        $before = count($secret->targets());

        self::assertSame(AwsRestoreOutcome::Applied, $store->restoreToVersionIfCurrent('api_key', ['v' => 'previous'], $ours, $previous));

        self::assertSame(['UpdateSecretVersionStage'], array_slice($secret->targets(), $before), 'one conditional request, no read and no put');
        self::assertSame($previous, $secret->versionLabelled('AWSCURRENT'));
        self::assertSame($ours, $secret->versionLabelled('AWSPREVIOUS'));
        self::assertSame(2, $secret->versionCount(), 'no version was added');
    }

    #[Test]
    public function withoutThePermissionTheRollbackFallsBackToReadThenWriteAndNamesThePermission(): void
    {
        $secret   = new FakeSecretsManagerSecret(self::SECRET_NAME);
        $previous = $secret->seed(['v' => 'previous']);
        $secret->deny('UpdateSecretVersionStage');
        $store = $this->storeAgainst($secret);

        $ours   = $store->write('api_key', ['v' => 'ours']);
        $before = count($secret->targets());

        self::assertSame(AwsRestoreOutcome::Applied, $store->restoreToVersionIfCurrent('api_key', ['v' => 'previous'], $ours, $previous));

        self::assertSame(['UpdateSecretVersionStage', 'GetSecretValue', 'PutSecretValue'], array_slice($secret->targets(), $before));
        self::assertSame(['v' => 'previous'], $secret->currentData(), 'the previous value is back, as a new version');
        self::assertCount(1, $this->warnings());
        self::assertStringContainsString('refused UpdateSecretVersionStage (AccessDeniedException); grant secretsmanager:UpdateSecretVersionStage', $this->warnings()[0]);
        self::assertSame(['api_key'], $this->warningSecrets());
    }

    #[Test]
    public function aBare403FallsBackAndNamesTheStatusWithoutClaimingAPermission(): void
    {
        $secret   = new FakeSecretsManagerSecret(self::SECRET_NAME);
        $previous = $secret->seed(['v' => 'previous']);
        $secret->denyWithBare403('UpdateSecretVersionStage');
        $store = $this->storeAgainst($secret);

        $ours = $store->write('api_key', ['v' => 'ours']);

        self::assertSame(AwsRestoreOutcome::Applied, $store->restoreToVersionIfCurrent('api_key', ['v' => 'previous'], $ours, $previous));

        self::assertCount(1, $this->warnings());
        self::assertStringContainsString('answered UpdateSecretVersionStage with HTTP 403 and no error code', $this->warnings()[0]);
        self::assertStringNotContainsString('grant', $this->warnings()[0]);
    }

    #[Test]
    public function withoutThePermissionAConcurrentWriterSeenByTheReadIsStillNotOverwritten(): void
    {
        $secret   = new FakeSecretsManagerSecret(self::SECRET_NAME);
        $previous = $secret->seed(['v' => 'previous']);
        $secret->deny('UpdateSecretVersionStage');
        $store = $this->storeAgainst($secret);

        $ours = $store->write('api_key', ['v' => 'ours']);
        $secret->seed(['v' => 'concurrent']);

        self::assertSame(AwsRestoreOutcome::OtherWriter, $store->restoreToVersionIfCurrent('api_key', ['v' => 'previous'], $ours, $previous));
        self::assertSame(['v' => 'concurrent'], $secret->currentData());
    }

    #[Test]
    public function aFailedMoveAtOurVersionIsCalledOnceMoreAndCountsOnlyWhenThatCallSucceeds(): void
    {
        $secret   = new FakeSecretsManagerSecret(self::SECRET_NAME);
        $previous = $secret->seed(['v' => 'previous']);
        $store    = $this->storeAgainst($secret);

        $ours = $store->write('api_key', ['v' => 'ours']);
        $secret->failNext('UpdateSecretVersionStage', 'InvalidRequestException');
        $before = count($secret->targets());

        self::assertSame(AwsRestoreOutcome::Applied, $store->restoreToVersionIfCurrent('api_key', ['v' => 'previous'], $ours, $previous));

        self::assertSame(['UpdateSecretVersionStage', 'GetSecretValue', 'UpdateSecretVersionStage'], array_slice($secret->targets(), $before), 'moved, never written');
        self::assertSame($previous, $secret->versionLabelled('AWSCURRENT'));
        self::assertSame(2, $secret->versionCount());
    }

    #[Test]
    public function aMoveThatFailsTwiceAtOurVersionIsNotAppliedAndWritesNothing(): void
    {
        $secret   = new FakeSecretsManagerSecret(self::SECRET_NAME);
        $previous = $secret->seed(['v' => 'previous']);
        $store    = $this->storeAgainst($secret);

        $ours = $store->write('api_key', ['v' => 'ours']);
        $secret->failNext('UpdateSecretVersionStage', 'InvalidRequestException', 'InvalidRequestException');
        $before = count($secret->targets());

        self::assertSame(AwsRestoreOutcome::NotApplied, $store->restoreToVersionIfCurrent('api_key', ['v' => 'previous'], $ours, $previous));

        self::assertSame(['UpdateSecretVersionStage', 'GetSecretValue', 'UpdateSecretVersionStage'], array_slice($secret->targets(), $before));
        self::assertSame($ours, $secret->versionLabelled('AWSCURRENT'));
        self::assertSame(2, $secret->versionCount(), self::NOTHING_WRITTEN);
        self::assertSame([], $this->warnings(), 'the adapter logs the outcome');
    }

    #[Test]
    public function aVersionToMoveBackToThatNoLongerExistsWritesNothing(): void
    {
        $secret = new FakeSecretsManagerSecret(self::SECRET_NAME);
        $secret->seed(['v' => 'previous']);

        $store = $this->storeAgainst($secret);

        $ours = $store->write('api_key', ['v' => 'ours']);

        self::assertSame(AwsRestoreOutcome::NotApplied, $store->restoreToVersionIfCurrent('api_key', ['v' => 'previous'], $ours, self::OTHER_VERSION));

        self::assertSame(['v' => 'ours'], $secret->currentData());
        self::assertSame(2, $secret->versionCount(), 'a failed move never falls back to a write');
    }

    #[Test]
    public function readsThatShowTheReplacedVersionAfterAFailedMoveAreUnconfirmedEvenWhenTheyRepeat(): void
    {
        $secret   = new FakeSecretsManagerSecret(self::SECRET_NAME);
        $previous = $secret->seed(['v' => 'previous']);
        $store    = $this->storeAgainst($secret);

        $ours = $store->write('api_key', ['v' => 'ours']);
        // The move fails without applying, and every read lags behind our write.
        $secret->failNext('UpdateSecretVersionStage', 'InvalidRequestException');
        $secret->staleReads($previous, $previous, $previous);

        $before = count($secret->targets());

        self::assertSame(AwsRestoreOutcome::Unconfirmed, $store->restoreToVersionIfCurrent('api_key', ['v' => 'previous'], $ours, $previous));

        self::assertSame(['UpdateSecretVersionStage', 'GetSecretValue'], array_slice($secret->targets(), $before), 'one read of the replaced version decides: no read can confirm it');
        self::assertSame($ours, $secret->versionLabelled('AWSCURRENT'), 'the move never applied');
        self::assertSame(2, $secret->versionCount());
    }

    #[Test]
    public function aMoveWhoseAnswerWasLostIsUnconfirmedNotApplied(): void
    {
        $secret   = new FakeSecretsManagerSecret(self::SECRET_NAME);
        $previous = $secret->seed(['v' => 'previous']);
        $store    = $this->storeAgainst($secret);

        $ours = $store->write('api_key', ['v' => 'ours']);
        // The move applies but its answer is lost; the SDK's retry is refused.
        $secret->applyThenFail('UpdateSecretVersionStage');

        self::assertSame(AwsRestoreOutcome::Unconfirmed, $store->restoreToVersionIfCurrent('api_key', ['v' => 'previous'], $ours, $previous), 'no move call succeeded');
        self::assertSame($previous, $secret->versionLabelled('AWSCURRENT'));
        self::assertSame(2, $secret->versionCount(), self::NOTHING_WRITTEN);
    }

    #[Test]
    public function aLaggingReadOfOurVersionAfterAnAppliedMoveLeadsToARefusedSecondMove(): void
    {
        $secret   = new FakeSecretsManagerSecret(self::SECRET_NAME);
        $previous = $secret->seed(['v' => 'previous']);
        $store    = $this->storeAgainst($secret);

        $ours = $store->write('api_key', ['v' => 'ours']);
        $secret->applyThenFail('UpdateSecretVersionStage');
        $secret->staleReads($ours);

        self::assertSame(AwsRestoreOutcome::NotApplied, $store->restoreToVersionIfCurrent('api_key', ['v' => 'previous'], $ours, $previous), 'the second move is refused');
        self::assertSame($previous, $secret->versionLabelled('AWSCURRENT'), 'the first move did apply');
        self::assertSame(2, $secret->versionCount(), self::NOTHING_WRITTEN);
    }

    #[Test]
    public function aRefusedMoveIsNotMistakenForALostAnswer(): void
    {
        $secret   = new FakeSecretsManagerSecret(self::SECRET_NAME);
        $previous = $secret->seed(['v' => 'previous']);
        $store    = $this->storeAgainst($secret);

        $ours = $store->write('api_key', ['v' => 'ours']);
        $secret->concurrentPutBeforeNextWrite(['v' => 'concurrent']);
        $secret->applyThenFail('UpdateSecretVersionStage');

        $before = count($secret->targets());

        self::assertSame(AwsRestoreOutcome::OtherWriter, $store->restoreToVersionIfCurrent('api_key', ['v' => 'previous'], $ours, $previous));

        self::assertSame(['UpdateSecretVersionStage', 'GetSecretValue', 'GetSecretValue', 'GetSecretValue'], array_slice($secret->targets(), $before), 'the refusal is answered as a refusal (no server error, so no SDK retry)');
    }

    #[Test]
    public function readsThatNeverShowEitherVersionMeanAnotherWriter(): void
    {
        $secret   = new FakeSecretsManagerSecret(self::SECRET_NAME);
        $previous = $secret->seed(['v' => 'previous']);
        $store    = $this->storeAgainst($secret);

        $ours = $store->write('api_key', ['v' => 'ours']);
        $secret->failNext('UpdateSecretVersionStage', 'InvalidRequestException');
        $secret->staleReads(self::OTHER_VERSION, self::OTHER_VERSION, self::OTHER_VERSION);

        self::assertSame(AwsRestoreOutcome::OtherWriter, $store->restoreToVersionIfCurrent('api_key', ['v' => 'previous'], $ours, $previous));
        self::assertSame([150_000, 150_000], $this->sleeps, 'the delays go through the injected sleep');
    }

    #[Test]
    public function restoreIfCurrentReadsThenWrites(): void
    {
        $secret = new FakeSecretsManagerSecret(self::SECRET_NAME);
        $secret->seed(['v' => 'previous']);

        $store = $this->storeAgainst($secret);

        $ours   = $store->write('api_key', ['v' => 'ours']);
        $before = count($secret->targets());

        self::assertTrue($store->restoreIfCurrent('api_key', ['v' => 'previous'], $ours));
        self::assertSame(['GetSecretValue', 'PutSecretValue'], array_slice($secret->targets(), $before));
        self::assertSame([], $this->warnings());
    }

    #[Test]
    public function readWithVersionReturnsTheDocumentAndTheVersionFromOneResponse(): void
    {
        $secret  = new FakeSecretsManagerSecret(self::SECRET_NAME);
        $version = $secret->seed(['v' => 'stored']);

        self::assertSame(['data' => ['v' => 'stored'], 'versionId' => $version], $this->storeAgainst($secret)->readWithVersion('api_key'));
        self::assertSame(['GetSecretValue'], $secret->targets());
    }

    #[Test]
    public function readWithVersionOfAMissingSecretIsNull(): void
    {
        $secret = new FakeSecretsManagerSecret(self::SECRET_NAME);

        self::assertNull($this->storeAgainst($secret)->readWithVersion('api_key'));
    }

    /**
     * @param array<array-key, mixed> $context
     */
    public function record(string $level, string $message, array $context): void
    {
        $this->logged[] = [$level, $message, $context];
    }

    /**
     * @param array<array-key, mixed> $body
     */
    private function json(int $status, array $body): Response
    {
        return new Response($status, ['Content-Type' => 'application/x-amz-json-1.1'], json_encode($body, JSON_THROW_ON_ERROR));
    }

    private function awsError(int $status, string $code): Response
    {
        return $this->json($status, ['__type' => $code, 'Message' => 'details that must not surface']);
    }

    private function request(int $index): RequestInterface
    {
        return $this->requests[$index];
    }

    /**
     * @return array<string, mixed>
     */
    private function bodyOf(int $index): array
    {
        $decoded = json_decode((string) $this->request($index)->getBody(), true, 32, JSON_THROW_ON_ERROR);
        self::assertIsArray($decoded);

        /** @var array<string, mixed> $decoded */
        return $decoded;
    }

    private function store(Response|Throwable ...$answers): AwsSecretsManagerStore
    {
        $stack = HandlerStack::create(new MockHandler(array_values($answers)));
        $stack->push(Middleware::mapRequest(function (RequestInterface $request): RequestInterface {
            $this->requests[] = $request;

            return $request;
        }));
        // Like SecureHttpClientFactory: statuses are responses, not exceptions.
        $client = new Client(['handler' => $stack, 'http_errors' => false]);

        $configuration = $this->createMock(ExtensionConfigurationInterface::class);
        $configuration->method('getAwsConfig')->willReturn(new AwsSecretsConfig(region: 'eu-central-1', secretPrefix: 'typo3/'));

        return new AwsSecretsManagerStore(
            $configuration,
            new AwsClientFactory($configuration, $client),
            function (int $microseconds): void {
                $this->sleeps[] = $microseconds;
            },
            $this->logger,
        );
    }

    /**
     * @return list<string>
     */
    private function warnings(): array
    {
        $warnings = [];
        foreach ($this->logged as [$level, $message, $context]) {
            if ($level === 'warning') {
                $code       = $context['code'] ?? '';
                $warnings[] = strtr($message, ['{code}' => is_string($code) ? $code : '']);
            }
        }

        return $warnings;
    }

    /**
     * @return list<mixed>
     */
    private function warningSecrets(): array
    {
        $secrets = [];
        foreach ($this->logged as [$level, , $context]) {
            if ($level === 'warning') {
                $secrets[] = $context['secret'] ?? null;
            }
        }

        return $secrets;
    }

    /**
     * The store against a stateful fake of one secret, with a logger that
     * records what it is told.
     */
    private function storeAgainst(FakeSecretsManagerSecret $secret): AwsSecretsManagerStore
    {
        // Like SecureHttpClientFactory: statuses are responses, not exceptions.
        $client = new Client(['handler' => HandlerStack::create($secret), 'http_errors' => false]);

        $configuration = $this->createMock(ExtensionConfigurationInterface::class);
        $configuration->method('getAwsConfig')->willReturn(new AwsSecretsConfig(region: 'eu-central-1', secretPrefix: 'typo3/'));

        $logger = new class ($this) extends AbstractLogger {
            public function __construct(private readonly AwsSecretsManagerStoreTest $test) {}

            public function log($level, string|Stringable $message, array $context = []): void
            {
                $this->test->record(is_string($level) ? $level : '', (string) $message, $context);
            }
        };

        return new AwsSecretsManagerStore(
            $configuration,
            new AwsClientFactory($configuration, $client),
            function (int $microseconds): void {
                $this->sleeps[] = $microseconds;
            },
            $logger,
        );
    }
}
