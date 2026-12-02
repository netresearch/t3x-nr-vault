<?php

/*
 * Copyright (c) 2025-2026 Netresearch DTT GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Adapter;

use LogicException;
use Netresearch\NrVault\Adapter\AwsSecretsManagerAdapter;
use Netresearch\NrVault\Adapter\LocalEncryptionAdapter;
use Netresearch\NrVault\Configuration\Dto\AwsSecretsConfig;
use Netresearch\NrVault\Configuration\ExtensionConfigurationInterface;
use Netresearch\NrVault\Crypto\MasterKeyProviderInterface;
use Netresearch\NrVault\Domain\Model\Secret;
use Netresearch\NrVault\Domain\Repository\SecretRepositoryInterface;
use Netresearch\NrVault\Exception\AwsSecretsManagerException;
use Netresearch\NrVault\Exception\ConfigurationException;
use Netresearch\NrVault\Storage\Aws\AwsRestoreOutcome;
use Netresearch\NrVault\Storage\Aws\AwsSecretStoreInterface;
use Netresearch\NrVault\Storage\Aws\AwsVersionedSecretStoreInterface;
use Netresearch\NrVault\Storage\ExternalStoreJournal;
use Netresearch\NrVault\Storage\InstallationMarker;
use Netresearch\NrVault\Tests\Support\SimulatedFailureException;
use Netresearch\NrVault\Tests\Unit\TestCase;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Psr\Log\AbstractLogger;
use RuntimeException;
use Stringable;

#[CoversClass(AwsSecretsManagerAdapter::class)]
#[AllowMockObjectsWithoutExpectations]
final class AwsSecretsManagerAdapterTest extends TestCase
{
    private const BINARY_VALUE = "cipher\x00\xff\x10text";

    private const ROW_FAILURE_MUST_PROPAGATE = 'The row failure must propagate.';

    private const REGISTRY_FAILURE_RETHROWN = 'the registry failure is the one rethrown';

    private const REFUSAL_EXPECTED_SUFFIX = ' must be refused.';

    /** @var array<string, Secret> */
    private array $rows = [];

    /** @var array<string, array<string, mixed>> */
    private array $aws = [];

    /** @var list<string> */
    private array $awsCalls = [];

    private bool $failRowWrite = false;

    private bool $failRowDelete = false;

    private bool $rowAppearsBeforeFailure = false;

    /** @var array<string, int> */
    private array $versions = [];

    /** @var array<string, mixed>|null */
    private ?array $concurrentWriterReplacesSecret = null;

    private bool $readKeysSorted = false;

    private ?int $awsWritesAllowed = null;

    /** @var list<callable(): mixed> */
    private array $createScript = [];

    /** @var list<callable(): mixed> */
    private array $readScript = [];

    /** @var list<string> */
    private array $warnings = [];

    /** @var list<string> The previous version id each restoreToVersionIfCurrent() was given */
    private array $restoredToVersions = [];

    /** The outcome the fake store reports for the next stage move, instead of moving */
    private ?AwsRestoreOutcome $forcedOutcome = null;

    private bool $versionlessReads = false;

    /** @var array<string, list<string>> Every version id written per secret, oldest first */
    private array $history = [];

    private string $masterKey = '';

    private ExternalStoreJournal $journal;

    protected function setUp(): void
    {
        parent::setUp();

        $this->rows                           = [];
        $this->aws                            = [];
        $this->awsCalls                       = [];
        $this->failRowWrite                   = false;
        $this->failRowDelete                  = false;
        $this->rowAppearsBeforeFailure        = false;
        $this->versions                       = [];
        $this->concurrentWriterReplacesSecret = null;
        $this->readKeysSorted                 = false;
        $this->createScript                   = [];
        $this->readScript                     = [];
        $this->warnings                       = [];
        $this->restoredToVersions             = [];
        $this->history                        = [];
        $this->forcedOutcome                  = null;
        $this->versionlessReads               = false;
        $this->awsWritesAllowed               = null;
        $this->masterKey                      = sodium_crypto_secretbox_keygen();
        $this->journal                        = new ExternalStoreJournal();
    }

    #[Test]
    public function aNewSecretKeepsItsEnvelopeInAwsAndOnlyAPointerInTheRow(): void
    {
        $stored = $this->adapter()->store($this->envelopeSecret('api_key'));

        self::assertSame(1, $stored->getUid());
        $row = $this->rows['api_key'];
        self::assertSame('aws', $row->getAdapter());
        self::assertSame('eu-central-1:typo3/api_key', $row->getExternalReference());
        self::assertNull($row->getEncryptedValue(), 'the row holds no ciphertext');
        self::assertSame('', $row->getEncryptedDek());
        self::assertSame('', $row->getValueChecksum());

        self::assertArrayHasKey('api_key', $this->aws);
        self::assertSame(base64_encode(self::BINARY_VALUE), $this->aws['api_key']['encrypted_value']);
    }

    #[Test]
    public function retrieveRebuildsTheExactEnvelopeFromAws(): void
    {
        $adapter  = $this->adapter();
        $original = $this->envelopeSecret('api_key');
        $adapter->store($original);

        $secret = $adapter->retrieve('api_key');

        self::assertInstanceOf(Secret::class, $secret);
        self::assertSame(self::BINARY_VALUE, $secret->getEncryptedValue());
        self::assertSame($original->getEncryptedDek(), $secret->getEncryptedDek());
        self::assertSame($original->getDekNonce(), $secret->getDekNonce());
        self::assertSame($original->getValueNonce(), $secret->getValueNonce());
        self::assertSame($original->getValueChecksum(), $secret->getValueChecksum());
        self::assertSame(2, $secret->getEncryptionVersion());
        self::assertSame('xchacha20poly1305', $secret->getEncryptionAlgorithm());
    }

    #[Test]
    public function retrieveIncludingDisabledRebuildsTheEnvelopeToo(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));

        $secret = $adapter->retrieveIncludingDisabled('api_key');

        self::assertSame(self::BINARY_VALUE, $secret?->getEncryptedValue());
    }

    #[Test]
    public function retrieveOfAnUnknownSecretNeverCallsAws(): void
    {
        self::assertNull($this->adapter()->retrieve('missing'));
        self::assertSame([], $this->awsCalls);
    }

    #[Test]
    public function aSecretStoredLocallyBeforeTheSwitchStaysLocal(): void
    {
        $this->rows['legacy'] = $this->envelopeSecret('legacy')->withUid(7);
        $adapter              = $this->adapter();

        $adapter->store($this->envelopeSecret('legacy')->withUid(7));

        self::assertSame('local', $this->rows['legacy']->getAdapter());
        self::assertNotNull($this->rows['legacy']->getEncryptedValue(), 'the envelope stays in the row');
        self::assertSame([], $this->awsCalls, 'Aws is never touched for a local secret');
        self::assertSame('local', $adapter->retrieve('legacy')?->getAdapter());
        self::assertSame([], $this->awsCalls);
    }

    #[Test]
    public function aRowThatExistsWithoutAValueMovesToAwsWhenTheValueArrives(): void
    {
        $this->rows['form_field'] = new Secret(identifier: 'form_field', uid: 5);

        $this->adapter()->store($this->envelopeSecret('form_field')->withUid(5));

        self::assertSame('aws', $this->rows['form_field']->getAdapter());
        self::assertSame(5, $this->rows['form_field']->getUid());
        self::assertArrayHasKey('form_field', $this->aws);
    }

    #[Test]
    public function restoringAValuelessRowDoesNotMarkItAsAwsBacked(): void
    {
        $this->adapter()->store(new Secret(identifier: 'form_field', uid: 5));

        self::assertSame('local', $this->rows['form_field']->getAdapter());
        self::assertSame([], $this->awsCalls);
    }

    #[Test]
    public function rotatingWritesANewAwsVersionAndKeepsTheRowPointer(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));

        $first = $this->aws['api_key']['encrypted_value'];

        $rotated = $this->envelopeSecret('api_key', "rotated\x01value")->withUid(1);
        $adapter->store($rotated);

        self::assertNotSame($first, $this->aws['api_key']['encrypted_value']);
        self::assertSame("rotated\x01value", $adapter->retrieve('api_key')?->getEncryptedValue());
        self::assertSame('aws', $this->rows['api_key']->getAdapter());
    }

    #[Test]
    public function aFailedFirstInsertRemovesTheValueItJustWroteToAws(): void
    {
        $this->failRowWrite = true;

        try {
            $this->adapter()->store($this->envelopeSecret('api_key'));
            self::fail(self::ROW_FAILURE_MUST_PROPAGATE);
        } catch (RuntimeException $e) {
            self::assertSame('row write failed', $e->getMessage());
        }

        self::assertArrayNotHasKey('api_key', $this->aws, 'no orphan value is left in Aws');
        self::assertContains('destroy:api_key', $this->awsCalls);
    }

    #[Test]
    public function aFailedUpdateKeepsTheExistingAwsObject(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));

        $this->failRowWrite = true;

        try {
            $adapter->store($this->envelopeSecret('api_key', 'newer')->withUid(1));
            self::fail(self::ROW_FAILURE_MUST_PROPAGATE);
        } catch (RuntimeException) {
            // Expected: the call above throws; if it does not, self::fail() fails the test.
        }

        self::assertArrayHasKey('api_key', $this->aws);
        self::assertNotContains('destroy:api_key', $this->awsCalls);
    }

    #[Test]
    public function aFailedUpdateRestoresThePreviousEnvelopeInAws(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));

        $before             = $this->aws['api_key'];
        $replaced           = $this->awsVersion('api_key');
        $this->failRowWrite = true;

        try {
            $adapter->store($this->envelopeSecret('api_key', 'newer')->withUid(1));
            self::fail(self::ROW_FAILURE_MUST_PROPAGATE);
        } catch (RuntimeException $e) {
            self::assertSame(4778462882, $e->getCode(), self::REGISTRY_FAILURE_RETHROWN);
        }

        self::assertSame($before, $this->aws['api_key']);
        self::assertSame([$replaced], $this->restoredToVersions, 'the rollback names the version the update replaced, read with the previous envelope (#567)');
    }

    /**
     * @return array<string, array{AwsRestoreOutcome, string}>
     */
    public static function skippedOutcomeProvider(): array
    {
        return [
            'not applied'  => [AwsRestoreOutcome::NotApplied, 'was not acknowledged: UpdateSecretVersionStage failed twice'],
            'unconfirmed'  => [AwsRestoreOutcome::Unconfirmed, 'is unconfirmed'],
            'other writer' => [AwsRestoreOutcome::OtherWriter, 'somebody wrote since'],
        ];
    }

    #[Test]
    #[DataProvider('skippedOutcomeProvider')]
    public function aSkippedRowWriteRollbackIsLoggedOnceWithItsReason(AwsRestoreOutcome $outcome, string $reason): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));

        $this->failRowWrite  = true;
        $this->forcedOutcome = $outcome;

        try {
            $adapter->store($this->envelopeSecret('api_key', 'newer')->withUid(1));
            self::fail(self::ROW_FAILURE_MUST_PROPAGATE);
        } catch (RuntimeException $e) {
            self::assertSame(4778462882, $e->getCode(), self::REGISTRY_FAILURE_RETHROWN);
        }

        self::assertCount(1, $this->warnings, 'one warning per skipped rollback');
        self::assertStringContainsString($reason, $this->warnings[0]);
    }

    #[Test]
    public function anUpdateReadWithoutAVersionIdIsTakenBackByReadThenWrite(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));

        $before                 = $this->aws['api_key'];
        $this->versionlessReads = true;
        $this->failRowWrite     = true;

        try {
            $adapter->store($this->envelopeSecret('api_key', 'newer')->withUid(1));
            self::fail(self::ROW_FAILURE_MUST_PROPAGATE);
        } catch (RuntimeException $e) {
            self::assertSame(4778462882, $e->getCode(), 'the write itself did not fail on the missing version id');
        }

        self::assertSame($before, $this->aws['api_key'], 'put back by read-then-write');
        self::assertSame([], $this->restoredToVersions, 'no stage move without a version id');
    }

    #[Test]
    public function aStoreWithoutVersionSupportTakesAFailedUpdateBackByReadThenWrite(): void
    {
        $adapter = $this->adapter(versionedStore: false);
        $adapter->store($this->envelopeSecret('api_key'));

        $before             = $this->aws['api_key'];
        $this->failRowWrite = true;

        try {
            $adapter->store($this->envelopeSecret('api_key', 'newer')->withUid(1));
            self::fail(self::ROW_FAILURE_MUST_PROPAGATE);
        } catch (RuntimeException $e) {
            self::assertSame(4778462882, $e->getCode(), self::REGISTRY_FAILURE_RETHROWN);
        }

        self::assertSame($before, $this->aws['api_key']);
        self::assertSame([], $this->restoredToVersions, 'the conditional path needs AwsVersionedSecretStoreInterface');
    }

    #[Test]
    public function aFailedCreateDoesNotDestroyTheObjectOfAConcurrentCreate(): void
    {
        $this->failRowWrite            = true;
        $this->rowAppearsBeforeFailure = true;

        try {
            $this->adapter()->store($this->envelopeSecret('api_key'));
            self::fail(self::ROW_FAILURE_MUST_PROPAGATE);
        } catch (RuntimeException) {
            // Expected: the call above throws; if it does not, self::fail() fails the test.
        }

        self::assertArrayHasKey('api_key', $this->aws, 'a row refers to the object now');
    }

    #[Test]
    public function aFailedRowDeleteRestoresTheAwsValue(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));

        $before              = $this->aws['api_key'];
        $this->failRowDelete = true;

        try {
            $adapter->delete('api_key');
            self::fail(self::ROW_FAILURE_MUST_PROPAGATE);
        } catch (RuntimeException) {
            // Expected: the call above throws; if it does not, self::fail() fails the test.
        }

        self::assertSame($before, $this->aws['api_key']);
        self::assertArrayHasKey('api_key', $this->rows);
        // #539: the value this call destroyed is put back with a create, which
        // waits out AWS's asynchronous deletion, never with a write.
        self::assertSame(['destroy:api_key', 'create:api_key'], $this->callsAfterLastStore('api_key'));
    }

    /**
     * A name that exists again after this call destroyed it belongs to another
     * writer: the restore does not write into it, logs, and the row failure is
     * still the error reported.
     */
    #[Test]
    public function aRestoreDoesNotWriteIntoASecretAnotherWriterCreatedAfterTheDelete(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));

        $this->failRowDelete  = true;
        $this->createScript[] = function (): void {
            $this->aws['api_key'] = ['foreign' => 'value'];
        };

        try {
            $adapter->delete('api_key');
            self::fail(self::ROW_FAILURE_MUST_PROPAGATE);
        } catch (RuntimeException $e) {
            self::assertSame(4778462883, $e->getCode());
        }

        self::assertSame(['foreign' => 'value'], $this->aws['api_key']);
        self::assertCount(1, array_filter($this->warnings, static fn (string $w): bool => str_contains($w, 'was not put back')));
    }

    #[Test]
    public function restoringADanglingExternalRowRemovesAValueWrittenSince(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));

        $dangling = $adapter->retrieveIncludingDisabled('api_key');
        unset($this->aws['api_key']);
        self::assertInstanceOf(Secret::class, $dangling);
        $valueless = $dangling->withExternalStorage('aws', 'eu-central-1:typo3/api_key');
        $adapter->store($this->envelopeSecret('api_key', 'written-since')->withUid(1));

        $adapter->store($valueless);

        self::assertArrayNotHasKey('api_key', $this->aws);
    }

    #[Test]
    public function restoringAValuelessLocalRowRemovesAValueWrittenSince(): void
    {
        $this->rows['form_field'] = new Secret(identifier: 'form_field', uid: 5);
        $adapter                  = $this->adapter();
        $adapter->store($this->envelopeSecret('form_field')->withUid(5));
        self::assertArrayHasKey('form_field', $this->aws);

        $adapter->store(new Secret(identifier: 'form_field', uid: 5));

        self::assertArrayNotHasKey('form_field', $this->aws);
        self::assertSame('local', $this->rows['form_field']->getAdapter());
    }

    #[Test]
    public function aFailedRestoreOfAValuelessRowPutsTheAwsValueBack(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));
        $adapter->releaseStore('api_key');

        $before             = $this->aws['api_key'];
        $this->failRowWrite = true;

        try {
            $adapter->store(new Secret(identifier: 'api_key', uid: 1));
            self::fail(self::ROW_FAILURE_MUST_PROPAGATE);
        } catch (RuntimeException) {
            // Expected: the call above throws; if it does not, self::fail() fails the test.
        }

        self::assertSame($before, $this->aws['api_key']);
        self::assertSame(['destroy:api_key', 'create:api_key'], $this->callsAfterLastStore('api_key'));
    }

    #[Test]
    public function deleteRemovesTheAwsObjectBeforeTheRow(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));

        $adapter->delete('api_key');

        self::assertArrayNotHasKey('api_key', $this->aws);
        self::assertArrayNotHasKey('api_key', $this->rows);
        self::assertSame('destroy:api_key', end($this->awsCalls));
    }

    #[Test]
    public function deleteAndTheValuelessRestoreReadWithoutAskingForTheVersion(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));
        $adapter->releaseStore('api_key');
        $adapter->store($this->envelopeSecret('other'));
        $adapter->releaseStore('other');

        $dangling = $adapter->retrieveIncludingDisabled('other');
        self::assertInstanceOf(Secret::class, $dangling);
        $this->awsCalls = [];

        $adapter->store($this->envelopeSecret('api_key', 'newer')->withUid(1));
        $adapter->releaseStore('api_key');
        $adapter->delete('api_key');
        $adapter->store($dangling->withExternalStorage('aws', 'eu-central-1:typo3/other'));

        self::assertSame(
            ['readWithVersion:api_key', 'read:api_key', 'write:api_key', 'read:api_key', 'destroy:api_key', 'read:other', 'destroy:other'],
            $this->awsCalls,
            'only the update reads the version; the delete and the valueless store read the plain document',
        );
    }

    #[Test]
    public function deleteOfALocalSecretNeverCallsAws(): void
    {
        $this->rows['legacy'] = $this->envelopeSecret('legacy')->withUid(7);

        $this->adapter()->delete('legacy');

        self::assertArrayNotHasKey('legacy', $this->rows);
        self::assertSame([], $this->awsCalls);
    }

    #[Test]
    public function aRowWhoseAwsObjectIsGoneIsReportedNotReturnedEmpty(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));
        unset($this->aws['api_key']);

        $this->expectException(AwsSecretsManagerException::class);
        $this->expectExceptionCode(1794500009);

        $adapter->retrieve('api_key');
    }

    #[Test]
    public function theAdministrativeLookupStillReturnsARowWhoseAwsObjectIsGone(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));
        unset($this->aws['api_key']);

        $row = $adapter->retrieveIncludingDisabled('api_key');

        self::assertInstanceOf(Secret::class, $row);
        self::assertNull($row->getEncryptedValue());
        self::assertSame('aws', $row->getAdapter());
    }

    #[Test]
    public function aRowWhoseAwsObjectIsGoneCanStillBeDeleted(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));
        unset($this->aws['api_key']);

        $adapter->delete('api_key');

        self::assertArrayNotHasKey('api_key', $this->rows);
    }

    #[Test]
    public function aRowWhoseAwsObjectIsGoneIsRepairedByTheNextStore(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));
        unset($this->aws['api_key']);

        $adapter->store($this->envelopeSecret('api_key', 'replacement')->withUid(1));

        self::assertSame('replacement', $adapter->retrieve('api_key')?->getEncryptedValue());
    }

    #[Test]
    public function anAwsObjectThatBelongsToAnotherIdentifierIsRefused(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));
        $this->aws['api_key']['identifier'] = 'someone_else';

        $this->expectException(AwsSecretsManagerException::class);
        $this->expectExceptionCode(1794500010);

        $adapter->retrieve('api_key');
    }

    #[Test]
    public function anAwsObjectWithABrokenEnvelopeIsRefused(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));
        $this->aws['api_key']['encrypted_value'] = '!!not base64!!';

        $this->expectException(AwsSecretsManagerException::class);
        $this->expectExceptionCode(1794500010);

        $adapter->retrieve('api_key');
    }

    #[Test]
    public function anAwsObjectWithAnUnknownFormatIsRefused(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));
        $this->aws['api_key']['format'] = 99;

        $this->expectException(AwsSecretsManagerException::class);
        $this->expectExceptionCode(1794500010);

        $adapter->retrieve('api_key');
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function operationsOnARowOfAnotherAdapter(): iterable
    {
        yield 'store with a value' => ['store'];
        yield 'store without a value' => ['restore'];
        yield 'retrieve' => ['retrieve'];
        yield 'delete' => ['delete'];
    }

    #[Test]
    #[DataProvider('operationsOnARowOfAnotherAdapter')]
    public function aRowBoundToAnotherExternalAdapterIsNotRebuiltReboundOrDeletedHere(string $operation): void
    {
        $this->rows['api_key'] = $this->envelopeSecret('api_key')->withUid(3)->withExternalStorage('hashicorp', 'secret/data/typo3/api_key');
        $adapter               = $this->adapter();

        try {
            match ($operation) {
                'store'    => $adapter->store($this->envelopeSecret('api_key')->withUid(3)),
                'restore'  => $adapter->store(new Secret(identifier: 'api_key', uid: 3)),
                'retrieve' => $adapter->retrieve('api_key'),
                default    => $adapter->delete('api_key'),
            };
            self::fail('A row of another external adapter must be refused.');
        } catch (ConfigurationException $e) {
            self::assertSame(1794500020, $e->getCode());
            self::assertStringContainsString('"hashicorp"', $e->getMessage());
        }

        self::assertSame([], $this->awsCalls, 'AWS is never touched for it');
        self::assertSame('hashicorp', $this->rows['api_key']->getAdapter(), 'the row stays as it was');
        self::assertSame('hashicorp', $adapter->retrieveIncludingDisabled('api_key')?->getAdapter(), 'the administrative lookup still lists it');
    }

    #[Test]
    public function aSecretOfSomebodyElseUnderTheNameIsNeitherOverwrittenNorDestroyed(): void
    {
        $this->aws['api_key'] = ['unrelated' => 'value'];
        $adapter              = $this->adapter();

        try {
            $adapter->store($this->envelopeSecret('api_key'));
            self::fail('A foreign secret under the name must refuse the store.');
        } catch (AwsSecretsManagerException $e) {
            self::assertSame(1794500011, $e->getCode());
        }

        self::assertSame(['unrelated' => 'value'], $this->awsRead('api_key'));
        self::assertNotContains('write:api_key', $this->awsCalls);
        self::assertNotContains('destroy:api_key', $this->awsCalls);
        self::assertArrayNotHasKey('api_key', $this->rows);
    }

    #[Test]
    public function aSecretThatBelongsToAnotherIdentifierIsNotAdopted(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('other_key'));
        $this->aws['api_key'] = $this->aws['other_key'];
        unset($this->rows['other_key']);

        $this->expectException(AwsSecretsManagerException::class);
        $this->expectExceptionCode(1794500011);

        $adapter->store($this->envelopeSecret('api_key'));
    }

    #[Test]
    public function anUnreferencedEarlierWriteOfTheSameIdentifierIsAdoptedAndPutBackOnFailure(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));

        $orphan = $this->aws['api_key'];
        unset($this->rows['api_key']);

        $adapter->store($this->envelopeSecret('api_key', 'adopted'));
        self::assertSame('adopted', $adapter->retrieve('api_key')?->getEncryptedValue());

        unset($this->rows['api_key']);
        $this->aws['api_key'] = $orphan;
        $adopted              = $this->awsVersion('api_key');
        $this->failRowWrite   = true;

        try {
            $adapter->store($this->envelopeSecret('api_key', 'adopted-again'));
            self::fail(self::ROW_FAILURE_MUST_PROPAGATE);
        } catch (RuntimeException $e) {
            self::assertSame(4778462882, $e->getCode(), self::REGISTRY_FAILURE_RETHROWN);
        }

        self::assertSame($orphan, $this->aws['api_key'], 'the adopted secret is put back, not destroyed');
        self::assertSame([$adopted], $this->restoredToVersions, 'the rollback names the version that was adopted');
    }

    #[Test]
    public function aRowWhoseStoredLocationIsNotTheConfiguredOneIsNeitherOverwrittenNorDestroyed(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));
        // The region or the prefix changed (or a database copy runs with other
        // settings): the secret the same identifier names now is somebody else's.
        $this->rows['api_key'] = $this->rows['api_key']->withExternalStorage('aws', 'eu-central-1:elsewhere/api_key');
        $this->aws['api_key']  = ['unrelated' => 'value'];
        $this->awsCalls        = [];

        foreach (['rotate', 'delete', 'restore', 'retrieve'] as $operation) {
            try {
                match ($operation) {
                    'rotate'  => $adapter->store($this->envelopeSecret('api_key', 'newer')->withUid(1)),
                    'delete'  => $adapter->delete('api_key'),
                    'restore' => $adapter->store((new Secret(identifier: 'api_key', uid: 1))->withExternalStorage('aws', 'eu-central-1:elsewhere/api_key')),
                    default   => $adapter->retrieve('api_key'),
                };
                self::fail($operation . self::REFUSAL_EXPECTED_SUFFIX);
            } catch (AwsSecretsManagerException $e) {
                self::assertSame(1794500014, $e->getCode(), $operation);
            }
        }

        self::assertSame(['unrelated' => 'value'], $this->aws['api_key']);
        self::assertSame([], $this->awsCalls, 'AWS is not touched at the wrong location');
        self::assertArrayHasKey('api_key', $this->rows);
        self::assertSame('aws', $adapter->retrieveIncludingDisabled('api_key')?->getAdapter(), 'the administrative lookup still returns the row');
    }

    #[Test]
    public function aBoundRowWhoseSecretHoldsAnotherIdentifiersPayloadIsNeitherOverwrittenNorDestroyed(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));
        $adapter->store($this->envelopeSecret('other_key'));
        $this->aws['api_key'] = $this->aws['other_key'];

        foreach (['rotate', 'delete'] as $operation) {
            try {
                $operation === 'rotate'
                    ? $adapter->store($this->envelopeSecret('api_key', 'newer')->withUid(1))
                    : $adapter->delete('api_key');
                self::fail($operation . self::REFUSAL_EXPECTED_SUFFIX);
            } catch (AwsSecretsManagerException $e) {
                self::assertSame(1794500011, $e->getCode(), $operation);
            }
        }

        self::assertSame($this->aws['other_key'], $this->aws['api_key']);
    }

    #[Test]
    public function aRowWhoseSecretIsNotAJsonObjectCanStillBeDeleted(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));

        $this->readScript = [static fn (): never => throw AwsSecretsManagerException::malformedResponse('read', 'secret value is not valid JSON')];

        $adapter->delete('api_key');

        self::assertArrayNotHasKey('api_key', $this->aws);
        self::assertArrayNotHasKey('api_key', $this->rows);
    }

    #[Test]
    public function aBoundRowWhoseSecretCarriesAnotherInstallationsMarkerIsNeitherOverwrittenNorDestroyed(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));
        $this->aws['api_key']['installation'] = 'marker-of-installation-b';
        $theirs                               = $this->aws['api_key'];

        foreach (['rotate', 'delete'] as $operation) {
            try {
                $operation === 'rotate'
                    ? $adapter->store($this->envelopeSecret('api_key', 'newer')->withUid(1))
                    : $adapter->delete('api_key');
                self::fail($operation . self::REFUSAL_EXPECTED_SUFFIX);
            } catch (AwsSecretsManagerException $e) {
                self::assertSame(1794500011, $e->getCode(), $operation);
            }
        }

        self::assertSame($theirs, $this->aws['api_key']);
    }

    #[Test]
    public function aBoundRowWhoseSecretHoldsALegacyWriteWithoutAMarkerIsUpdatedAndStamped(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));
        unset($this->aws['api_key']['installation']);

        $adapter->store($this->envelopeSecret('api_key', 'newer')->withUid(1));

        self::assertSame(base64_encode('newer'), $this->aws['api_key']['encrypted_value']);
        self::assertArrayHasKey('installation', $this->aws['api_key'], 'the next write stamps the marker');
    }

    #[Test]
    public function aBoundRowWhoseSecretHoldsALegacyWriteOfAnotherIdentifierIsRefused(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));
        unset($this->aws['api_key']['installation']);
        $this->aws['api_key']['identifier'] = 'other_key';

        $this->expectException(AwsSecretsManagerException::class);
        $this->expectExceptionCode(1794500011);

        $adapter->delete('api_key');
    }

    #[Test]
    public function anUnreferencedWriteOfAnotherInstallationIsNotAdopted(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));

        $theirs = $this->aws['api_key'];
        unset($this->rows['api_key']);
        $this->masterKey = sodium_crypto_secretbox_keygen();

        try {
            $this->adapter()->store($this->envelopeSecret('api_key', 'mine'));
            self::fail("Another installation's secret must not be adopted.");
        } catch (AwsSecretsManagerException $e) {
            self::assertSame(1794500011, $e->getCode());
        }

        self::assertSame($theirs, $this->aws['api_key']);
    }

    #[Test]
    public function aFailedCreateAuditPutsAnAdoptedSecretBackInsteadOfDestroyingIt(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));

        $orphan = $this->aws['api_key'];
        unset($this->rows['api_key']);

        $adapter->store($this->envelopeSecret('api_key', 'adopted'));
        $adapter->compensateCreate('api_key');

        self::assertEquals($orphan, $this->aws['api_key'], 'the adopted secret is back');
        self::assertArrayNotHasKey('api_key', $this->rows, 'the row is removed');
        self::assertSame([], $this->restoredToVersions, 'an audit-failure compensation is not conditional (#567 covers only the row-write rollback)');
    }

    #[Test]
    public function aFailedCreateAuditDestroysASecretThisCallCreated(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));

        $adapter->compensateCreate('api_key');

        self::assertArrayNotHasKey('api_key', $this->aws);
        self::assertArrayNotHasKey('api_key', $this->rows);
    }

    #[Test]
    public function aFailedCreateAuditDoesNotDestroyASecretAConcurrentWriterWroteSince(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));
        $this->awsWrite('api_key', ['somebody' => 'else']);

        $adapter->compensateCreate('api_key');

        self::assertSame(['somebody' => 'else'], $this->aws['api_key']);
        self::assertArrayHasKey('api_key', $this->rows, 'the row of the secret the other writer wrote stays');
        self::assertCount(2, $this->warnings, 'the skipped rollback and the kept row are reported');
        self::assertStringNotContainsString('else', implode(' ', $this->warnings));
    }

    #[Test]
    public function aStoredEnvelopeWithAnUnknownAlgorithmIsAnUnusableObject(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));
        $this->aws['api_key']['encryption_algorithm'] = 'made-up-algorithm';

        $bare = $adapter->retrieveIncludingDisabled('api_key');
        self::assertSame('aws', $bare?->getAdapter());
        self::assertNull($bare->getEncryptedValue(), 'the administrative lookup returns the row without an envelope');

        try {
            $adapter->retrieve('api_key');
            self::fail('The read path must refuse the object.');
        } catch (AwsSecretsManagerException $e) {
            self::assertSame(1794500010, $e->getCode());
        }
    }

    #[Test]
    public function theValuelessCompensationOfACompletionPutsAnAdoptedSecretBack(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));
        $adapter->releaseStore('api_key');

        $orphan = $this->aws['api_key'];
        // The FormEngine path: the row exists without a value and the secret is
        // an unreferenced earlier write of this installation.
        $this->rows['api_key'] = new Secret(identifier: 'api_key', uid: 1);

        $adapter->store($this->envelopeSecret('api_key', 'adopted')->withUid(1));
        // VaultService compensates a failed audit write with the prior row.
        $adapter->store(new Secret(identifier: 'api_key', uid: 1));

        self::assertEquals($orphan, $this->aws['api_key'], 'the adopted secret is back, not destroyed');
        self::assertSame([], $this->restoredToVersions, 'an audit-failure compensation is not conditional (#567 covers only the row-write rollback)');
    }

    #[Test]
    public function theValuelessCompensationOfACompletionDestroysASecretItCreated(): void
    {
        $adapter               = $this->adapter();
        $this->rows['api_key'] = new Secret(identifier: 'api_key', uid: 1);

        $adapter->store($this->envelopeSecret('api_key')->withUid(1));
        $adapter->store(new Secret(identifier: 'api_key', uid: 1));

        self::assertArrayNotHasKey('api_key', $this->aws);
    }

    #[Test]
    public function aFailedRestoreOfAWriteIsReportedWithoutASecret(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));
        $adapter->releaseStore('api_key');

        $this->failRowWrite     = true;
        $this->awsWritesAllowed = 1;

        try {
            $adapter->store($this->envelopeSecret('api_key', 'newer')->withUid(1));
            self::fail(self::ROW_FAILURE_MUST_PROPAGATE);
        } catch (RuntimeException $e) {
            self::assertSame(4778462882, $e->getCode());
        }

        self::assertCount(1, $this->warnings);
        self::assertStringContainsString(SimulatedFailureException::class, $this->warnings[0]);
        self::assertStringNotContainsString('newer', $this->warnings[0]);
    }

    #[Test]
    public function releasingAStoreDropsItsCompensationRecord(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));

        $adapter->releaseStore('api_key');

        self::assertNull($this->journal->take('aws', 'api_key'));
    }

    #[Test]
    public function aCompensationWithoutARecordedStoreWarnsAndDeletes(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));

        $this->journal->forget('aws', 'api_key');

        $adapter->compensateCreate('api_key');

        self::assertCount(1, $this->warnings);

        self::assertArrayNotHasKey('api_key', $this->aws);
        self::assertArrayNotHasKey('api_key', $this->rows);
    }

    #[Test]
    public function aRollbackThatIsSkippedBecauseSomebodyWroteSinceIsReportedWithoutASecret(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));

        $this->failRowWrite                   = true;
        $this->concurrentWriterReplacesSecret = ['identifier' => 'api_key', 'format' => 1, 'winner' => true];

        try {
            $adapter->store($this->envelopeSecret('api_key', 'newer')->withUid(1));
            self::fail(self::ROW_FAILURE_MUST_PROPAGATE);
        } catch (RuntimeException) {
            // Expected: the call above throws; if it does not, self::fail() fails the test.
        }

        self::assertCount(1, $this->warnings);
        self::assertStringNotContainsString('newer', $this->warnings[0]);
    }

    #[Test]
    public function aRollbackNeverOverwritesAConcurrentWritersVersion(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));

        $this->failRowWrite                   = true;
        $this->concurrentWriterReplacesSecret = ['identifier' => 'api_key', 'format' => 1, 'winner' => true];

        try {
            $adapter->store($this->envelopeSecret('api_key', 'newer')->withUid(1));
            self::fail(self::ROW_FAILURE_MUST_PROPAGATE);
        } catch (RuntimeException) {
            // Expected: the call above throws; if it does not, self::fail() fails the test.
        }

        self::assertSame(['identifier' => 'api_key', 'format' => 1, 'winner' => true], $this->awsRead('api_key'));
    }

    #[Test]
    public function aRollbackOfACreateNeverDeletesASecretAConcurrentWriterHasWrittenSince(): void
    {
        $this->failRowWrite                   = true;
        $this->concurrentWriterReplacesSecret = ['identifier' => 'api_key', 'format' => 1, 'winner' => true];

        try {
            $this->adapter()->store($this->envelopeSecret('api_key'));
            self::fail(self::ROW_FAILURE_MUST_PROPAGATE);
        } catch (RuntimeException) {
            // Expected: the call above throws; if it does not, self::fail() fails the test.
        }

        self::assertSame(['identifier' => 'api_key', 'format' => 1, 'winner' => true], $this->awsRead('api_key'));
    }

    #[Test]
    public function aRollbackDoesNotDependOnTheOrderOfTheKeysTheServiceReturns(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));

        $orphan = $this->aws['api_key'];
        unset($this->rows['api_key']);
        $this->readKeysSorted = true;
        $this->failRowWrite   = true;

        try {
            $adapter->store($this->envelopeSecret('api_key', 'adopted'));
            self::fail(self::ROW_FAILURE_MUST_PROPAGATE);
        } catch (RuntimeException) {
            // Expected: the call above throws; if it does not, self::fail() fails the test.
        }

        self::assertEquals($orphan, $this->aws['api_key'], 'the adopted secret is put back');
    }

    #[Test]
    public function aSecretThatVanishesAndIsCreatedByAThirdPartyIsNotWrittenOver(): void
    {
        // The create is refused (the name exists), the read then finds nothing
        // (it was just deleted), and a third party creates it before the next
        // attempt, which must meet the existence check, not overwrite.
        $this->createScript = [
            static function (): never {
                throw AwsSecretsManagerException::nameExists('api_key');
            },
            function (): never {
                $this->aws['api_key']      = ['somebody' => 'else'];
                $this->versions['api_key'] = 1;

                throw AwsSecretsManagerException::nameExists('api_key');
            },
        ];
        $this->readScript = [static fn (): null => null];

        try {
            $this->adapter()->store($this->envelopeSecret('api_key'));
            self::fail('A third party secret must refuse the store.');
        } catch (AwsSecretsManagerException $e) {
            self::assertSame(1794500011, $e->getCode());
        }

        self::assertSame(['somebody' => 'else'], $this->aws['api_key']);
        self::assertNotContains('write:api_key', $this->awsCalls);
    }

    #[Test]
    public function aNameThatKeepsVanishingFailsClearlyAfterAFewAttemptsWithoutWriting(): void
    {
        $refuse = static function (): never {
            throw AwsSecretsManagerException::nameExists('api_key');
        };
        $this->createScript = [$refuse, $refuse, $refuse];
        $this->readScript   = [static fn (): null => null, static fn (): null => null, static fn (): null => null];

        try {
            $this->adapter()->store($this->envelopeSecret('api_key'));
            self::fail('An unstable name must fail.');
        } catch (AwsSecretsManagerException $e) {
            self::assertSame(1794500013, $e->getCode());
        }

        self::assertNotContains('write:api_key', $this->awsCalls);
        self::assertArrayNotHasKey('api_key', $this->rows);
    }

    #[Test]
    public function aFailedCreateDestroysOnlyTheSecretItCreated(): void
    {
        $this->failRowWrite = true;

        try {
            $this->adapter()->store($this->envelopeSecret('api_key'));
            self::fail(self::ROW_FAILURE_MUST_PROPAGATE);
        } catch (RuntimeException) {
            // Expected: the call above throws; if it does not, self::fail() fails the test.
        }

        self::assertContains('create:api_key', $this->awsCalls);
        self::assertArrayNotHasKey('api_key', $this->aws);
    }

    #[Test]
    public function registryOperationsNeverCallAws(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));

        $this->awsCalls = [];

        $adapter->exists('api_key');
        $adapter->list();
        $adapter->listSecrets();
        $adapter->getMetadata('api_key');
        $adapter->updateMetadata('api_key', ['a' => 'b']);
        $adapter->setHidden(1, true);
        $adapter->incrementReadCount(1);

        self::assertSame([], $this->awsCalls);
    }

    #[Test]
    public function identifiesItselfAndReportsAvailabilityFromConfigurationAlone(): void
    {
        self::assertSame('aws', $this->adapter()->getIdentifier());
        self::assertTrue($this->adapter()->isAvailable());
        self::assertFalse($this->adapter(endpoint: 'http://aws.example.com')->isAvailable(), 'plain http without the opt-in');
        self::assertFalse($this->adapter(region: '')->isAvailable(), 'no region');
        self::assertFalse($this->adapter(sdkInstalled: false)->isAvailable(), 'no SDK');
        self::assertSame([], $this->awsCalls, 'availability makes no network call');
    }

    /**
     * @return array<string, mixed>|null
     */
    public function awsRead(string $identifier): ?array
    {
        $this->awsCalls[] = 'read:' . $identifier;
        if ($this->readScript !== []) {
            $step = array_shift($this->readScript);
            $step();

            return null;
        }

        $data = $this->aws[$identifier] ?? null;
        if ($data !== null && $this->readKeysSorted) {
            // The service does not promise to return keys in the order sent.
            ksort($data);
        }

        return $data;
    }

    /**
     * @param array<string, mixed> $data
     */
    public function awsWrite(string $identifier, array $data): string
    {
        $this->awsCalls[] = 'write:' . $identifier;
        if ($this->awsWritesAllowed !== null && $this->awsWritesAllowed-- <= 0) {
            throw new SimulatedFailureException('aws write refused', 4778462884);
        }

        $this->aws[$identifier]       = $data;
        $this->versions[$identifier]  = ($this->versions[$identifier] ?? 0) + 1;
        $this->history[$identifier][] = $this->awsVersion($identifier);

        return $this->awsVersion($identifier);
    }

    public function awsVersion(string $identifier): string
    {
        return 'v' . ($this->versions[$identifier] ?? 0);
    }

    /**
     * @param array<string, mixed> $data
     */
    public function awsCreate(string $identifier, array $data): string
    {
        $this->awsCalls[] = 'create:' . $identifier;
        if ($this->createScript !== []) {
            $step = array_shift($this->createScript);
            $step();
        }

        if (array_key_exists($identifier, $this->aws)) {
            throw AwsSecretsManagerException::nameExists($identifier);
        }

        $this->aws[$identifier]      = $data;
        $this->versions[$identifier] = 1;
        $this->history[$identifier]  = ['v1'];

        return 'v1';
    }

    /**
     * Whether the version is an earlier one of the secret, which a stage move
     * can make current again.
     */
    public function awsHasEarlierVersion(string $identifier, string $versionId): bool
    {
        $history = $this->history[$identifier] ?? [];

        return in_array($versionId, $history, true) && $versionId !== $this->awsVersion($identifier);
    }

    public function forcedOutcome(): ?AwsRestoreOutcome
    {
        return $this->forcedOutcome;
    }

    public function awsVersionForRead(string $identifier): ?string
    {
        return $this->versionlessReads ? null : $this->awsVersion($identifier);
    }

    public function recordVersionedRead(string $identifier): void
    {
        $this->awsCalls[] = 'readWithVersion:' . $identifier;
    }

    public function recordRestoreTo(string $previousVersionId): void
    {
        $this->restoredToVersions[] = $previousVersionId;
    }

    public function recordWarning(string $message): void
    {
        $this->warnings[] = $message;
    }

    public function awsDestroy(string $identifier): void
    {
        $this->awsCalls[] = 'destroy:' . $identifier;
        unset($this->aws[$identifier], $this->versions[$identifier], $this->history[$identifier]);
    }

    /**
     * The AWS calls for one secret after its last write or create from a
     * store(), i.e. the calls of the delete or restore under test.
     *
     * @return list<string>
     */
    private function callsAfterLastStore(string $identifier): array
    {
        $calls = array_values(array_filter(
            $this->awsCalls,
            static fn (string $call): bool => str_ends_with($call, ':' . $identifier) && !str_starts_with($call, 'read:') && !str_starts_with($call, 'version:'),
        ));
        $destroy = array_search('destroy:' . $identifier, $calls, true);

        return $destroy === false ? $calls : array_slice($calls, (int) $destroy);
    }

    private function envelopeSecret(string $identifier, string $value = self::BINARY_VALUE): Secret
    {
        return new Secret(
            identifier: $identifier,
            encryptedValue: $value,
            encryptedDek: 'wrapped-dek',
            dekNonce: 'dek-nonce',
            valueNonce: 'value-nonce',
            encryptionVersion: 2,
            encryptionAlgorithm: 'xchacha20poly1305',
            valueChecksum: hash('sha256', $value),
        );
    }

    private function adapter(string $endpoint = '', string $region = 'eu-central-1', bool $sdkInstalled = true, bool $versionedStore = true): AwsSecretsManagerAdapter
    {
        $repository = $this->repository();

        $configuration = $this->createMock(ExtensionConfigurationInterface::class);
        $configuration->method('getAwsConfig')->willReturn(new AwsSecretsConfig(
            region: $region,
            secretPrefix: 'typo3/',
            endpoint: $endpoint,
        ));

        $kv = $this->versionedStore($sdkInstalled);

        if (!$versionedStore) {
            // A store implementing only AwsSecretStoreInterface, as one written
            // before #567 does.
            $kv = $this->unversionedStore($kv);
        }

        $masterKey = $this->createMock(MasterKeyProviderInterface::class);
        $masterKey->method('getMasterKey')->willReturnCallback(fn (): string => $this->masterKey);

        $logger = $this->warningLogger();

        return new AwsSecretsManagerAdapter(new LocalEncryptionAdapter($repository), $kv, $configuration, new InstallationMarker($masterKey), $this->journal, $logger);
    }

    private function repository(): SecretRepositoryInterface
    {
        $repository = $this->createMock(SecretRepositoryInterface::class);
        $repository->method('findByIdentifier')->willReturnCallback(
            fn (string $identifier): ?Secret => $this->rows[$identifier] ?? null,
        );
        $repository->method('findByIdentifierIncludingDisabled')->willReturnCallback(
            fn (string $identifier): ?Secret => $this->rows[$identifier] ?? null,
        );
        $repository->method('exists')->willReturnCallback(
            fn (string $identifier): bool => isset($this->rows[$identifier]),
        );
        $repository->method('findIdentifiers')->willReturnCallback(
            fn (): array => array_keys($this->rows),
        );
        $repository->method('findAllWithFilters')->willReturnCallback(
            fn (): array => array_values($this->rows),
        );
        $repository->method('save')->willReturnCallback(function (Secret $secret): Secret {
            if ($this->failRowWrite) {
                if ($this->concurrentWriterReplacesSecret !== null) {
                    $this->awsWrite($secret->getIdentifier(), $this->concurrentWriterReplacesSecret);
                }

                if ($this->rowAppearsBeforeFailure) {
                    $this->rows[$secret->getIdentifier()] = $secret->withUid(99);
                }

                throw new SimulatedFailureException('row write failed', 4778462882);
            }

            $saved                               = $secret->getUid() === null ? $secret->withUid(count($this->rows) + 1) : $secret;
            $this->rows[$saved->getIdentifier()] = $saved;

            return $saved;
        });
        $repository->method('delete')->willReturnCallback(function (Secret $secret): void {
            if ($this->failRowDelete) {
                throw new SimulatedFailureException('row delete failed', 4778462883);
            }

            unset($this->rows[$secret->getIdentifier()]);
        });

        return $repository;
    }

    private function versionedStore(bool $sdkInstalled): AwsSecretStoreInterface&AwsVersionedSecretStoreInterface
    {
        return new class ($this, $sdkInstalled) implements AwsSecretStoreInterface, AwsVersionedSecretStoreInterface {
            public function __construct(private readonly AwsSecretsManagerAdapterTest $test, private readonly bool $sdkInstalled) {}

            public function isSdkInstalled(): bool
            {
                return $this->sdkInstalled;
            }

            public function read(string $identifier): ?array
            {
                return $this->test->awsRead($identifier);
            }

            public function readWithVersion(string $identifier): ?array
            {
                $this->test->recordVersionedRead($identifier);
                $data = $this->test->awsRead($identifier);

                return $data === null ? null : ['data' => $data, 'versionId' => $this->test->awsVersionForRead($identifier)];
            }

            public function create(string $identifier, array $data): string
            {
                return $this->test->awsCreate($identifier, $data);
            }

            public function write(string $identifier, array $data): string
            {
                return $this->test->awsWrite($identifier, $data);
            }

            public function restoreToVersionIfCurrent(string $identifier, array $data, string $versionId, string $previousVersionId): AwsRestoreOutcome
            {
                $this->test->recordRestoreTo($previousVersionId);

                $forced = $this->test->forcedOutcome();
                if ($forced instanceof AwsRestoreOutcome) {
                    return $forced;
                }

                // A stage move: AWSCURRENT must still be on the version the
                // write created, and the one to move back to an earlier one.
                if ($this->test->awsVersion($identifier) !== $versionId) {
                    return AwsRestoreOutcome::OtherWriter;
                }

                if (!$this->test->awsHasEarlierVersion($identifier, $previousVersionId)) {
                    throw new LogicException('MoveToVersionId ' . $previousVersionId . ' is not an earlier version of ' . $identifier . '.', 1794567010);
                }

                return $this->restoreIfCurrent($identifier, $data, $versionId) ? AwsRestoreOutcome::Applied : AwsRestoreOutcome::OtherWriter;
            }

            public function restoreIfCurrent(string $identifier, array $data, string $versionId): bool
            {
                if ($this->test->awsVersion($identifier) !== $versionId) {
                    return false;
                }

                $this->test->awsWrite($identifier, $data);

                return true;
            }

            public function destroyIfCurrent(string $identifier, string $versionId): bool
            {
                if ($this->test->awsVersion($identifier) !== $versionId) {
                    return false;
                }

                $this->test->awsDestroy($identifier);

                return true;
            }

            public function destroy(string $identifier): void
            {
                $this->test->awsDestroy($identifier);
            }

            public function reference(string $identifier): string
            {
                return 'eu-central-1:typo3/' . $identifier;
            }
        };
    }

    private function unversionedStore(AwsSecretStoreInterface $inner): AwsSecretStoreInterface
    {
        return new class ($inner) implements AwsSecretStoreInterface {
            public function __construct(private readonly AwsSecretStoreInterface $inner) {}

            public function isSdkInstalled(): bool
            {
                return $this->inner->isSdkInstalled();
            }

            public function read(string $identifier): ?array
            {
                return $this->inner->read($identifier);
            }

            public function create(string $identifier, array $data): string
            {
                return $this->inner->create($identifier, $data);
            }

            public function write(string $identifier, array $data): string
            {
                return $this->inner->write($identifier, $data);
            }

            public function restoreIfCurrent(string $identifier, array $data, string $versionId): bool
            {
                return $this->inner->restoreIfCurrent($identifier, $data, $versionId);
            }

            public function destroyIfCurrent(string $identifier, string $versionId): bool
            {
                return $this->inner->destroyIfCurrent($identifier, $versionId);
            }

            public function destroy(string $identifier): void
            {
                $this->inner->destroy($identifier);
            }

            public function reference(string $identifier): string
            {
                return $this->inner->reference($identifier);
            }
        };
    }

    private function warningLogger(): AbstractLogger
    {
        return new class ($this) extends AbstractLogger {
            public function __construct(private readonly AwsSecretsManagerAdapterTest $test) {}

            public function log($level, string|Stringable $message, array $context = []): void
            {
                if ($level === 'warning') {
                    $this->test->recordWarning((string) $message);
                }
            }
        };
    }
}
