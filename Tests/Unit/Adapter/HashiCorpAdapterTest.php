<?php

/*
 * Copyright (c) 2025-2026 Netresearch DTT GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Adapter;

use Netresearch\NrVault\Adapter\HashiCorpAdapter;
use Netresearch\NrVault\Adapter\LocalEncryptionAdapter;
use Netresearch\NrVault\Configuration\Dto\VaultServerConfig;
use Netresearch\NrVault\Configuration\ExtensionConfigurationInterface;
use Netresearch\NrVault\Crypto\MasterKeyProviderInterface;
use Netresearch\NrVault\Domain\Model\Secret;
use Netresearch\NrVault\Domain\Repository\SecretRepositoryInterface;
use Netresearch\NrVault\Exception\ConfigurationException;
use Netresearch\NrVault\Exception\HashiCorpException;
use Netresearch\NrVault\Storage\ExternalStoreJournal;
use Netresearch\NrVault\Storage\HashiCorp\AtomicKvStoreInterface;
use Netresearch\NrVault\Storage\HashiCorp\KvStoreInterface;
use Netresearch\NrVault\Storage\HashiCorp\LegacyKvStoreNotice;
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

#[CoversClass(HashiCorpAdapter::class)]
#[AllowMockObjectsWithoutExpectations]
final class HashiCorpAdapterTest extends TestCase
{
    private const BINARY_VALUE = "cipher\x00\xff\x10text";

    private const ROW_FAILURE_MUST_PROPAGATE = 'The row failure must propagate.';

    private const REFUSAL_EXPECTED_SUFFIX = ' must be refused.';

    /** @var array<string, Secret> */
    private array $rows = [];

    /** @var array<string, array<string, mixed>> */
    private array $vault = [];

    /** @var list<string> */
    private array $vaultCalls = [];

    private bool $failRowWrite = false;

    private bool $failRowDelete = false;

    private bool $rowAppearsBeforeFailure = false;

    /** @var array<string, int> */
    private array $versions = [];

    /** @var array<string, mixed>|null */
    private ?array $concurrentWriterReplacesKey = null;

    private bool $readKeysSorted = false;

    private ?int $vaultWritesAllowed = null;

    /** @var list<string> */
    private array $warnings = [];

    private string $masterKey = 'unit-test-master-key-of-this-installation';

    private ExternalStoreJournal $journal;

    /** @var list<callable(): mixed> */
    private array $createScript = [];

    /** @var list<callable(): mixed> */
    private array $readScript = [];

    protected function setUp(): void
    {
        parent::setUp();

        $this->rows                        = [];
        $this->vault                       = [];
        $this->vaultCalls                  = [];
        $this->failRowWrite                = false;
        $this->failRowDelete               = false;
        $this->rowAppearsBeforeFailure     = false;
        $this->versions                    = [];
        $this->concurrentWriterReplacesKey = null;
        $this->readKeysSorted              = false;
        $this->createScript                = [];
        $this->readScript                  = [];
        $this->warnings                    = [];
        $this->vaultWritesAllowed          = null;
        $this->masterKey                   = 'unit-test-master-key-of-this-installation';
        $this->journal                     = new ExternalStoreJournal();

        LegacyKvStoreNotice::reset();
    }

    #[Test]
    public function aNewSecretKeepsItsEnvelopeInVaultAndOnlyAPointerInTheRow(): void
    {
        $stored = $this->adapter()->store($this->envelopeSecret('api_key'));

        self::assertSame(1, $stored->getUid());
        $row = $this->rows['api_key'];
        self::assertSame('hashicorp', $row->getAdapter());
        self::assertSame('secret/data/typo3/api_key', $row->getExternalReference());
        self::assertNull($row->getEncryptedValue(), 'the row holds no ciphertext');
        self::assertSame('', $row->getEncryptedDek());
        self::assertSame('', $row->getValueChecksum());

        self::assertArrayHasKey('api_key', $this->vault);
        self::assertSame(base64_encode(self::BINARY_VALUE), $this->vault['api_key']['encrypted_value']);
    }

    #[Test]
    public function retrieveRebuildsTheExactEnvelopeFromVault(): void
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
    public function retrieveOfAnUnknownSecretNeverCallsVault(): void
    {
        self::assertNull($this->adapter()->retrieve('missing'));
        self::assertSame([], $this->vaultCalls);
    }

    #[Test]
    public function aSecretStoredLocallyBeforeTheSwitchStaysLocal(): void
    {
        $this->rows['legacy'] = $this->envelopeSecret('legacy')->withUid(7);
        $adapter              = $this->adapter();

        $adapter->store($this->envelopeSecret('legacy')->withUid(7));

        self::assertSame('local', $this->rows['legacy']->getAdapter());
        self::assertNotNull($this->rows['legacy']->getEncryptedValue(), 'the envelope stays in the row');
        self::assertSame([], $this->vaultCalls, 'Vault is never touched for a local secret');
        self::assertSame('local', $adapter->retrieve('legacy')?->getAdapter());
        self::assertSame([], $this->vaultCalls);
    }

    #[Test]
    public function aRowThatExistsWithoutAValueMovesToVaultWhenTheValueArrives(): void
    {
        $this->rows['form_field'] = new Secret(identifier: 'form_field', uid: 5);

        $this->adapter()->store($this->envelopeSecret('form_field')->withUid(5));

        self::assertSame('hashicorp', $this->rows['form_field']->getAdapter());
        self::assertSame(5, $this->rows['form_field']->getUid());
        self::assertArrayHasKey('form_field', $this->vault);
    }

    #[Test]
    public function restoringAValuelessRowDoesNotMarkItAsVaultBacked(): void
    {
        $this->adapter()->store(new Secret(identifier: 'form_field', uid: 5));

        self::assertSame('local', $this->rows['form_field']->getAdapter());
        self::assertSame([], $this->vaultCalls);
    }

    #[Test]
    public function rotatingWritesANewVaultVersionAndKeepsTheRowPointer(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));

        $first = $this->vault['api_key']['encrypted_value'];

        $rotated = $this->envelopeSecret('api_key', "rotated\x01value")->withUid(1);
        $adapter->store($rotated);

        self::assertNotSame($first, $this->vault['api_key']['encrypted_value']);
        self::assertSame("rotated\x01value", $adapter->retrieve('api_key')?->getEncryptedValue());
        self::assertSame('hashicorp', $this->rows['api_key']->getAdapter());
    }

    #[Test]
    public function aFailedFirstInsertRemovesTheValueItJustWroteToVault(): void
    {
        $this->failRowWrite = true;

        try {
            $this->adapter()->store($this->envelopeSecret('api_key'));
            self::fail(self::ROW_FAILURE_MUST_PROPAGATE);
        } catch (RuntimeException $e) {
            self::assertSame('row write failed', $e->getMessage());
        }

        self::assertArrayNotHasKey('api_key', $this->vault, 'no orphan value is left in Vault');
        self::assertContains('destroy:api_key', $this->vaultCalls);
    }

    #[Test]
    public function aFailedUpdateKeepsTheExistingVaultObject(): void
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

        self::assertArrayHasKey('api_key', $this->vault);
        self::assertNotContains('destroy:api_key', $this->vaultCalls);
    }

    #[Test]
    public function aFailedUpdateRestoresThePreviousEnvelopeInVault(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));

        $before             = $this->vault['api_key'];
        $this->failRowWrite = true;

        try {
            $adapter->store($this->envelopeSecret('api_key', 'newer')->withUid(1));
            self::fail(self::ROW_FAILURE_MUST_PROPAGATE);
        } catch (RuntimeException) {
            // Expected: the call above throws; if it does not, self::fail() fails the test.
        }

        self::assertSame($before, $this->vault['api_key']);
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

        self::assertArrayHasKey('api_key', $this->vault, 'a row refers to the object now');
    }

    #[Test]
    public function aFailedRowDeleteRestoresTheVaultValue(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));

        $before              = $this->vault['api_key'];
        $this->failRowDelete = true;

        try {
            $adapter->delete('api_key');
            self::fail(self::ROW_FAILURE_MUST_PROPAGATE);
        } catch (RuntimeException) {
            // Expected: the call above throws; if it does not, self::fail() fails the test.
        }

        self::assertSame($before, $this->vault['api_key']);
        self::assertArrayHasKey('api_key', $this->rows);
    }

    #[Test]
    public function restoringADanglingExternalRowRemovesAValueWrittenSince(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));

        $dangling = $adapter->retrieveIncludingDisabled('api_key');
        unset($this->vault['api_key']);
        self::assertInstanceOf(Secret::class, $dangling);
        $valueless = $dangling->withExternalStorage('hashicorp', 'secret/data/typo3/api_key');
        $adapter->store($this->envelopeSecret('api_key', 'written-since')->withUid(1));

        $adapter->store($valueless);

        self::assertArrayNotHasKey('api_key', $this->vault);
    }

    #[Test]
    public function restoringAValuelessLocalRowRemovesAValueWrittenSince(): void
    {
        $this->rows['form_field'] = new Secret(identifier: 'form_field', uid: 5);
        $adapter                  = $this->adapter();
        $adapter->store($this->envelopeSecret('form_field')->withUid(5));
        self::assertArrayHasKey('form_field', $this->vault);

        $adapter->store(new Secret(identifier: 'form_field', uid: 5));

        self::assertArrayNotHasKey('form_field', $this->vault);
        self::assertSame('local', $this->rows['form_field']->getAdapter());
    }

    #[Test]
    public function aFailedRestoreOfAValuelessRowPutsTheVaultValueBack(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));
        $adapter->releaseStore('api_key');

        $before             = $this->vault['api_key'];
        $this->failRowWrite = true;

        try {
            $adapter->store(new Secret(identifier: 'api_key', uid: 1));
            self::fail(self::ROW_FAILURE_MUST_PROPAGATE);
        } catch (RuntimeException) {
            // Expected: the call above throws; if it does not, self::fail() fails the test.
        }

        self::assertSame($before, $this->vault['api_key']);
    }

    #[Test]
    public function deleteRemovesTheVaultObjectBeforeTheRow(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));

        $adapter->delete('api_key');

        self::assertArrayNotHasKey('api_key', $this->vault);
        self::assertArrayNotHasKey('api_key', $this->rows);
        self::assertSame('destroy:api_key', end($this->vaultCalls));
    }

    #[Test]
    public function deleteOfALocalSecretNeverCallsVault(): void
    {
        $this->rows['legacy'] = $this->envelopeSecret('legacy')->withUid(7);

        $this->adapter()->delete('legacy');

        self::assertArrayNotHasKey('legacy', $this->rows);
        self::assertSame([], $this->vaultCalls);
    }

    #[Test]
    public function aRowWhoseVaultObjectIsGoneIsReportedNotReturnedEmpty(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));
        unset($this->vault['api_key']);

        $this->expectException(HashiCorpException::class);
        $this->expectExceptionCode(1794400009);

        $adapter->retrieve('api_key');
    }

    #[Test]
    public function theAdministrativeLookupStillReturnsARowWhoseVaultObjectIsGone(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));
        unset($this->vault['api_key']);

        $row = $adapter->retrieveIncludingDisabled('api_key');

        self::assertInstanceOf(Secret::class, $row);
        self::assertNull($row->getEncryptedValue());
        self::assertSame('hashicorp', $row->getAdapter());
    }

    #[Test]
    public function aRowWhoseVaultObjectIsGoneCanStillBeDeleted(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));
        unset($this->vault['api_key']);

        $adapter->delete('api_key');

        self::assertArrayNotHasKey('api_key', $this->rows);
    }

    #[Test]
    public function aRowWhoseVaultObjectIsGoneIsRepairedByTheNextStore(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));
        unset($this->vault['api_key']);

        $adapter->store($this->envelopeSecret('api_key', 'replacement')->withUid(1));

        self::assertSame('replacement', $adapter->retrieve('api_key')?->getEncryptedValue());
    }

    #[Test]
    public function aVaultObjectThatBelongsToAnotherIdentifierIsRefused(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));
        $this->vault['api_key']['identifier'] = 'someone_else';

        $this->expectException(HashiCorpException::class);
        $this->expectExceptionCode(1794400010);

        $adapter->retrieve('api_key');
    }

    #[Test]
    public function aVaultObjectWithABrokenEnvelopeIsRefused(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));
        $this->vault['api_key']['encrypted_value'] = '!!not base64!!';

        $this->expectException(HashiCorpException::class);
        $this->expectExceptionCode(1794400010);

        $adapter->retrieve('api_key');
    }

    #[Test]
    public function aVaultObjectWithAnUnknownFormatIsRefused(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));
        $this->vault['api_key']['format'] = 99;

        $this->expectException(HashiCorpException::class);
        $this->expectExceptionCode(1794400010);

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
        $this->rows['api_key'] = $this->envelopeSecret('api_key')->withUid(3)->withExternalStorage('aws', 'eu-central-1:typo3/api_key');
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
            self::assertStringContainsString('"aws"', $e->getMessage());
        }

        self::assertSame([], $this->vaultCalls, 'Vault is never touched for it');
        self::assertSame('aws', $this->rows['api_key']->getAdapter(), 'the row stays as it was');
        self::assertSame('aws', $adapter->retrieveIncludingDisabled('api_key')?->getAdapter(), 'the administrative lookup still lists it');
    }

    #[Test]
    public function dataOfSomebodyElseAtTheKvPathIsNeitherOverwrittenNorDestroyed(): void
    {
        $this->vault['api_key'] = ['unrelated' => 'value'];
        $adapter                = $this->adapter();

        try {
            $adapter->store($this->envelopeSecret('api_key'));
            self::fail('Foreign data at the path must refuse the store.');
        } catch (HashiCorpException $e) {
            self::assertSame(1794400012, $e->getCode());
        }

        self::assertSame(['unrelated' => 'value'], $this->vaultRead('api_key'));
        self::assertNotContains('write:api_key', $this->vaultCalls);
        self::assertNotContains('destroy:api_key', $this->vaultCalls);
        self::assertArrayNotHasKey('api_key', $this->rows);
    }

    #[Test]
    public function anObjectThatBelongsToAnotherIdentifierIsNotAdopted(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('other_key'));
        $this->vault['api_key'] = $this->vault['other_key'];
        unset($this->rows['other_key']);

        $this->expectException(HashiCorpException::class);
        $this->expectExceptionCode(1794400012);

        $adapter->store($this->envelopeSecret('api_key'));
    }

    #[Test]
    public function anUnreferencedEarlierWriteOfTheSameIdentifierIsAdoptedAndPutBackOnFailure(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));

        $orphan = $this->vault['api_key'];
        unset($this->rows['api_key']);

        $adapter->store($this->envelopeSecret('api_key', 'adopted'));
        self::assertSame('adopted', $adapter->retrieve('api_key')?->getEncryptedValue());

        unset($this->rows['api_key']);
        $this->vault['api_key'] = $orphan;
        $this->failRowWrite     = true;

        try {
            $adapter->store($this->envelopeSecret('api_key', 'adopted-again'));
            self::fail(self::ROW_FAILURE_MUST_PROPAGATE);
        } catch (RuntimeException) {
            // Expected: the call above throws; if it does not, self::fail() fails the test.
        }

        self::assertSame($orphan, $this->vaultRead('api_key'), 'the adopted object is put back, not destroyed');
    }

    #[Test]
    public function anAtomicStoreClaimsTheKeyWithOneCreateAndNoSeparateCheck(): void
    {
        $this->adapter()->store($this->envelopeSecret('api_key'));

        self::assertSame(['create:api_key'], $this->vaultCalls);
    }

    #[Test]
    public function aKeyCreatedByAnotherWriterBeforeTheCreateIsRefusedAndNothingIsDestroyed(): void
    {
        $this->vault['api_key'] = ['unrelated' => 'value'];
        $this->failRowWrite     = true;

        try {
            $this->adapter()->store($this->envelopeSecret('api_key'));
            self::fail('The store must be refused.');
        } catch (HashiCorpException $e) {
            self::assertSame(1794400012, $e->getCode());
        }

        self::assertSame(['create:api_key', 'read:api_key'], $this->vaultCalls, 'no write and no destroy follows the refused create');
        self::assertSame(['unrelated' => 'value'], $this->vaultRead('api_key'));
    }

    #[Test]
    public function aKeyThatVanishesAndIsCreatedByAThirdPartyIsNotWrittenOver(): void
    {
        $this->createScript = [
            static function (): never {
                throw HashiCorpException::keyExists('api_key');
            },
            function (): never {
                $this->vault['api_key']    = ['somebody' => 'else'];
                $this->versions['api_key'] = 1;

                throw HashiCorpException::keyExists('api_key');
            },
        ];
        $this->readScript = [static fn (): null => null];

        try {
            $this->adapter()->store($this->envelopeSecret('api_key'));
            self::fail('A third party key must refuse the store.');
        } catch (HashiCorpException $e) {
            self::assertSame(1794400012, $e->getCode());
        }

        self::assertSame(['somebody' => 'else'], $this->vault['api_key']);
        self::assertNotContains('write:api_key', $this->vaultCalls);
    }

    #[Test]
    public function aKeyThatKeepsVanishingFailsClearlyAfterAFewAttemptsWithoutWriting(): void
    {
        $refuse = static function (): never {
            throw HashiCorpException::keyExists('api_key');
        };
        $this->createScript = [$refuse, $refuse, $refuse];
        $this->readScript   = [static fn (): null => null, static fn (): null => null, static fn (): null => null];

        try {
            $this->adapter()->store($this->envelopeSecret('api_key'));
            self::fail('An unstable key must fail.');
        } catch (HashiCorpException $e) {
            self::assertSame(1794400014, $e->getCode());
        }

        self::assertNotContains('write:api_key', $this->vaultCalls);
        self::assertArrayNotHasKey('api_key', $this->rows);
    }

    #[Test]
    public function aRowWhoseStoredLocationIsNotTheConfiguredOneIsNeitherOverwrittenNorDestroyed(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));
        // The operator changed hashicorp.path (or a database copy runs with
        // another one): the key the same identifier names now is somebody else's.
        $this->rows['api_key']  = $this->rows['api_key']->withExternalStorage('hashicorp', 'secret/data/elsewhere/api_key');
        $this->vault['api_key'] = ['unrelated' => 'value'];
        $this->vaultCalls       = [];

        foreach (['rotate', 'delete', 'restore', 'retrieve'] as $operation) {
            try {
                match ($operation) {
                    'rotate'  => $adapter->store($this->envelopeSecret('api_key', 'newer')->withUid(1)),
                    'delete'  => $adapter->delete('api_key'),
                    'restore' => $adapter->store((new Secret(identifier: 'api_key', uid: 1))->withExternalStorage('hashicorp', 'secret/data/elsewhere/api_key')),
                    default   => $adapter->retrieve('api_key'),
                };
                self::fail($operation . self::REFUSAL_EXPECTED_SUFFIX);
            } catch (HashiCorpException $e) {
                self::assertSame(1794400015, $e->getCode(), $operation);
            }
        }

        self::assertSame(['unrelated' => 'value'], $this->vault['api_key']);
        self::assertSame([], $this->vaultCalls, 'Vault is not touched at the wrong location');
        self::assertArrayHasKey('api_key', $this->rows);
        self::assertSame('hashicorp', $adapter->retrieveIncludingDisabled('api_key')?->getAdapter(), 'the administrative lookup still returns the row');
    }

    #[Test]
    public function aBoundRowWhoseKeyHoldsAnotherIdentifiersPayloadIsNeitherOverwrittenNorDestroyed(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));
        $adapter->store($this->envelopeSecret('other_key'));
        $this->vault['api_key'] = $this->vault['other_key'];

        foreach (['rotate', 'delete'] as $operation) {
            try {
                $operation === 'rotate'
                    ? $adapter->store($this->envelopeSecret('api_key', 'newer')->withUid(1))
                    : $adapter->delete('api_key');
                self::fail($operation . self::REFUSAL_EXPECTED_SUFFIX);
            } catch (HashiCorpException $e) {
                self::assertSame(1794400012, $e->getCode(), $operation);
            }
        }

        self::assertSame($this->vault['other_key'], $this->vault['api_key']);
    }

    #[Test]
    public function aBoundRowWhoseKeyCarriesAnotherInstallationsMarkerIsNeitherOverwrittenNorDestroyed(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));
        $this->vault['api_key']['installation'] = 'marker-of-installation-b';
        $theirs                                 = $this->vault['api_key'];

        foreach (['rotate', 'delete'] as $operation) {
            try {
                $operation === 'rotate'
                    ? $adapter->store($this->envelopeSecret('api_key', 'newer')->withUid(1))
                    : $adapter->delete('api_key');
                self::fail($operation . self::REFUSAL_EXPECTED_SUFFIX);
            } catch (HashiCorpException $e) {
                self::assertSame(1794400012, $e->getCode(), $operation);
            }
        }

        self::assertSame($theirs, $this->vault['api_key']);
    }

    #[Test]
    public function aBoundRowWhoseKeyHoldsALegacyWriteWithoutAMarkerIsUpdatedAndStamped(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));
        unset($this->vault['api_key']['installation']);

        $adapter->store($this->envelopeSecret('api_key', 'newer')->withUid(1));

        self::assertSame(base64_encode('newer'), $this->vault['api_key']['encrypted_value']);
        self::assertArrayHasKey('installation', $this->vault['api_key'], 'the next write stamps the marker');
    }

    #[Test]
    public function aBoundRowWhoseKeyHoldsALegacyWriteOfAnotherIdentifierIsRefused(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));
        unset($this->vault['api_key']['installation']);
        $this->vault['api_key']['identifier'] = 'other_key';

        $this->expectException(HashiCorpException::class);
        $this->expectExceptionCode(1794400012);

        $adapter->delete('api_key');
    }

    #[Test]
    public function anUnreferencedWriteOfAnotherInstallationIsNotAdopted(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));

        $theirs = $this->vault['api_key'];
        unset($this->rows['api_key']);
        $this->masterKey = 'the-master-key-of-installation-b';

        try {
            $this->adapter()->store($this->envelopeSecret('api_key', 'mine'));
            self::fail("Another installation's key must not be adopted.");
        } catch (HashiCorpException $e) {
            self::assertSame(1794400012, $e->getCode());
        }

        self::assertSame($theirs, $this->vault['api_key']);
    }

    #[Test]
    public function aFailedCreateAuditPutsAnAdoptedKeyBackInsteadOfDestroyingIt(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));

        $orphan = $this->vault['api_key'];
        unset($this->rows['api_key']);

        $adapter->store($this->envelopeSecret('api_key', 'adopted'));
        $adapter->compensateCreate('api_key');

        self::assertEquals($orphan, $this->vault['api_key'], 'the adopted key is back');
        self::assertArrayNotHasKey('api_key', $this->rows, 'the row is removed');
    }

    #[Test]
    public function aFailedCreateAuditDestroysAKeyThisCallCreated(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));

        $adapter->compensateCreate('api_key');

        self::assertArrayNotHasKey('api_key', $this->vault);
        self::assertArrayNotHasKey('api_key', $this->rows);
    }

    #[Test]
    public function aFailedCreateAuditDoesNotDestroyAKeyAConcurrentWriterWroteSince(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));
        $this->vaultWrite('api_key', ['somebody' => 'else']);

        $adapter->compensateCreate('api_key');

        self::assertSame(['somebody' => 'else'], $this->vault['api_key']);
        self::assertArrayHasKey('api_key', $this->rows, 'the row of the key the other writer wrote stays');
        self::assertCount(2, $this->warnings, 'the skipped rollback and the kept row are reported');
        self::assertStringNotContainsString('else', implode(' ', $this->warnings));
    }

    #[Test]
    public function aStoredEnvelopeWithAnUnknownAlgorithmIsAnUnusableObject(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));
        $this->vault['api_key']['encryption_algorithm'] = 'made-up-algorithm';

        $bare = $adapter->retrieveIncludingDisabled('api_key');
        self::assertSame('hashicorp', $bare?->getAdapter());
        self::assertNull($bare->getEncryptedValue(), 'the administrative lookup returns the row without an envelope');

        try {
            $adapter->retrieve('api_key');
            self::fail('The read path must refuse the object.');
        } catch (HashiCorpException $e) {
            self::assertSame(1794400010, $e->getCode());
        }
    }

    #[Test]
    public function releasingAStoreDropsItsCompensationRecord(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));

        $adapter->releaseStore('api_key');

        self::assertNull($this->journal->take('hashicorp', 'api_key'));
    }

    #[Test]
    public function theValuelessCompensationOfACompletionPutsAnAdoptedKeyBack(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));
        $adapter->releaseStore('api_key');

        $orphan = $this->vault['api_key'];
        // The FormEngine path: the row exists without a value and the key is an
        // unreferenced earlier write of this installation.
        $this->rows['api_key'] = new Secret(identifier: 'api_key', uid: 1);

        $adapter->store($this->envelopeSecret('api_key', 'adopted')->withUid(1));
        // VaultService compensates a failed audit write with the prior row.
        $adapter->store(new Secret(identifier: 'api_key', uid: 1));

        self::assertEquals($orphan, $this->vault['api_key'], 'the adopted key is back, not destroyed');
    }

    #[Test]
    public function theValuelessCompensationOfACompletionDestroysAKeyItCreated(): void
    {
        $adapter               = $this->adapter();
        $this->rows['api_key'] = new Secret(identifier: 'api_key', uid: 1);

        $adapter->store($this->envelopeSecret('api_key')->withUid(1));
        $adapter->store(new Secret(identifier: 'api_key', uid: 1));

        self::assertArrayNotHasKey('api_key', $this->vault);
    }

    #[Test]
    public function aFailedRestoreOfAWriteIsReportedWithoutASecret(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));
        $adapter->releaseStore('api_key');

        $this->failRowWrite       = true;
        $this->vaultWritesAllowed = 1;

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
    public function aCompensationWithoutARecordedStoreWarnsAndDeletes(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));

        $this->journal->forget('hashicorp', 'api_key');

        $adapter->compensateCreate('api_key');

        self::assertCount(1, $this->warnings);

        self::assertArrayNotHasKey('api_key', $this->vault);
        self::assertArrayNotHasKey('api_key', $this->rows);
    }

    #[Test]
    public function aRollbackThatIsSkippedBecauseSomebodyWroteSinceIsReportedWithoutASecret(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));

        $this->failRowWrite                = true;
        $this->concurrentWriterReplacesKey = ['identifier' => 'api_key', 'format' => 1, 'winner' => true];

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

        $this->failRowWrite                = true;
        $this->concurrentWriterReplacesKey = ['identifier' => 'api_key', 'format' => 1, 'winner' => true];

        try {
            $adapter->store($this->envelopeSecret('api_key', 'newer')->withUid(1));
            self::fail(self::ROW_FAILURE_MUST_PROPAGATE);
        } catch (RuntimeException) {
            // Expected: the call above throws; if it does not, self::fail() fails the test.
        }

        self::assertSame(['identifier' => 'api_key', 'format' => 1, 'winner' => true], $this->vaultRead('api_key'));
    }

    #[Test]
    public function aRollbackOfACreateNeverDeletesAKeyAConcurrentWriterHasWrittenSince(): void
    {
        $this->failRowWrite                = true;
        $this->concurrentWriterReplacesKey = ['identifier' => 'api_key', 'format' => 1, 'winner' => true];

        try {
            $this->adapter()->store($this->envelopeSecret('api_key'));
            self::fail(self::ROW_FAILURE_MUST_PROPAGATE);
        } catch (RuntimeException) {
            // Expected: the call above throws; if it does not, self::fail() fails the test.
        }

        self::assertSame(['identifier' => 'api_key', 'format' => 1, 'winner' => true], $this->vaultRead('api_key'));
    }

    #[Test]
    public function aRollbackDoesNotDependOnTheOrderOfTheKeysVaultReturns(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));

        $before               = $this->vault['api_key'];
        $this->readKeysSorted = true;
        $this->failRowWrite   = true;

        try {
            $adapter->store($this->envelopeSecret('api_key', 'newer')->withUid(1));
            self::fail(self::ROW_FAILURE_MUST_PROPAGATE);
        } catch (RuntimeException) {
            // Expected: the call above throws; if it does not, self::fail() fails the test.
        }

        self::assertEquals($before, $this->vault['api_key'], 'the previous envelope is back although Vault reorders the keys');
    }

    #[Test]
    public function anAdoptedOrphanIsPutBackWhenTheRowWriteFails(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));

        $orphan = $this->vault['api_key'];
        unset($this->rows['api_key']);
        $this->readKeysSorted = true;
        $this->failRowWrite   = true;

        try {
            $adapter->store($this->envelopeSecret('api_key', 'adopted'));
            self::fail(self::ROW_FAILURE_MUST_PROPAGATE);
        } catch (RuntimeException) {
            // Expected: the call above throws; if it does not, self::fail() fails the test.
        }

        self::assertEquals($orphan, $this->vault['api_key']);
    }

    #[Test]
    public function aStoreWithoutACreateOnlyWriteStillWorksButReportsTheDeprecationOnce(): void
    {
        $deprecations = $this->collectDeprecations(function (): void {
            $adapter = $this->adapter(atomic: false);
            $adapter->store($this->envelopeSecret('first_key'));
            $adapter->store($this->envelopeSecret('second_key'));
        });

        self::assertCount(1, $deprecations, 'reported once, not per store');
        self::assertStringContainsString('implements only KvStoreInterface, which is deprecated', $deprecations[0]);
        self::assertStringContainsString('nr-vault 2.0 will require it', $deprecations[0]);
        self::assertSame('hashicorp', $this->rows['first_key']->getAdapter());
        self::assertSame('hashicorp', $this->rows['second_key']->getAdapter());
        self::assertSame(['read:first_key', 'write:first_key', 'read:second_key', 'write:second_key'], $this->vaultCalls);
    }

    #[Test]
    public function anAtomicStoreReportsNoDeprecation(): void
    {
        $deprecations = $this->collectDeprecations(fn (): Secret => $this->adapter()->store($this->envelopeSecret('api_key')));

        self::assertSame([], $deprecations);
    }

    #[Test]
    public function aStoreWithoutACreateOnlyWriteStillRefusesForeignData(): void
    {
        $this->vault['api_key'] = ['unrelated' => 'value'];

        $this->collectDeprecations(function (): void {
            try {
                $this->adapter(atomic: false)->store($this->envelopeSecret('api_key'));
                self::fail('The store must be refused.');
            } catch (HashiCorpException $e) {
                self::assertSame(1794400012, $e->getCode());
            }
        });

        self::assertSame(['unrelated' => 'value'], $this->vaultRead('api_key'));
    }

    #[Test]
    public function registryOperationsNeverCallVault(): void
    {
        $adapter = $this->adapter();
        $adapter->store($this->envelopeSecret('api_key'));

        $this->vaultCalls = [];

        $adapter->exists('api_key');
        $adapter->list();
        $adapter->listSecrets();
        $adapter->getMetadata('api_key');
        $adapter->updateMetadata('api_key', ['a' => 'b']);
        $adapter->setHidden(1, true);
        $adapter->incrementReadCount(1);

        self::assertSame([], $this->vaultCalls);
    }

    #[Test]
    public function identifiesItselfAndReportsAvailabilityFromConfigurationAlone(): void
    {
        self::assertSame('hashicorp', $this->adapter()->getIdentifier());
        self::assertTrue($this->adapter()->isAvailable());
        self::assertFalse($this->adapter(address: 'http://vault.example.com')->isAvailable());
        self::assertSame([], $this->vaultCalls, 'availability makes no network call');
    }

    /**
     * @return array<string, mixed>|null
     */
    public function vaultRead(string $identifier): ?array
    {
        $this->vaultCalls[] = 'read:' . $identifier;
        if ($this->readScript !== []) {
            $step = array_shift($this->readScript);
            $step();

            return null;
        }

        $data = $this->vault[$identifier] ?? null;
        if ($data !== null && $this->readKeysSorted) {
            // Vault returns keys in its own order, not the one that was sent.
            ksort($data);
        }

        return $data;
    }

    /**
     * @param array<string, mixed> $data
     */
    public function vaultWrite(string $identifier, array $data): void
    {
        $this->vaultCalls[] = 'write:' . $identifier;
        if ($this->vaultWritesAllowed !== null && $this->vaultWritesAllowed-- <= 0) {
            throw new SimulatedFailureException('vault write refused', 4778462884);
        }

        $this->vault[$identifier]    = $data;
        $this->versions[$identifier] = ($this->versions[$identifier] ?? 0) + 1;
    }

    /**
     * @param array<string, mixed> $data
     */
    public function vaultCreate(string $identifier, array $data): void
    {
        $this->vaultCalls[] = 'create:' . $identifier;
        if ($this->createScript !== []) {
            $step = array_shift($this->createScript);
            $step();
        }

        if (array_key_exists($identifier, $this->vault)) {
            throw HashiCorpException::keyExists($identifier);
        }

        $this->vault[$identifier]    = $data;
        $this->versions[$identifier] = 1;
    }

    public function vaultVersion(string $identifier): int
    {
        return $this->versions[$identifier] ?? 0;
    }

    public function recordWarning(string $message): void
    {
        $this->warnings[] = $message;
    }

    public function vaultDestroy(string $identifier): void
    {
        $this->vaultCalls[] = 'destroy:' . $identifier;
        unset($this->vault[$identifier], $this->versions[$identifier]);
    }

    /**
     * @param callable(): mixed $action
     *
     * @return list<string> The E_USER_DEPRECATED messages the action triggered
     */
    private function collectDeprecations(callable $action): array
    {
        $messages = [];
        set_error_handler(static function (int $number, string $message) use (&$messages): bool {
            $messages[] = $message;

            return true;
        }, E_USER_DEPRECATED);

        try {
            $action();
        } finally {
            restore_error_handler();
        }

        return $messages;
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

    private function adapter(string $address = 'https://vault.example.com:8200', bool $atomic = true): HashiCorpAdapter
    {
        $repository = $this->repository();

        $configuration = $this->createMock(ExtensionConfigurationInterface::class);
        $configuration->method('getHashiCorpConfig')->willReturn(new VaultServerConfig(
            address: $address,
            path: 'secret/data/typo3',
            authMethod: 'token',
            token: 'unit-token',
        ));

        $kv = $this->kvStore($atomic);

        $masterKey = $this->createMock(MasterKeyProviderInterface::class);
        $masterKey->method('getMasterKey')->willReturnCallback(fn (): string => $this->masterKey);

        $logger = new class ($this) extends AbstractLogger {
            public function __construct(private readonly HashiCorpAdapterTest $test) {}

            public function log($level, string|Stringable $message, array $context = []): void
            {
                if ($level === 'warning') {
                    $this->test->recordWarning((string) $message);
                }
            }
        };

        return new HashiCorpAdapter(new LocalEncryptionAdapter($repository), $kv, $configuration, new InstallationMarker($masterKey), $this->journal, $logger);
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
                if ($this->concurrentWriterReplacesKey !== null) {
                    $this->vaultWrite($secret->getIdentifier(), $this->concurrentWriterReplacesKey);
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

    private function kvStore(bool $atomic): KvStoreInterface
    {
        return $atomic ? new class ($this) implements AtomicKvStoreInterface {
            public function __construct(private readonly HashiCorpAdapterTest $test) {}

            public function read(string $identifier): ?array
            {
                return $this->test->vaultRead($identifier);
            }

            public function write(string $identifier, array $data): void
            {
                $this->test->vaultWrite($identifier, $data);
            }

            public function create(string $identifier, array $data): int
            {
                $this->test->vaultCreate($identifier, $data);

                return $this->test->vaultVersion($identifier);
            }

            public function writeVersioned(string $identifier, array $data): int
            {
                $this->test->vaultWrite($identifier, $data);

                return $this->test->vaultVersion($identifier);
            }

            public function restoreIfCurrent(string $identifier, array $data, int $version): bool
            {
                if ($this->test->vaultVersion($identifier) !== $version) {
                    return false;
                }

                $this->test->vaultWrite($identifier, $data);

                return true;
            }

            public function destroyIfCurrent(string $identifier, int $version): bool
            {
                if ($this->test->vaultVersion($identifier) !== $version) {
                    return false;
                }

                $this->test->vaultDestroy($identifier);

                return true;
            }

            public function destroy(string $identifier): void
            {
                $this->test->vaultDestroy($identifier);
            }

            public function reference(string $identifier): string
            {
                return 'secret/data/typo3/' . $identifier;
            }
        } : new class ($this) implements KvStoreInterface {
            public function __construct(private readonly HashiCorpAdapterTest $test) {}

            public function read(string $identifier): ?array
            {
                return $this->test->vaultRead($identifier);
            }

            public function write(string $identifier, array $data): void
            {
                $this->test->vaultWrite($identifier, $data);
            }

            public function destroy(string $identifier): void
            {
                $this->test->vaultDestroy($identifier);
            }

            public function reference(string $identifier): string
            {
                return 'secret/data/typo3/' . $identifier;
            }
        };
    }
}
