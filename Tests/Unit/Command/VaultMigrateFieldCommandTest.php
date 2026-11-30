<?php

/*
 * Copyright (c) 2025-2026 Netresearch DTT GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Command;

use ArrayObject;
use Doctrine\DBAL\Exception\InvalidArgumentException as DbalInvalidArgumentException;
use Doctrine\DBAL\Result;
use Doctrine\DBAL\Schema\AbstractSchemaManager;
use Doctrine\DBAL\Schema\Column;
use Doctrine\DBAL\Types\Type;
use Doctrine\DBAL\Types\Types;
use Netresearch\NrVault\Command\VaultMigrateFieldCommand;
use Netresearch\NrVault\Domain\Dto\SecretRecordLink;
use Netresearch\NrVault\Exception\AccessDeniedException;
use Netresearch\NrVault\Exception\SecretNotFoundException;
use Netresearch\NrVault\Exception\VaultException;
use Netresearch\NrVault\Hook\RecordLinkFactoryInterface;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Tests\Unit\Fixtures\SecretFixtureBuilder;
use Netresearch\NrVault\Tests\Unit\TestCase;
use Netresearch\NrVault\Utility\IdentifierValidator;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\MockObject\MockObject;
use Symfony\Component\Console\Application;
use Symfony\Component\Console\Tester\CommandTester;
use Throwable;
use TYPO3\CMS\Core\Database\Connection;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\Database\Query\Expression\ExpressionBuilder;
use TYPO3\CMS\Core\Database\Query\QueryBuilder;

use function array_keys;
use function count;
use function is_int;
use function is_string;
use function sprintf;

/**
 * Unit tests for {@see VaultMigrateFieldCommand}.
 *
 * NOTE: {@see \PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations} is
 * intentionally NOT used — it would mask orphaned mocks (i.e. real wiring bugs).
 * If a mock here triggers "unused" it's a bug in the test, not noise to be silenced.
 */
#[CoversClass(VaultMigrateFieldCommand::class)]
final class VaultMigrateFieldCommandTest extends TestCase
{
    private const MSG_SECRETS_STORED = 'Secrets stored';

    private const WHITESPACE_RUN = '/\s+/';

    private const FIRST_ROW_SECRET = 'UID 1: secret ';

    /** A value in the format of a vault identifier. */
    private const IDENTIFIER_LIKE_VALUE = '01937b6e-4b6c-7abc-8def-0123456789ab';

    private VaultServiceInterface $vaultService;

    private ConnectionPool $connectionPool;

    private RecordLinkFactoryInterface $recordLinkFactory;

    private CommandTester $commandTester;

    /**
     * The column/value pairs every update of the stubbed query builder set.
     *
     * @var ArrayObject<int, array{string, mixed}>
     */
    private ArrayObject $writtenColumns;

    /**
     * Every value the stubbed query builder bound as a parameter.
     *
     * @var ArrayObject<int, mixed>
     */
    private ArrayObject $boundParameters;

    protected function setUp(): void
    {
        parent::setUp();

        $this->writtenColumns  = new ArrayObject();
        $this->boundParameters = new ArrayObject();

        $this->vaultService   = $this->createStub(VaultServiceInterface::class);
        $this->connectionPool = $this->createStub(ConnectionPool::class);
        // Links the uid as given; the live-uid lookup is RecordLinkFactory's.
        $this->recordLinkFactory = self::createStub(RecordLinkFactoryInterface::class);
        $this->recordLinkFactory->method('forField')->willReturnCallback($this->linkAsGiven(...));

        $this->rebuildCommandTester();
    }

    #[Test]
    public function hasCorrectName(): void
    {
        $command = new VaultMigrateFieldCommand(
            $this->vaultService,
            $this->connectionPool,
            $this->recordLinkFactory,
        );

        self::assertSame('vault:migrate-field', $command->getName());
    }

    /**
     * Combines the two "does not exist" failure paths (table missing and field
     * missing) via a data provider since the structure is identical.
     *
     * @param array<string, Column> $columns
     */
    #[Test]
    #[DataProvider('missingSchemaProvider')]
    public function failsWhenSchemaObjectDoesNotExist(
        bool $tableExists,
        array $columns,
        string $table,
        string $field,
    ): void {
        $schemaManager = $this->createStub(AbstractSchemaManager::class);
        $schemaManager->method('tablesExist')->willReturn($tableExists);
        $schemaManager->method('listTableColumns')->willReturn($columns);

        $connection = $this->createStub(Connection::class);
        $connection->method('createSchemaManager')->willReturn($schemaManager);

        $this->connectionPool
            ->method('getConnectionByName')
            ->willReturn($connection);

        $exitCode = $this->commandTester->execute([
            'table' => $table,
            'field' => $field,
        ]);

        self::assertSame(1, $exitCode);
        self::assertStringContainsString('does not exist', $this->commandTester->getDisplay());
    }

    /**
     * @return iterable<string, array{bool, array<string, Column>, string, string}>
     */
    public static function missingSchemaProvider(): iterable
    {
        yield 'table missing' => [false, [], 'nonexistent_table', 'secret_field'];
        yield 'field missing' => [true, [], 'tx_myext_settings', 'nonexistent_field'];
    }

    #[Test]
    public function succeedsWithNoRecordsToMigrate(): void
    {
        $this->mockTableAndFieldExist('api_key');
        $this->mockQueryReturnsRecords([]);

        $exitCode = $this->commandTester->execute([
            'table' => 'tx_myext_settings',
            'field' => 'api_key',
        ]);

        self::assertSame(0, $exitCode);
        self::assertStringContainsString('No records found to migrate', $this->commandTester->getDisplay());
    }

    #[Test]
    public function dryRunShowsRecordsWithoutMigrating(): void
    {
        $vaultService = $this->useStrictVaultServiceMock();
        $this->mockTableAndFieldExist('api_key');
        $this->mockQueryReturnsRecords([
            ['uid' => 1, 'api_key' => 'secret123'],
            ['uid' => 2, 'api_key' => 'secret456'],
        ]);

        $vaultService->expects(self::never())->method('store');

        $exitCode = $this->commandTester->execute([
            'table'     => 'tx_myext_settings',
            'field'     => 'api_key',
            '--dry-run' => true,
        ]);

        self::assertSame(0, $exitCode);
        $display = $this->commandTester->getDisplay();
        self::assertStringContainsString('Dry Run', $display);
        self::assertStringContainsString('would be migrated', $display);
    }

    #[Test]
    public function migratesRecordsWhenConfirmed(): void
    {
        $vaultService = $this->useStrictVaultServiceMock();
        $this->mockTableAndFieldExist('api_key');
        $this->mockQueryReturnsRecords([
            ['uid' => 1, 'api_key' => 'secret123'],
        ]);

        $capturedIdentifier = null;
        $vaultService
            ->expects(self::once())
            ->method('store')
            ->with(
                self::callback(static function (string $id) use (&$capturedIdentifier): bool {
                    $capturedIdentifier = $id;

                    return true;
                }),
                'secret123',
                self::callback(static fn (array $options): bool => $options['metadata']['table'] === 'tx_myext_settings'
                    && $options['metadata']['field'] === 'api_key'
                    && $options['metadata']['uid'] === 1
                    && $options['metadata']['source'] === 'migration'),
            );

        $this->commandTester->setInputs(['yes']);
        $exitCode = $this->commandTester->execute([
            'table' => 'tx_myext_settings',
            'field' => 'api_key',
        ]);

        self::assertSame(0, $exitCode);
        self::assertStringContainsString(self::MSG_SECRETS_STORED, $this->commandTester->getDisplay());
        // Use the canonical validator instead of an ad-hoc regex so the test
        // stays aligned with production's definition of "valid UUID v7".
        self::assertIsString($capturedIdentifier);
        self::assertTrue(
            IdentifierValidator::looksLikeVaultIdentifier($capturedIdentifier),
            sprintf('Generated identifier "%s" must be a valid vault identifier', $capturedIdentifier),
        );
    }

    #[Test]
    public function cancelsWhenNotConfirmed(): void
    {
        $vaultService = $this->useStrictVaultServiceMock();
        $this->mockTableAndFieldExist('api_key');
        $this->mockQueryReturnsRecords([
            ['uid' => 1, 'api_key' => 'secret123'],
        ]);

        $vaultService->expects(self::never())->method('store');

        $this->commandTester->setInputs(['no']);
        $exitCode = $this->commandTester->execute([
            'table' => 'tx_myext_settings',
            'field' => 'api_key',
        ]);

        self::assertSame(0, $exitCode);
        self::assertStringContainsString('cancelled', $this->commandTester->getDisplay());
    }

    #[Test]
    public function handlesVaultExceptionDuringMigration(): void
    {
        $this->mockTableAndFieldExist('api_key');
        $this->mockQueryReturnsRecords([
            ['uid' => 1, 'api_key' => 'secret123'],
        ]);

        $this->vaultService
            ->method('store')
            ->willThrowException(new VaultException('Storage failed'));

        $this->commandTester->setInputs(['yes']);
        $exitCode = $this->commandTester->execute([
            'table' => 'tx_myext_settings',
            'field' => 'api_key',
        ]);

        self::assertSame(1, $exitCode);
        $display = $this->commandTester->getDisplay();
        self::assertStringContainsString('Failed', $display);
        self::assertStringContainsString('Storage failed', $display);
        // Stronger assertions: summary counts must reflect the failure.
        self::assertMatchesRegularExpression('/Total records\s*\|?\s*1/', $display);
        self::assertMatchesRegularExpression('/Secrets stored\s*\|?\s*0/', $display);
        self::assertMatchesRegularExpression('/Failed\s*\|?\s*1/', $display);
    }

    #[Test]
    public function showsDryRunResultsWithMultipleRecords(): void
    {
        $this->mockTableAndFieldExist('api_key');
        $records = [];
        for ($i = 1; $i <= 25; ++$i) {
            $records[] = ['uid' => $i, 'api_key' => 'secret' . $i];
        }

        $this->mockQueryReturnsRecords($records);

        $exitCode = $this->commandTester->execute([
            'table'     => 'tx_myext_settings',
            'field'     => 'api_key',
            '--dry-run' => true,
        ]);

        self::assertSame(0, $exitCode);
        $display = $this->commandTester->getDisplay();
        self::assertStringContainsString('25 records to migrate', $display);
        self::assertStringContainsString('and 5 more records', $display);
    }

    #[Test]
    public function acceptsBatchSizeOption(): void
    {
        $vaultService = $this->useStrictVaultServiceMock();
        $this->mockTableAndFieldExist('api_key');
        $this->mockQueryReturnsRecords([
            ['uid' => 1, 'api_key' => 'secret1'],
            ['uid' => 2, 'api_key' => 'secret2'],
        ]);

        $vaultService->expects(self::exactly(2))->method('store');

        $this->commandTester->setInputs(['yes']);
        $exitCode = $this->commandTester->execute([
            'table'        => 'tx_myext_settings',
            'field'        => 'api_key',
            '--batch-size' => 1,
        ]);

        self::assertSame(0, $exitCode);
        self::assertStringContainsString(self::MSG_SECRETS_STORED, $this->commandTester->getDisplay());
    }

    #[Test]
    public function displaysNextStepsAfterMigration(): void
    {
        $this->mockTableAndFieldExist('api_key');
        $this->mockQueryReturnsRecords([
            ['uid' => 1, 'api_key' => 'secret123'],
        ]);

        $this->commandTester->setInputs(['yes']);
        $exitCode = $this->commandTester->execute([
            'table' => 'tx_myext_settings',
            'field' => 'api_key',
        ]);

        self::assertSame(0, $exitCode);
        $display = $this->commandTester->getDisplay();
        self::assertStringContainsString('Next Steps', $display);
        self::assertStringContainsString('Update TCA configuration', $display);
    }

    #[Test]
    public function displaysMigrationSummary(): void
    {
        $this->mockTableAndFieldExist('api_key');
        $this->mockQueryReturnsRecords([
            ['uid' => 1, 'api_key' => 'secret123'],
            ['uid' => 2, 'api_key' => 'secret456'],
        ]);

        $this->commandTester->setInputs(['yes']);
        $exitCode = $this->commandTester->execute([
            'table' => 'tx_myext_settings',
            'field' => 'api_key',
        ]);

        self::assertSame(0, $exitCode);
        $display = $this->commandTester->getDisplay();
        self::assertStringContainsString('Migration Summary', $display);
        self::assertStringContainsString('Total records', $display);
    }

    /**
     * The field holds the vault identifier after the migration (#591). It
     * used to keep the plaintext, or with --clear-source become empty, and
     * the new secret was referenced by nothing.
     */
    #[Test]
    public function writesTheIdentifierIntoTheField(): void
    {
        $stored = $this->captureStoredIdentifiers();
        $this->mockTableAndFieldExist('api_key');
        $this->mockQueryReturnsRecords([
            ['uid' => 1, 'api_key' => 'secret123'],
        ]);

        $this->commandTester->setInputs(['yes']);
        $exitCode = $this->commandTester->execute([
            'table' => 'tx_myext_settings',
            'field' => 'api_key',
        ]);

        self::assertSame(0, $exitCode, $this->commandTester->getDisplay());
        self::assertCount(1, $stored);
        self::assertSame([['api_key', $stored[0]]], $this->writtenColumns->getArrayCopy());
    }

    /**
     * The write names the value it read, so a record edited after the read
     * keeps the edit. The plaintext is a bound parameter of that condition.
     */
    #[Test]
    public function theWriteIsConditionalOnTheValueThatWasRead(): void
    {
        $this->captureStoredIdentifiers();
        $this->mockTableAndFieldExist('api_key');
        $this->mockQueryReturnsRecords([
            ['uid' => 7, 'api_key' => 'secret123'],
        ]);

        $this->commandTester->setInputs(['yes']);
        $this->commandTester->execute([
            'table' => 'tx_myext_settings',
            'field' => 'api_key',
        ]);

        self::assertContains('secret123', $this->boundParameters->getArrayCopy());
        self::assertContains(7, $this->boundParameters->getArrayCopy());
    }

    /**
     * A record that changed between the read and the write matches no row.
     * The secret exists then and nothing references it: the report names
     * it, and the run fails.
     */
    #[Test]
    public function aRecordThatChangedSinceTheReadIsReportedAsStoredNotWritten(): void
    {
        $stored = $this->captureStoredIdentifiers();
        $this->mockTableAndFieldExist('api_key');
        $this->mockQueryReturnsRecords([['uid' => 1, 'api_key' => 'first']], null, 0);

        $this->commandTester->setInputs(['yes']);
        $exitCode = $this->commandTester->execute([
            'table' => 'tx_myext_settings',
            'field' => 'api_key',
        ]);

        $display = preg_replace(self::WHITESPACE_RUN, ' ', $this->commandTester->getDisplay());
        self::assertIsString($display);
        self::assertStringContainsString(
            self::FIRST_ROW_SECRET . $stored[0] . ' stored, field not updated: the record changed since it was read',
            $display,
        );
        self::assertSame(1, $exitCode);
    }

    /**
     * A --uid-field column need not be unique. A write that matched several
     * rows is written back to the value it replaced, so no row references a
     * secret stored for another one, and the row is reported.
     */
    #[Test]
    public function aWriteThatMatchedSeveralRowsIsUndoneAndReported(): void
    {
        $stored = $this->captureStoredIdentifiers();
        $this->mockTableAndFieldExist('api_key');
        $this->mockQueryReturnsRecords([['uid' => 1, 'api_key' => 'first']], null, 2);

        $this->commandTester->setInputs(['yes']);
        $exitCode = $this->commandTester->execute([
            'table' => 'tx_myext_settings',
            'field' => 'api_key',
        ]);

        self::assertSame([['api_key', $stored[0]], ['api_key', 'first']], $this->writtenColumns->getArrayCopy());
        $display = preg_replace(self::WHITESPACE_RUN, ' ', $this->commandTester->getDisplay());
        self::assertIsString($display);
        self::assertStringContainsString(self::FIRST_ROW_SECRET . $stored[0] . ' stored, field not updated: 2 rows hold this UID', $display);
        self::assertSame(1, $exitCode);
    }

    /**
     * Without strict SQL mode, MySQL and MariaDB cut an identifier longer
     * than the column and count the row as written. The read-back finds the
     * cut value; the field gets the value back that was read, the row is
     * reported with its identifier, and the run fails.
     */
    #[Test]
    public function aColumnThatCutsTheIdentifierGetsItsValueBack(): void
    {
        $stored = $this->captureStoredIdentifiers();
        $this->mockTableAndFieldExist('api_key');
        $this->mockQueryReturnsRecords([['uid' => 1, 'api_key' => 'first']], null, [1, 1], 20);

        $this->commandTester->setInputs(['yes']);
        $exitCode = $this->commandTester->execute([
            'table' => 'tx_myext_settings',
            'field' => 'api_key',
        ]);

        $identifier = $stored[0];
        self::assertIsString($identifier);
        self::assertSame([['api_key', $identifier], ['api_key', 'first']], $this->writtenColumns->getArrayCopy());
        self::assertContains(substr($identifier, 0, 20), $this->boundParameters->getArrayCopy(), 'The restore names the cut value');
        $display = preg_replace(self::WHITESPACE_RUN, ' ', $this->commandTester->getDisplay());
        self::assertIsString($display);
        self::assertStringContainsString(self::FIRST_ROW_SECRET . $stored[0] . ' stored, field not updated: the column did not keep the full identifier', $display);
        self::assertStringNotContainsString('restoring the value failed', $display);
        self::assertMatchesRegularExpression('/Secrets stored\s+1\b/', $display);
        self::assertMatchesRegularExpression('/Stored, field not updated\s+1\b/', $display);
        self::assertSame(1, $exitCode);
    }

    /**
     * A restore that writes no row leaves the cut identifier in the field;
     * the report says so, and that the secret holds the value.
     */
    #[Test]
    public function aRestoreThatWritesNoRowIsReported(): void
    {
        $stored = $this->captureStoredIdentifiers();
        $this->mockTableAndFieldExist('api_key');
        $this->mockQueryReturnsRecords([['uid' => 1, 'api_key' => 'first']], null, [1, 0], 20);

        $this->commandTester->setInputs(['yes']);
        $exitCode = $this->commandTester->execute([
            'table' => 'tx_myext_settings',
            'field' => 'api_key',
        ]);

        $display = preg_replace(self::WHITESPACE_RUN, ' ', $this->commandTester->getDisplay());
        self::assertIsString($display);
        self::assertStringContainsString(
            self::FIRST_ROW_SECRET . $stored[0] . ' stored, field not updated: the column did not keep the full identifier; restoring the value failed (the field changed in between), the secret holds it',
            $display,
        );
        self::assertSame(1, $exitCode);
    }

    /**
     * A --uid-field value that is no number is bound as it is: cast to int,
     * "customer-A" would name the row with the value 0. The report names it
     * as it is too.
     */
    #[Test]
    public function aNonNumericUidFieldValueIsWrittenAndReportedAsItIs(): void
    {
        $stored = $this->captureStoredIdentifiers();
        $this->mockTableAndFieldExist('api_key');
        $this->mockQueryReturnsRecords([['legacy_id' => 'customer-A', 'api_key' => 'first']], null, 0);

        $this->commandTester->setInputs(['yes']);
        $this->commandTester->execute([
            'table'       => 'tx_myext_settings',
            'field'       => 'api_key',
            '--uid-field' => 'legacy_id',
        ]);

        self::assertContains('customer-A', $this->boundParameters->getArrayCopy());
        self::assertNotContains(0, $this->boundParameters->getArrayCopy());
        $display = preg_replace(self::WHITESPACE_RUN, ' ', $this->commandTester->getDisplay());
        self::assertIsString($display);
        self::assertStringContainsString('UID customer-A: secret ' . $stored[0] . ' stored, field not updated', $display);
    }

    /**
     * A `%vault(...)%` reference is left out of the selection, with its
     * wildcards escaped so only the literal wrapper matches.
     */
    #[Test]
    public function theSelectionLeavesOutVaultReferences(): void
    {
        $this->mockTableAndFieldExist('api_key');
        $this->mockQueryReturnsRecords([]);

        $this->commandTester->execute(['table' => 'tx_myext_settings', 'field' => 'api_key', '--force' => true]);

        self::assertContains('\\%vault(%)\\%', $this->boundParameters->getArrayCopy());
    }

    /**
     * --clear-source emptied the field after the store. The field holds the
     * identifier now, so the option has no effect any more and says so.
     */
    #[Test]
    public function clearSourceNoLongerEmptiesTheField(): void
    {
        $stored = $this->captureStoredIdentifiers();
        $this->mockTableAndFieldExist('api_key');
        $this->mockQueryReturnsRecords([
            ['uid' => 1, 'api_key' => 'secret123'],
        ]);

        $this->commandTester->setInputs(['yes']);
        $exitCode = $this->commandTester->execute([
            'table'          => 'tx_myext_settings',
            'field'          => 'api_key',
            '--clear-source' => true,
        ]);

        self::assertSame(0, $exitCode);
        self::assertSame([['api_key', $stored[0]]], $this->writtenColumns->getArrayCopy());
        self::assertStringContainsString('--clear-source is deprecated', $this->commandTester->getDisplay());
    }

    #[Test]
    public function migratesWithForceOption(): void
    {
        $vaultService = $this->useStrictVaultServiceMock();
        $this->mockTableAndFieldExist('api_key');

        // With --force, records with UUID v7 values should also be returned
        $this->mockQueryReturnsRecords([
            ['uid' => 1, 'api_key' => self::IDENTIFIER_LIKE_VALUE],
        ]);

        // The value only looks like an identifier: no secret has it.
        $vaultService
            ->method('getMetadata')
            ->willThrowException(SecretNotFoundException::forIdentifier(self::IDENTIFIER_LIKE_VALUE));
        $vaultService
            ->expects(self::once())
            ->method('store');

        $this->commandTester->setInputs(['yes']);
        $exitCode = $this->commandTester->execute([
            'table'   => 'tx_myext_settings',
            'field'   => 'api_key',
            '--force' => true,
        ]);

        self::assertSame(0, $exitCode);
        self::assertStringContainsString(self::MSG_SECRETS_STORED, $this->commandTester->getDisplay());
    }

    /**
     * --force re-migrates values that only look like identifiers. A value
     * that names an existing secret, a disabled one or one the user may not
     * read included, is a working reference: replacing it would store the
     * identifier as a new secret and break the record. That row fails, names
     * the identifier, and nothing is stored or written.
     *
     * @return iterable<string, array{0: callable(VaultServiceInterface&MockObject, string): void}>
     */
    public static function existingSecretProvider(): iterable
    {
        yield 'enabled secret' => [static function (VaultServiceInterface&MockObject $vault, string $id): void {
            $vault->method('getMetadata')->willReturn(SecretFixtureBuilder::create($id)->buildDetails());
        }];
        yield 'disabled secret' => [static function (VaultServiceInterface&MockObject $vault, string $id): void {
            $vault->method('getMetadata')->willReturn(SecretFixtureBuilder::create($id)->asDisabled()->buildDetails());
        }];
        yield 'secret the user may not read' => [static function (VaultServiceInterface&MockObject $vault, string $id): void {
            $vault->method('getMetadata')->willThrowException(AccessDeniedException::forIdentifier($id, 'insufficient permissions'));
        }];
    }

    /**
     * @param callable(VaultServiceInterface&MockObject, string): void $existing
     */
    #[Test]
    #[DataProvider('existingSecretProvider')]
    public function forceRefusesAValueThatNamesAnExistingSecret(callable $existing): void
    {
        $identifier   = self::IDENTIFIER_LIKE_VALUE;
        $vaultService = $this->useStrictVaultServiceMock();
        $this->mockTableAndFieldExist('api_key');
        $this->mockQueryReturnsRecords([['uid' => 1, 'api_key' => $identifier]]);
        $existing($vaultService, $identifier);
        $vaultService->expects(self::never())->method('store');

        $this->commandTester->setInputs(['yes']);
        $exitCode = $this->commandTester->execute([
            'table'   => 'tx_myext_settings',
            'field'   => 'api_key',
            '--force' => true,
        ]);

        self::assertSame(1, $exitCode);
        self::assertSame([], $this->writtenColumns->getArrayCopy(), 'The field stays unchanged');
        $display = preg_replace(self::WHITESPACE_RUN, ' ', $this->commandTester->getDisplay());
        self::assertIsString($display);
        self::assertStringContainsString('UID 1: the field holds the identifier of existing secret ' . $identifier . ', left unchanged', $display);
    }

    #[Test]
    public function migratesWithWhereClause(): void
    {
        $vaultService = $this->useStrictVaultServiceMock();
        $this->mockTableAndFieldExist('api_key');
        $this->mockQueryReturnsRecords([
            ['uid' => 5, 'api_key' => 'secret5'],
        ]);

        $vaultService->expects(self::once())->method('store');

        $this->commandTester->setInputs(['yes']);
        $exitCode = $this->commandTester->execute([
            'table'   => 'tx_myext_settings',
            'field'   => 'api_key',
            '--where' => 'pid=1',
        ]);

        self::assertSame(0, $exitCode);
        self::assertStringContainsString(self::MSG_SECRETS_STORED, $this->commandTester->getDisplay());
    }

    #[Test]
    public function displaysMoreThanTenErrors(): void
    {
        $this->mockTableAndFieldExist('api_key');
        $records = [];
        for ($i = 1; $i <= 15; ++$i) {
            $records[] = ['uid' => $i, 'api_key' => 'secret' . $i];
        }

        $this->mockQueryReturnsRecords($records);

        $this->vaultService
            ->method('store')
            ->willThrowException(new VaultException('Store failed'));

        $this->commandTester->setInputs(['yes']);
        $exitCode = $this->commandTester->execute([
            'table' => 'tx_myext_settings',
            'field' => 'api_key',
        ]);

        self::assertSame(1, $exitCode);
        $display = $this->commandTester->getDisplay();
        self::assertStringContainsString('and 5 more errors', $display);
    }

    #[Test]
    public function dryRunShowsNonStringValueAsNonString(): void
    {
        $this->mockTableAndFieldExist('api_key');
        $this->mockQueryReturnsRecords([
            ['uid' => 1, 'api_key' => 42],
        ]);

        $exitCode = $this->commandTester->execute([
            'table'     => 'tx_myext_settings',
            'field'     => 'api_key',
            '--dry-run' => true,
        ]);

        self::assertSame(0, $exitCode);
        self::assertStringContainsString('(non-string)', $this->commandTester->getDisplay());
    }

    // ------------------------------------------------------------------
    // Negative-path tests (added to cover edge cases & guard assertions).
    // ------------------------------------------------------------------

    /**
     * Batch size is typed `int` and asserted `>= 1`, so <= 0 input is a
     * programmer error that must not silently pass. Non-numeric / <=0 input
     * should be rejected either by Symfony option parsing or by the assert().
     */
    #[Test]
    public function failsWithInvalidBatchSize(): void
    {
        $this->mockTableAndFieldExist('api_key');
        $this->mockQueryReturnsRecords([
            ['uid' => 1, 'api_key' => 'secret'],
        ]);

        $this->expectException(Throwable::class);

        $this->commandTester->setInputs(['yes']);
        $this->commandTester->execute([
            'table'        => 'tx_myext_settings',
            'field'        => 'api_key',
            '--batch-size' => 0,
        ]);
    }

    /**
     * Empty `--uid-field` is a user error and is rejected up-front by
     * VaultMigrateFieldCommand::execute() with a clear error message,
     * before any DB work is done.
     */
    #[Test]
    public function failsWithEmptyUidField(): void
    {
        $exitCode = $this->commandTester->execute([
            'table'       => 'tx_myext_settings',
            'field'       => 'api_key',
            '--uid-field' => '',
        ]);

        self::assertNotSame(0, $exitCode, 'Empty --uid-field must be rejected');
        self::assertStringContainsString(
            '--uid-field must be a non-empty column name',
            $this->commandTester->getDisplay(),
        );
    }

    /**
     * Doctrine drivers may return NULL for a nullable text column. The command
     * casts with `(string) $value`, so a null value should be stored as '' —
     * and MUST NOT throw. Records with NULL are still included in the batch.
     */
    #[Test]
    public function handlesNullFieldValue(): void
    {
        $vaultService = $this->useStrictVaultServiceMock();
        $this->mockTableAndFieldExist('api_key');
        $this->mockQueryReturnsRecords([
            ['uid' => 7, 'api_key' => null],
        ]);

        $vaultService
            ->expects(self::once())
            ->method('store')
            ->with(
                self::isString(),
                '',                                 // null cast to empty string
                self::callback(static fn (array $options): bool => $options['metadata']['uid'] === 7),
            );

        $this->commandTester->setInputs(['yes']);
        $exitCode = $this->commandTester->execute([
            'table' => 'tx_myext_settings',
            'field' => 'api_key',
        ]);

        self::assertSame(0, $exitCode);
    }

    /**
     * A field that cannot be written after the store is no failed
     * migration: the vault holds the value. The report names the identifier,
     * so the operator writes it into the field instead of re-running, which
     * would store the value a second time.
     */
    #[Test]
    public function aFieldThatCannotBeWrittenIsReportedAsStoredWithItsIdentifier(): void
    {
        $stored = $this->captureStoredIdentifiers();
        $this->mockTableAndFieldExist('api_key');
        $this->mockQueryReturnsRecords(
            [['uid' => 1, 'api_key' => 'first']],
            new DbalInvalidArgumentException('write failed', 1795100302),
        );

        $this->commandTester->setInputs(['yes']);
        $exitCode = $this->commandTester->execute([
            'table' => 'tx_myext_settings',
            'field' => 'api_key',
        ]);

        self::assertCount(1, $stored);
        $display = preg_replace(self::WHITESPACE_RUN, ' ', $this->commandTester->getDisplay());
        self::assertIsString($display);
        self::assertStringContainsString(self::FIRST_ROW_SECRET . $stored[0] . ' stored, field not updated: write failed', $display);
        self::assertMatchesRegularExpression('/Secrets stored\s+1\b/', $display);
        self::assertMatchesRegularExpression('/Failed\s+0\b/', $display);
        self::assertSame(1, $exitCode, 'An unwritten field still needs the operator');
    }

    /**
     * Every unwritten field is listed with its identifier, also beyond the
     * ten errors the summary shows: the operator writes each one by hand.
     */
    #[Test]
    public function everyUnwrittenFieldIsListed(): void
    {
        $vaultService = $this->useStrictVaultServiceMock();
        $this->mockTableAndFieldExist('api_key');
        $records = [];
        for ($uid = 1; $uid <= 12; ++$uid) {
            $records[] = ['uid' => $uid, 'api_key' => 'value-' . $uid];
        }

        $this->mockQueryReturnsRecords($records, new DbalInvalidArgumentException('write failed', 1795100303));
        $vaultService->expects(self::exactly(12))->method('store');

        $this->commandTester->setInputs(['yes']);
        $this->commandTester->execute([
            'table' => 'tx_myext_settings',
            'field' => 'api_key',
        ]);

        $display = $this->commandTester->getDisplay();
        self::assertSame(12, substr_count($display, 'stored, field not updated'));
        self::assertStringContainsString('UID 12: secret ', $display);
        self::assertStringNotContainsString('more errors', $display);
    }

    /**
     * The record link's live-uid lookup is a query. When it fails for one
     * row, that row fails and the other rows are still migrated.
     */
    #[Test]
    public function aRecordLinkLookupThatFailsFailsOnlyThatRow(): void
    {
        $vaultService = $this->useStrictVaultServiceMock();
        $this->mockTableAndFieldExist('api_key');
        $this->mockQueryReturnsRecords([
            ['uid' => 1, 'api_key' => 'first'],
            ['uid' => 2, 'api_key' => 'second'],
            ['uid' => 3, 'api_key' => 'third'],
        ]);
        $this->recordLinkFactory = self::createStub(RecordLinkFactoryInterface::class);
        $this->recordLinkFactory->method('forField')->willReturnCallback($this->linkOrFailForUidTwo(...));
        $this->rebuildCommandTester();

        $vaultService->expects(self::exactly(2))->method('store');

        $this->commandTester->setInputs(['yes']);
        $this->commandTester->execute([
            'table' => 'tx_myext_settings',
            'field' => 'api_key',
        ]);

        self::assertStringContainsString('UID 2: lookup failed', $this->commandTester->getDisplay());
    }

    /**
     * Doctrine/PDO sometimes returns integer columns as strings
     * (e.g. "1" instead of 1). The command must cope — UID should be coerced
     * to int before being passed to `$vaultService->store()` in metadata.
     */
    #[Test]
    public function handlesStringUidField(): void
    {
        $vaultService = $this->useStrictVaultServiceMock();
        $this->mockTableAndFieldExist('api_key');
        $this->mockQueryReturnsRecords([
            ['uid' => '42', 'api_key' => 'secret-str-uid'],
        ]);

        $vaultService
            ->expects(self::once())
            ->method('store')
            ->with(
                self::isString(),
                'secret-str-uid',
                self::callback(static fn (array $options): bool => $options['metadata']['uid'] === 42
                    && is_int($options['metadata']['uid'])),
            );

        $this->commandTester->setInputs(['yes']);
        $exitCode = $this->commandTester->execute([
            'table' => 'tx_myext_settings',
            'field' => 'api_key',
        ]);

        self::assertSame(0, $exitCode);
    }

    /**
     * Orphan cleanup looks a linked record up by its `uid` column. A value
     * read from another --uid-field column would name the wrong record, so
     * such a secret is stored without a record link (#565).
     */
    #[Test]
    public function storesNoRecordLinkWhenTheUidFieldIsNotUid(): void
    {
        $vaultService = $this->useStrictVaultServiceMock();
        $this->mockTableAndFieldExist('api_key');
        $this->mockQueryReturnsRecords([
            ['legacy_id' => 42, 'api_key' => 'secret-legacy-id'],
        ]);

        $vaultService
            ->expects(self::once())
            ->method('store')
            ->with(
                self::isString(),
                'secret-legacy-id',
                self::callback(static fn (array $options): bool => array_keys($options) === ['metadata']
                    && is_array($options['metadata'])
                    && array_keys($options['metadata']) === ['migrated_at']),
            );

        $this->commandTester->setInputs(['yes']);
        $exitCode = $this->commandTester->execute([
            'table'       => 'tx_myext_settings',
            'field'       => 'api_key',
            '--uid-field' => 'legacy_id',
        ]);

        self::assertSame(0, $exitCode);
    }

    /**
     * @param array<string, mixed> $extra
     *
     * @return array<string, mixed>
     */
    private function linkAsGiven(string $source, string $table, string $field, int $uid, array $extra = []): array
    {
        return SecretRecordLink::forField($source, $table, $field, $uid, $extra);
    }

    /**
     * @param array<string, mixed> $extra
     *
     * @return array<string, mixed>
     */
    private function linkOrFailForUidTwo(string $source, string $table, string $field, int $uid, array $extra = []): array
    {
        if ($uid === 2) {
            throw new DbalInvalidArgumentException('lookup failed', 1795100301);
        }

        return $this->linkAsGiven($source, $table, $field, $uid, $extra);
    }

    /**
     * Rebuilds the command tester using the current $vaultService / $connectionPool
     * doubles. Tests that need to upgrade $vaultService to a mock with expects()
     * call {@see useStrictVaultServiceMock()} first, which swaps the double and
     * rebuilds the tester.
     */
    private function rebuildCommandTester(): void
    {
        $command = new VaultMigrateFieldCommand(
            $this->vaultService,
            $this->connectionPool,
            $this->recordLinkFactory,
        );

        $application = new Application();
        $application->addCommand($command);

        $this->commandTester = new CommandTester($command);
    }

    private function useStrictVaultServiceMock(): VaultServiceInterface&MockObject
    {
        $mock               = $this->createMock(VaultServiceInterface::class);
        $this->vaultService = $mock;
        $this->rebuildCommandTester();

        return $mock;
    }

    /**
     * A strict vault mock that expects exactly one store() and records the
     * identifier it receives.
     *
     * @return ArrayObject<int, string>
     */
    private function captureStoredIdentifiers(): ArrayObject
    {
        /** @var ArrayObject<int, string> $stored */
        $stored = new ArrayObject();
        $this->useStrictVaultServiceMock()->expects(self::once())->method('store')->willReturnCallback(
            static function (string $identifier) use ($stored): void {
                $stored[] = $identifier;
            },
        );

        return $stored;
    }

    private function mockTableAndFieldExist(string $field): void
    {
        $schemaManager = $this->createStub(AbstractSchemaManager::class);
        $schemaManager->method('tablesExist')->willReturn(true);
        $schemaManager->method('listTableColumns')->willReturn([
            $field => $this->createColumn($field),
        ]);

        $connection = $this->createStub(Connection::class);
        $connection->method('createSchemaManager')->willReturn($schemaManager);

        $this->connectionPool
            ->method('getConnectionByName')
            ->willReturn($connection);
    }

    /**
     * The read-back of a written field returns the value the last update
     * set, cut to $columnLength characters like a column without strict SQL
     * mode keeps it.
     *
     * @param array<int, array<string, mixed>> $records
     * @param int|list<int>                    $affectedRows one count for every update, or one per update in turn
     */
    private function mockQueryReturnsRecords(
        array $records,
        ?Throwable $writeFailure = null,
        int|array $affectedRows = 1,
        ?int $columnLength = null,
    ): void {
        $writtenColumns  = $this->writtenColumns;
        $boundParameters = $this->boundParameters;
        $result          = $this->createStub(Result::class);
        $result->method('fetchAllAssociative')->willReturn($records);
        $result->method('fetchFirstColumn')->willReturnCallback(
            static function () use ($writtenColumns, $columnLength): array {
                $written = $writtenColumns->getArrayCopy();
                if ($written === []) {
                    return [];
                }

                $value = end($written)[1];

                return [is_string($value) && $columnLength !== null ? substr($value, 0, $columnLength) : $value];
            },
        );

        $expressionBuilder = $this->createStub(ExpressionBuilder::class);
        $expressionBuilder->method('neq')->willReturn('field != ""');
        $expressionBuilder->method('isNotNull')->willReturn('field IS NOT NULL');
        $expressionBuilder->method('notLike')->willReturn('field NOT LIKE pattern');
        $expressionBuilder->method('eq')->willReturn('deleted = 0');

        $queryBuilder = $this->createStub(QueryBuilder::class);
        $queryBuilder->method('select')->willReturnSelf();
        $queryBuilder->method('from')->willReturnSelf();
        $queryBuilder->method('where')->willReturnSelf();
        $queryBuilder->method('andWhere')->willReturnSelf();
        $queryBuilder->method('expr')->willReturn($expressionBuilder);
        $queryBuilder->method('createNamedParameter')->willReturnCallback(
            static function (mixed $value) use ($boundParameters): string {
                $boundParameters[] = $value;

                return ':dcValue' . count($boundParameters);
            },
        );
        $queryBuilder->method('executeQuery')->willReturn($result);
        $queryBuilder->method('update')->willReturnSelf();
        $queryBuilder->method('set')->willReturnCallback(
            static function (string $key, mixed $value) use ($writtenColumns, $queryBuilder): QueryBuilder {
                $writtenColumns[] = [$key, $value];

                return $queryBuilder;
            },
        );
        if ($writeFailure instanceof Throwable) {
            $queryBuilder->method('executeStatement')->willThrowException($writeFailure);
        } elseif (is_array($affectedRows)) {
            $queryBuilder->method('executeStatement')->willReturn(...$affectedRows);
        } else {
            $queryBuilder->method('executeStatement')->willReturn($affectedRows);
        }

        $this->connectionPool
            ->method('getQueryBuilderForTable')
            ->willReturn($queryBuilder);
    }

    /**
     * Build a real Doctrine Column so the SUT's `isset($columns[$field])` check
     * exercises actual schema-object semantics rather than a brittle stdClass.
     */
    private function createColumn(string $name): Column
    {
        return new Column($name, Type::getType(Types::STRING));
    }
}
