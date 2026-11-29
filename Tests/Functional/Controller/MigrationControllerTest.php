<?php

/*
 * Copyright (c) 2025-2026 Netresearch DTT GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Controller;

use Doctrine\DBAL\Schema\Table;
use Doctrine\DBAL\Types\Types;
use Netresearch\NrVault\Audit\AuditLogServiceInterface;
use Netresearch\NrVault\Controller\MigrationController;
use Netresearch\NrVault\Domain\Dto\MigrationResult;
use Netresearch\NrVault\Service\Detection\DatabaseSecretFinding;
use Netresearch\NrVault\Service\SecretDetectionService;
use Netresearch\NrVault\Service\SecretDetectionServiceInterface;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Tests\Functional\AbstractVaultFunctionalTestCase;
use Netresearch\NrVault\Utility\IdentifierValidator;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use ReflectionClass;
use TYPO3\CMS\Core\Database\Connection;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\Schema\TcaSchemaFactory;

use function is_array;

/**
 * Functional tests for MigrationController.
 *
 * Tests the backend module controller for secret detection and migration.
 * These tests verify that the controller's dependencies are properly configured.
 */
#[CoversClass(MigrationController::class)]
#[CoversClass(SecretDetectionService::class)]
final class MigrationControllerTest extends AbstractVaultFunctionalTestCase
{
    private const FIXTURE_TABLE = 'tx_nrvault_test_migration';

    private const FIXTURE_COLUMN = 'secret_value';

    private const SECOND_COLUMN = 'second_secret';

    private const CLEANUP_REASON = 'test cleanup';

    protected ?string $backendUserFixture = __DIR__ . '/../Hook/Fixtures/be_users.csv';

    /**
     * The migrations write audit entries (store, retrieve, delete); the HMAC
     * chain must still verify afterwards (Tests/AGENTS.md). The fixture table
     * and the parent cleanup run even when it does not.
     */
    protected function tearDown(): void
    {
        try {
            if (isset($GLOBALS['TYPO3_CONF_VARS'])) {
                self::assertTrue(
                    $this->get(AuditLogServiceInterface::class)->verifyHashChain()->isValid(),
                    'The audit chain must verify after the scenario',
                );
            }
        } finally {
            try {
                $tca = $GLOBALS['TCA'] ?? null;
                if (is_array($tca) && isset($tca[self::FIXTURE_TABLE])) {
                    unset($tca[self::FIXTURE_TABLE]);
                    $GLOBALS['TCA'] = $tca;

                    /** @phpstan-ignore method.internal */
                    $this->get(TcaSchemaFactory::class)->rebuild($tca);
                }

                if (isset($GLOBALS['TYPO3_CONF_VARS'])) {
                    $schemaManager = $this->get(ConnectionPool::class)
                        ->getConnectionForTable(self::FIXTURE_TABLE)
                        ->createSchemaManager();
                    if ($schemaManager->tablesExist([self::FIXTURE_TABLE])) {
                        $schemaManager->dropTable(self::FIXTURE_TABLE);
                    }
                }
            } finally {
                parent::tearDown();
            }
        }
    }

    #[Test]
    public function secretDetectionServiceIsInjectable(): void
    {
        $detectionService = $this->get(SecretDetectionServiceInterface::class);

        self::assertInstanceOf(SecretDetectionServiceInterface::class, $detectionService);
    }

    #[Test]
    public function secretDetectionServiceCanScanWithNoResults(): void
    {
        $detectionService = $this->get(SecretDetectionServiceInterface::class);

        // With a clean database, scan should return empty results
        $findings = $detectionService->scan();

        self::assertIsArray($findings);
    }

    #[Test]
    public function secretDetectionServiceCountsDetectedSecrets(): void
    {
        $detectionService = $this->get(SecretDetectionServiceInterface::class);

        // First scan to populate findings
        $detectionService->scan();

        // Count should be 0 or more
        $count = $detectionService->getDetectedSecretsCount();

        self::assertGreaterThanOrEqual(0, $count);
    }

    #[Test]
    public function secretDetectionServiceGroupsBySeverity(): void
    {
        $detectionService = $this->get(SecretDetectionServiceInterface::class);

        // First scan to populate findings
        $detectionService->scan();

        // Get grouped findings
        $grouped = $detectionService->getDetectedSecretsBySeverity();

        self::assertIsArray($grouped);
    }

    /**
     * End-to-end migration: a plaintext column value is stored in the vault and
     * the column is rewritten to a VALID vault identifier.
     *
     * This is the regression guard for the `{{uid}}` double-brace bug in the
     * configure step (`MigrationController::configureAction`): the migration
     * substitutes `{uid}` in the identifier pattern via `str_replace`. A
     * double-brace pattern (`table__column__{{uid}}`) leaves literal braces
     * after substitution, which `IdentifierValidator` rejects — so
     * `VaultService::store()` throws and EVERY column migration fails. Here we
     * drive the (private) `migrateColumn` with the single-brace pattern the
     * fixed controller produces and assert the secret is actually stored and
     * the column now holds a syntactically valid identifier.
     */
    #[Test]
    public function migrateColumnStoresSecretAndRewritesColumnWithValidIdentifier(): void
    {
        $this->createMigrationFixtureTable();
        $connectionPool = $this->get(ConnectionPool::class);
        $connection     = $connectionPool->getConnectionForTable(self::FIXTURE_TABLE);
        $connection->insert(self::FIXTURE_TABLE, [self::FIXTURE_COLUMN => 'plaintext-api-key']);

        $uid = (int) $connection->lastInsertId();

        // Pattern exactly as the fixed configureAction builds it: single braces.
        $pattern = self::FIXTURE_TABLE . '__' . self::FIXTURE_COLUMN . '__{uid}';
        $result  = $this->invokeMigrateColumn(self::FIXTURE_TABLE, self::FIXTURE_COLUMN, $pattern);

        self::assertSame(1, $result->migrated, 'Expected exactly one row to be migrated');
        self::assertSame(0, $result->failed, 'Migration must not report failures: ' . ($result->error ?? ''));

        // The column now holds the substituted identifier, which must be valid.
        $expectedIdentifier = self::FIXTURE_TABLE . '__' . self::FIXTURE_COLUMN . '__' . $uid;
        self::assertTrue(
            IdentifierValidator::isValid($expectedIdentifier),
            'The substituted identifier must pass IdentifierValidator',
        );

        $storedColumn = $connection
            ->select([self::FIXTURE_COLUMN], self::FIXTURE_TABLE, ['uid' => $uid])
            ->fetchOne();
        self::assertSame($expectedIdentifier, $storedColumn, 'Column must be rewritten with the vault identifier');

        // The secret is actually retrievable from the vault under that identifier.
        $vaultService = $this->get(VaultServiceInterface::class);
        self::assertTrue($vaultService->exists($expectedIdentifier));
        self::assertSame('plaintext-api-key', $vaultService->retrieve($expectedIdentifier));

        // The record link is stored under metadata with the keys orphan
        // cleanup reads (#565), not as originalTable/originalColumn/originalUid.
        $metadataJson = $connectionPool->getConnectionForTable('tx_nrvault_secret')
            ->select(['metadata'], 'tx_nrvault_secret', ['identifier' => $expectedIdentifier])
            ->fetchOne();
        self::assertIsString($metadataJson);
        self::assertSame(
            ['source' => 'migration', 'table' => self::FIXTURE_TABLE, 'field' => self::FIXTURE_COLUMN, 'uid' => $uid],
            json_decode($metadataJson, true),
        );

        $vaultService->delete($expectedIdentifier, self::CLEANUP_REASON);
    }

    /**
     * Bug characterisation: the OLD double-brace pattern leaves literal braces
     * after `{uid}` substitution, producing an INVALID identifier so the row
     * fails to migrate and nothing is stored. This documents precisely why the
     * `{{uid}}` regression broke every backend column migration.
     */
    #[Test]
    public function migrateColumnWithDoubleBracePatternFailsAndStoresNothing(): void
    {
        $this->createMigrationFixtureTable();
        $connectionPool = $this->get(ConnectionPool::class);
        $connection     = $connectionPool->getConnectionForTable(self::FIXTURE_TABLE);
        $connection->insert(self::FIXTURE_TABLE, [self::FIXTURE_COLUMN => 'plaintext-api-key']);

        $uid = (int) $connection->lastInsertId();

        // The buggy pattern: double braces around uid.
        $buggyPattern = self::FIXTURE_TABLE . '__' . self::FIXTURE_COLUMN . '__{{uid}}';
        $result       = $this->invokeMigrateColumn(self::FIXTURE_TABLE, self::FIXTURE_COLUMN, $buggyPattern);

        self::assertSame(0, $result->migrated, 'A literal-brace identifier must not migrate');
        self::assertSame(1, $result->failed, 'The row must be reported as failed');

        // Column is untouched and nothing landed in the vault.
        $storedColumn = $connection
            ->select([self::FIXTURE_COLUMN], self::FIXTURE_TABLE, ['uid' => $uid])
            ->fetchOne();
        self::assertSame('plaintext-api-key', $storedColumn, 'Failed migration must leave the column unchanged');

        $vaultService     = $this->get(VaultServiceInterface::class);
        $brokenIdentifier = self::FIXTURE_TABLE . '__' . self::FIXTURE_COLUMN . '__{' . $uid . '}';
        self::assertFalse($vaultService->exists($brokenIdentifier));
    }

    /**
     * A pattern without {uid} gives every row the same identifier. With more
     * than one row to migrate, the module refuses before it stores anything:
     * each store would overwrite the previous row's secret, and the record
     * link would name only the last row.
     */
    #[Test]
    public function migrateColumnRefusesAPatternWithoutUidForSeveralRows(): void
    {
        $this->createMigrationFixtureTable();
        $connection = $this->get(ConnectionPool::class)->getConnectionForTable(self::FIXTURE_TABLE);
        $connection->insert(self::FIXTURE_TABLE, [self::FIXTURE_COLUMN => 'first-plaintext']);
        $connection->insert(self::FIXTURE_TABLE, [self::FIXTURE_COLUMN => 'second-plaintext']);

        $result = $this->invokeMigrateColumn(self::FIXTURE_TABLE, self::FIXTURE_COLUMN, 'shared_api_key');

        self::assertNotNull($result->error, 'The pattern must be refused');
        self::assertStringContainsString('{uid}', $result->error);
        self::assertFalse($this->get(VaultServiceInterface::class)->exists('shared_api_key'), 'Nothing may be stored');
        self::assertSame(
            ['first-plaintext', 'second-plaintext'],
            $connection->select([self::FIXTURE_COLUMN], self::FIXTURE_TABLE, [], [], ['uid' => 'ASC'])->fetchFirstColumn(),
            'The columns stay unchanged',
        );
    }

    /**
     * A single row may still get a fixed identifier.
     */
    #[Test]
    public function migrateColumnAcceptsAPatternWithoutUidForOneRow(): void
    {
        $this->createMigrationFixtureTable();
        $connection = $this->get(ConnectionPool::class)->getConnectionForTable(self::FIXTURE_TABLE);
        $connection->insert(self::FIXTURE_TABLE, [self::FIXTURE_COLUMN => 'only-plaintext']);

        $result = $this->invokeMigrateColumn(self::FIXTURE_TABLE, self::FIXTURE_COLUMN, 'single_api_key');

        self::assertSame(1, $result->migrated, 'Expected the one row to be migrated: ' . ($result->error ?? ''));
        $vaultService = $this->get(VaultServiceInterface::class);
        self::assertSame('only-plaintext', $vaultService->retrieve('single_api_key'));
        $vaultService->delete('single_api_key', self::CLEANUP_REASON);
    }

    /**
     * Two columns migrated with the same `{uid}` pattern give their row the
     * same identifier. store() on that identifier would rotate the first
     * secret: its value and record link would become the second column's.
     * The second column's row fails instead, names the identifier, and keeps
     * its plaintext; the first secret keeps its value and link.
     */
    #[Test]
    public function migrateColumnRefusesAnIdentifierAnotherColumnAlreadyHolds(): void
    {
        $this->createMigrationFixtureTable();
        $connectionPool = $this->get(ConnectionPool::class);
        $connection     = $connectionPool->getConnectionForTable(self::FIXTURE_TABLE);
        $connection->insert(self::FIXTURE_TABLE, [self::FIXTURE_COLUMN => 'first-column-secret', self::SECOND_COLUMN => 'second-column-secret']);

        $uid = (int) $connection->lastInsertId();

        $first  = $this->invokeMigrateColumn(self::FIXTURE_TABLE, self::FIXTURE_COLUMN, 'collide_{uid}');
        $second = $this->invokeMigrateColumn(self::FIXTURE_TABLE, self::SECOND_COLUMN, 'collide_{uid}');

        self::assertSame(1, $first->migrated, 'The first column migrates: ' . ($first->error ?? ''));
        self::assertSame(0, $second->migrated, 'The second column must not reuse the identifier');
        self::assertSame(1, $second->failed);
        self::assertStringContainsString('collide_' . $uid, (string) $second->error);

        $row = $connection->select([self::FIXTURE_COLUMN, self::SECOND_COLUMN], self::FIXTURE_TABLE, ['uid' => $uid])->fetchAssociative();
        self::assertSame(['collide_' . $uid, 'second-column-secret'], [$row[self::FIXTURE_COLUMN] ?? null, $row[self::SECOND_COLUMN] ?? null]);

        $vaultService = $this->get(VaultServiceInterface::class);
        self::assertSame('first-column-secret', $vaultService->retrieve('collide_' . $uid), 'The first secret keeps its value');
        $metadataJson = $connectionPool->getConnectionForTable('tx_nrvault_secret')
            ->select(['metadata'], 'tx_nrvault_secret', ['identifier' => 'collide_' . $uid])
            ->fetchOne();
        self::assertIsString($metadataJson);
        self::assertSame(
            ['source' => 'migration', 'table' => self::FIXTURE_TABLE, 'field' => self::FIXTURE_COLUMN, 'uid' => $uid],
            json_decode($metadataJson, true),
            'The first secret keeps its record link',
        );

        $vaultService->delete('collide_' . $uid, self::CLEANUP_REASON);
    }

    /**
     * A row that already holds a vault identifier is skipped: nothing is
     * stored and the column stays as it is.
     */
    #[Test]
    public function migrateColumnSkipsARowThatAlreadyHoldsAnIdentifier(): void
    {
        $this->createMigrationFixtureTable();
        $connection = $this->get(ConnectionPool::class)->getConnectionForTable(self::FIXTURE_TABLE);
        $existing   = IdentifierValidator::generateUuid();
        $connection->insert(self::FIXTURE_TABLE, [self::FIXTURE_COLUMN => $existing]);
        $uid = (int) $connection->lastInsertId();

        $result = $this->invokeMigrateColumn(self::FIXTURE_TABLE, self::FIXTURE_COLUMN, 'skip_{uid}');

        self::assertSame([0, 1, 0], [$result->migrated, $result->skipped, $result->failed]);
        self::assertFalse($this->get(VaultServiceInterface::class)->exists('skip_' . $uid), 'Nothing may be stored');
        self::assertSame($existing, $connection->select([self::FIXTURE_COLUMN], self::FIXTURE_TABLE, ['uid' => $uid])->fetchOne());
    }

    /**
     * A second run over a migrated column (#594). The column holds the
     * identifier the default pattern gave it, which is no UUID, so the
     * identifier check does not recognise it. The row is skipped, counted as
     * skipped and not as failed, and the secret keeps the original value
     * instead of becoming its own identifier.
     */
    #[Test]
    public function aSecondRunSkipsTheRowsTheFirstRunMigrated(): void
    {
        $this->createMigrationFixtureTable();
        $connection = $this->get(ConnectionPool::class)->getConnectionForTable(self::FIXTURE_TABLE);
        $connection->insert(self::FIXTURE_TABLE, [self::FIXTURE_COLUMN => 'rerun-plaintext']);

        $uid        = (int) $connection->lastInsertId();
        $pattern    = self::FIXTURE_TABLE . '__' . self::FIXTURE_COLUMN . '__{uid}';
        $identifier = self::FIXTURE_TABLE . '__' . self::FIXTURE_COLUMN . '__' . $uid;

        $first  = $this->invokeMigrateColumn(self::FIXTURE_TABLE, self::FIXTURE_COLUMN, $pattern);
        $second = $this->invokeMigrateColumn(self::FIXTURE_TABLE, self::FIXTURE_COLUMN, $pattern);

        self::assertSame([1, 0, 0], [$first->migrated, $first->skipped, $first->failed], 'First run: ' . ($first->error ?? ''));
        self::assertSame([0, 1, 0], [$second->migrated, $second->skipped, $second->failed], 'Second run: ' . ($second->error ?? ''));
        self::assertNull($second->error);
        self::assertSame($identifier, $connection->select([self::FIXTURE_COLUMN], self::FIXTURE_TABLE, ['uid' => $uid])->fetchOne());

        $vaultService = $this->get(VaultServiceInterface::class);
        self::assertSame('rerun-plaintext', $vaultService->retrieve($identifier), 'The secret keeps its value');
        $vaultService->delete($identifier, self::CLEANUP_REASON);
    }

    /**
     * A migrated row does not count towards the "pattern needs {uid}" limit:
     * a fixed identifier that already sits in its row and one new row are a
     * single row to migrate. The new row then meets the taken identifier and
     * fails; the first secret is untouched.
     */
    #[Test]
    public function aRowThatHoldsItsOwnIdentifierDoesNotCountAsARowToMigrate(): void
    {
        $this->createMigrationFixtureTable();
        $connection = $this->get(ConnectionPool::class)->getConnectionForTable(self::FIXTURE_TABLE);
        $connection->insert(self::FIXTURE_TABLE, [self::FIXTURE_COLUMN => 'fixed-plaintext']);
        $this->invokeMigrateColumn(self::FIXTURE_TABLE, self::FIXTURE_COLUMN, 'fixed_api_key');
        $connection->insert(self::FIXTURE_TABLE, [self::FIXTURE_COLUMN => 'later-plaintext']);

        $result = $this->invokeMigrateColumn(self::FIXTURE_TABLE, self::FIXTURE_COLUMN, 'fixed_api_key');

        self::assertSame([0, 1, 1], [$result->migrated, $result->skipped, $result->failed], (string) $result->error);
        self::assertStringContainsString('fixed_api_key', (string) $result->error);
        $vaultService = $this->get(VaultServiceInterface::class);
        self::assertSame('fixed-plaintext', $vaultService->retrieve('fixed_api_key'));
        $vaultService->delete('fixed_api_key', self::CLEANUP_REASON);
    }

    /**
     * The wizard migrates hidden and time-scheduled rows (#595): it used to
     * read with the default restrictions, so only the visible row was
     * migrated and the others kept their plaintext without a failure or a
     * skip. A soft-deleted row stays out and keeps its value.
     */
    #[Test]
    public function migrateColumnMigratesHiddenAndTimeScheduledRows(): void
    {
        $this->createMigrationFixtureTable();
        $this->registerFixtureTca();
        $connection = $this->get(ConnectionPool::class)->getConnectionForTable(self::FIXTURE_TABLE);
        $now        = time();
        $rows       = [
            'visible'         => [],
            'hidden'          => ['hidden' => 1],
            'ended'           => ['endtime' => $now - 86400],
            'not yet started' => ['starttime' => $now + 86400],
            'soft-deleted'    => ['deleted' => 1],
        ];
        $uids = [];
        foreach ($rows as $name => $flags) {
            $connection->insert(self::FIXTURE_TABLE, [self::FIXTURE_COLUMN => 'plain-' . $name] + $flags);
            $uids[$name] = (int) $connection->lastInsertId();
        }

        $result = $this->invokeMigrateColumn(self::FIXTURE_TABLE, self::FIXTURE_COLUMN, 'rows_{uid}');

        self::assertSame([4, 0, 0], [$result->migrated, $result->skipped, $result->failed], (string) $result->error);
        $vaultService = $this->get(VaultServiceInterface::class);
        foreach (['visible', 'hidden', 'ended', 'not yet started'] as $name) {
            $identifier = 'rows_' . $uids[$name];
            self::assertSame($identifier, $this->fixtureValue($uids[$name]), $name . ' row holds its identifier');
            self::assertSame('plain-' . $name, $vaultService->retrieve($identifier), $name . ' row value is in the vault');
        }

        self::assertSame('plain-soft-deleted', $this->fixtureValue($uids['soft-deleted']), 'A soft-deleted row is left alone');
        self::assertFalse($vaultService->exists('rows_' . $uids['soft-deleted']));

        $metadataJson = $this->get(ConnectionPool::class)->getConnectionForTable('tx_nrvault_secret')
            ->select(['metadata'], 'tx_nrvault_secret', ['identifier' => 'rows_' . $uids['hidden']])
            ->fetchOne();
        self::assertIsString($metadataJson);
        self::assertSame(
            ['source' => 'migration', 'table' => self::FIXTURE_TABLE, 'field' => self::FIXTURE_COLUMN, 'uid' => $uids['hidden']],
            json_decode($metadataJson, true),
            'The hidden row gets its record link',
        );

        foreach (['visible', 'hidden', 'ended', 'not yet started'] as $name) {
            $vaultService->delete('rows_' . $uids[$name], self::CLEANUP_REASON);
        }
    }

    /**
     * The scan counts the rows the wizard migrates: a hidden row counts, a
     * soft-deleted one does not (#595). `second_secret` is the fixture
     * column whose name the scan treats as a secret column.
     */
    #[Test]
    public function theScanCountsHiddenRowsButNotSoftDeletedOnes(): void
    {
        $this->createMigrationFixtureTable();
        $this->registerFixtureTca();
        $connection = $this->get(ConnectionPool::class)->getConnectionForTable(self::FIXTURE_TABLE);
        $connection->insert(self::FIXTURE_TABLE, [self::SECOND_COLUMN => 'visible-plaintext']);
        $connection->insert(self::FIXTURE_TABLE, [self::SECOND_COLUMN => 'hidden-plaintext', 'hidden' => 1]);
        $connection->insert(self::FIXTURE_TABLE, [self::SECOND_COLUMN => 'deleted-plaintext', 'deleted' => 1]);

        $findings = $this->get(SecretDetectionServiceInterface::class)->scan();

        $finding = $findings['database:' . self::FIXTURE_TABLE . '.' . self::SECOND_COLUMN] ?? null;
        self::assertInstanceOf(DatabaseSecretFinding::class, $finding);
        self::assertSame(2, $finding->recordCount);
    }

    /**
     * The scan judges a column by a sample of five values. Hidden rows now
     * count, so five hidden rows holding identifiers must not fill the
     * sample and hide the plaintext of a visible row.
     */
    #[Test]
    public function identifiersInHiddenRowsDoNotHidePlaintextFromTheScan(): void
    {
        $this->createMigrationFixtureTable();
        $this->registerFixtureTca();
        $connection = $this->get(ConnectionPool::class)->getConnectionForTable(self::FIXTURE_TABLE);
        for ($i = 0; $i < 5; ++$i) {
            $connection->insert(self::FIXTURE_TABLE, [self::SECOND_COLUMN => IdentifierValidator::generateUuid(), 'hidden' => 1]);
        }

        $connection->insert(self::FIXTURE_TABLE, [self::SECOND_COLUMN => 'visible-plaintext']);

        $findings = $this->get(SecretDetectionServiceInterface::class)->scan();

        self::assertArrayHasKey('database:' . self::FIXTURE_TABLE . '.' . self::SECOND_COLUMN, $findings);
    }

    /**
     * Invoke the private `MigrationController::migrateColumn()` via reflection.
     * The full backend-module render path (`handleRequest`/`configureAction`)
     * needs a module routing attribute on the request that functional tests do
     * not provide (see {@see OverviewControllerTest}); the column-rewrite logic
     * we care about lives in `migrateColumn`, which renders nothing.
     */
    private function invokeMigrateColumn(string $table, string $column, string $pattern): MigrationResult
    {
        $controller = $this->get(MigrationController::class);
        $method     = (new ReflectionClass(MigrationController::class))->getMethod('migrateColumn');
        $result     = $method->invoke($controller, $table, $column, $pattern);
        self::assertInstanceOf(MigrationResult::class, $result);

        return $result;
    }

    /**
     * Create the throwaway fixture table the migration runs against. Built via
     * the same schema manager `migrateColumn` uses for validation, so the table
     * and column pass its `listTables()` / `listTableColumns()` checks.
     */
    private function createMigrationFixtureTable(): void
    {
        $schemaManager = $this->get(ConnectionPool::class)
            ->getConnectionForTable(self::FIXTURE_TABLE)
            ->createSchemaManager();

        if ($schemaManager->tablesExist([self::FIXTURE_TABLE])) {
            return;
        }

        $table = new Table(self::FIXTURE_TABLE);
        $table->addColumn('uid', Types::INTEGER, ['autoincrement' => true, 'unsigned' => true]);
        $table->addColumn(self::FIXTURE_COLUMN, Types::TEXT, ['notnull' => false]);
        $table->addColumn(self::SECOND_COLUMN, Types::TEXT, ['notnull' => false]);
        $table->addColumn('deleted', Types::SMALLINT, ['default' => 0]);
        $table->addColumn('hidden', Types::SMALLINT, ['default' => 0]);
        $table->addColumn('starttime', Types::INTEGER, ['default' => 0]);
        $table->addColumn('endtime', Types::INTEGER, ['default' => 0]);
        $table->setPrimaryKey(['uid']);

        $schemaManager->createTable($table);
    }

    /**
     * Give the fixture table the soft delete and enable columns of a TCA
     * table, so the default query restrictions apply to it. tearDown()
     * removes it again.
     */
    private function registerFixtureTca(): void
    {
        $tca = $GLOBALS['TCA'] ?? null;
        self::assertIsArray($tca);
        $tca[self::FIXTURE_TABLE] = [
            'ctrl' => [
                'title'         => self::FIXTURE_TABLE,
                'delete'        => 'deleted',
                'enablecolumns' => ['disabled' => 'hidden', 'starttime' => 'starttime', 'endtime' => 'endtime'],
            ],
            'columns' => [
                self::FIXTURE_COLUMN => ['config' => ['type' => 'input']],
                'hidden'             => ['config' => ['type' => 'check']],
                'starttime'          => ['config' => ['type' => 'datetime']],
                'endtime'            => ['config' => ['type' => 'datetime']],
            ],
        ];
        $GLOBALS['TCA'] = $tca;

        /** @phpstan-ignore method.internal */
        $this->get(TcaSchemaFactory::class)->rebuild($tca);
    }

    /**
     * The fixture column of one row, hidden and soft-deleted rows included:
     * Connection::select() applies the default restrictions.
     */
    private function fixtureValue(int $uid): mixed
    {
        $queryBuilder = $this->get(ConnectionPool::class)->getQueryBuilderForTable(self::FIXTURE_TABLE);
        $queryBuilder->getRestrictions()->removeAll();

        return $queryBuilder
            ->select(self::FIXTURE_COLUMN)
            ->from(self::FIXTURE_TABLE)
            ->where($queryBuilder->expr()->eq('uid', $queryBuilder->createNamedParameter($uid, Connection::PARAM_INT)))
            ->executeQuery()
            ->fetchOne();
    }
}
