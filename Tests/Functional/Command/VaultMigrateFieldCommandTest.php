<?php

/*
 * Copyright (c) 2025-2026 Netresearch DTT GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Command;

use Doctrine\DBAL\Platforms\AbstractMySQLPlatform;
use Doctrine\DBAL\Schema\Table;
use Doctrine\DBAL\Types\Types;
use Netresearch\NrVault\Audit\AuditLogServiceInterface;
use Netresearch\NrVault\Command\VaultMigrateFieldCommand;
use Netresearch\NrVault\Domain\Dto\OrphanReference;
use Netresearch\NrVault\Domain\Dto\SecretRecordLink;
use Netresearch\NrVault\Hook\RecordLinkFactoryInterface;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Tests\Functional\AbstractVaultFunctionalTestCase;
use Netresearch\NrVault\Utility\IdentifierValidator;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use Symfony\Component\Console\Tester\CommandTester;
use TYPO3\CMS\Core\Database\Connection;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\Schema\TcaSchemaFactory;

use function is_array;

/**
 * vault:migrate-field against a real table: the queries that select the
 * records to migrate and write their identifiers, which a stubbed
 * ConnectionPool cannot check.
 */
#[CoversClass(VaultMigrateFieldCommand::class)]
final class VaultMigrateFieldCommandTest extends AbstractVaultFunctionalTestCase
{
    private const FIXTURE_TABLE = 'tx_nrvault_test_migrate_field';

    private const FIXTURE_COLUMN = 'api_key';

    /** A column shorter than the 36 characters of an identifier. */
    private const SHORT_COLUMN = 'short_key';

    private const WHITESPACE_RUN = '/\s+/';

    private const CLEANUP_REASON = 'test cleanup';

    protected ?string $backendUserFixture = __DIR__ . '/../Fixtures/Users/be_users.csv';

    /**
     * The migration writes audit entries; the HMAC chain must still verify
     * afterwards (Tests/AGENTS.md). The fixture TCA, the fixture table and
     * the parent cleanup are removed even when it does not.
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

    /**
     * --force must not replace a working reference: a field that holds the
     * identifier of an existing secret stays as it is, and so does the
     * secret.
     */
    #[Test]
    public function forceLeavesAFieldThatReferencesAnExistingSecret(): void
    {
        $this->createFixtureTable();
        $vaultService = $this->get(VaultServiceInterface::class);
        $identifier   = IdentifierValidator::generateUuid();
        $vaultService->store($identifier, 'existing-secret-value');
        $connection = $this->get(ConnectionPool::class)->getConnectionForTable(self::FIXTURE_TABLE);
        $connection->insert(self::FIXTURE_TABLE, ['uid' => 1, self::FIXTURE_COLUMN => $identifier]);

        $tester = new CommandTester($this->get(VaultMigrateFieldCommand::class));
        $tester->setInputs(['yes']);

        $exitCode = $tester->execute(['table' => self::FIXTURE_TABLE, 'field' => self::FIXTURE_COLUMN, '--force' => true]);

        self::assertSame(1, $exitCode, $tester->getDisplay());
        self::assertSame($identifier, $connection->select([self::FIXTURE_COLUMN], self::FIXTURE_TABLE, ['uid' => 1])->fetchOne());
        self::assertSame('existing-secret-value', $vaultService->retrieve($identifier));
        self::assertCount(1, $vaultService->list(), 'No secret was added');
        self::assertStringContainsString('existing secret ' . $identifier, (string) preg_replace(self::WHITESPACE_RUN, ' ', $tester->getDisplay()));
        $vaultService->delete($identifier, self::CLEANUP_REASON);
    }

    /**
     * The write names the value that was read. An edit made between the read
     * and the write, here by the record link lookup that runs in between,
     * survives; the row is reported and the run fails.
     */
    #[Test]
    public function anEditBetweenTheReadAndTheWriteIsKept(): void
    {
        $this->createFixtureTable();
        $connection = $this->get(ConnectionPool::class)->getConnectionForTable(self::FIXTURE_TABLE);
        $connection->insert(self::FIXTURE_TABLE, ['uid' => 1, self::FIXTURE_COLUMN => 'read-plaintext']);

        $links   = $this->get(RecordLinkFactoryInterface::class);
        $editing = new class ($links, $connection, self::FIXTURE_TABLE, self::FIXTURE_COLUMN) implements RecordLinkFactoryInterface {
            public function __construct(
                private readonly RecordLinkFactoryInterface $links,
                private readonly Connection $connection,
                private readonly string $table,
                private readonly string $column,
            ) {}

            public function forField(string $source, string $table, string $field, int $uid, array $extra = []): array
            {
                $this->connection->update($this->table, [$this->column => 'edited-plaintext'], ['uid' => $uid]);

                return $this->links->forField($source, $table, $field, $uid, $extra);
            }

            public function forFlexField(string $source, string $table, string $flexField, int $uid, array $extra = []): array
            {
                return $this->links->forFlexField($source, $table, $flexField, $uid, $extra);
            }

            public function liveUid(string $table, int $uid): int
            {
                return $this->links->liveUid($table, $uid);
            }
        };

        $command = new VaultMigrateFieldCommand($this->get(VaultServiceInterface::class), $this->get(ConnectionPool::class), $editing);
        $tester  = new CommandTester($command);
        $tester->setInputs(['yes']);

        $exitCode = $tester->execute(['table' => self::FIXTURE_TABLE, 'field' => self::FIXTURE_COLUMN]);

        self::assertSame(1, $exitCode, $tester->getDisplay());
        self::assertSame('edited-plaintext', $connection->select([self::FIXTURE_COLUMN], self::FIXTURE_TABLE, ['uid' => 1])->fetchOne());
        self::assertStringContainsString('the record changed since it was read', (string) preg_replace(self::WHITESPACE_RUN, ' ', $tester->getDisplay()));
    }

    /**
     * Two rows that share a --uid-field value and their plaintext: the first
     * write matches both. Both get their plaintext back, and so does the
     * second attempt; the run fails.
     */
    #[Test]
    public function rowsThatShareTheUidFieldValueKeepTheirValue(): void
    {
        $this->createFixtureTable();
        $connection = $this->get(ConnectionPool::class)->getConnectionForTable(self::FIXTURE_TABLE);
        $connection->insert(self::FIXTURE_TABLE, ['uid' => 1, 'legacy_id' => 'customer-A', self::FIXTURE_COLUMN => 'shared-plaintext']);
        $connection->insert(self::FIXTURE_TABLE, ['uid' => 2, 'legacy_id' => 'customer-A', self::FIXTURE_COLUMN => 'shared-plaintext']);

        $tester = new CommandTester($this->get(VaultMigrateFieldCommand::class));
        $tester->setInputs(['yes']);

        $exitCode = $tester->execute(['table' => self::FIXTURE_TABLE, 'field' => self::FIXTURE_COLUMN, '--uid-field' => 'legacy_id']);

        self::assertSame(1, $exitCode, $tester->getDisplay());
        self::assertSame(
            ['shared-plaintext', 'shared-plaintext'],
            $connection->select([self::FIXTURE_COLUMN], self::FIXTURE_TABLE, [], [], ['uid' => 'ASC'])->fetchFirstColumn(),
        );
        self::assertStringContainsString('UID customer-A: secret ', $tester->getDisplay());
        self::assertStringContainsString('2 rows hold this UID', (string) preg_replace(self::WHITESPACE_RUN, ' ', $tester->getDisplay()));
    }

    /**
     * After the run the field holds the identifier of the secret that holds
     * the former value (#591).
     */
    #[Test]
    public function theFieldHoldsTheIdentifierOfTheStoredValue(): void
    {
        $this->createFixtureTable();
        $connection = $this->get(ConnectionPool::class)->getConnectionForTable(self::FIXTURE_TABLE);
        $connection->insert(self::FIXTURE_TABLE, ['uid' => 1, self::FIXTURE_COLUMN => 'migrate-field-plaintext']);

        $tester = new CommandTester($this->get(VaultMigrateFieldCommand::class));
        $tester->setInputs(['yes']);

        $exitCode = $tester->execute(['table' => self::FIXTURE_TABLE, 'field' => self::FIXTURE_COLUMN]);

        self::assertSame(0, $exitCode, $tester->getDisplay());
        $identifier = $connection->select([self::FIXTURE_COLUMN], self::FIXTURE_TABLE, ['uid' => 1])->fetchOne();
        self::assertIsString($identifier);
        self::assertTrue(IdentifierValidator::looksLikeVaultIdentifier($identifier), 'The field holds a vault identifier: ' . $identifier);

        $vaultService = $this->get(VaultServiceInterface::class);
        self::assertSame('migrate-field-plaintext', $vaultService->retrieve($identifier));
        $vaultService->delete($identifier, self::CLEANUP_REASON);
    }

    /**
     * Hidden and time-scheduled records are migrated too (#595); they used
     * to be skipped by the default query restrictions. A soft-deleted record
     * stays out.
     */
    #[Test]
    public function hiddenAndTimeScheduledRecordsAreMigrated(): void
    {
        $this->createFixtureTable();
        $connection = $this->get(ConnectionPool::class)->getConnectionForTable(self::FIXTURE_TABLE);
        $now        = time();
        $connection->insert(self::FIXTURE_TABLE, ['uid' => 1, self::FIXTURE_COLUMN => 'plain-visible']);
        $connection->insert(self::FIXTURE_TABLE, ['uid' => 2, self::FIXTURE_COLUMN => 'plain-hidden', 'hidden' => 1]);
        $connection->insert(self::FIXTURE_TABLE, ['uid' => 3, self::FIXTURE_COLUMN => 'plain-ended', 'endtime' => $now - 86400]);
        $connection->insert(self::FIXTURE_TABLE, ['uid' => 4, self::FIXTURE_COLUMN => 'plain-later', 'starttime' => $now + 86400]);
        $connection->insert(self::FIXTURE_TABLE, ['uid' => 5, self::FIXTURE_COLUMN => 'plain-deleted', 'deleted' => 1]);

        $tester = new CommandTester($this->get(VaultMigrateFieldCommand::class));
        $tester->setInputs(['yes']);

        $exitCode = $tester->execute(['table' => self::FIXTURE_TABLE, 'field' => self::FIXTURE_COLUMN]);

        self::assertSame(0, $exitCode, $tester->getDisplay());
        $migrated = $this->migratedSecretsByUid();
        self::assertSame([1, 2, 3, 4], array_keys($migrated));

        $vaultService = $this->get(VaultServiceInterface::class);
        foreach ($migrated as $identifier) {
            $vaultService->delete($identifier, self::CLEANUP_REASON);
        }
    }

    /**
     * Without strict SQL mode, MySQL and MariaDB cut an identifier that is
     * longer than the column and still count the row as written. The field
     * gets its plaintext back, the row is reported with its identifier, and
     * the run fails.
     */
    #[Test]
    public function aColumnThatCutsTheIdentifierGetsItsValueBack(): void
    {
        $this->createFixtureTable();
        $connection = $this->get(ConnectionPool::class)->getConnectionForTable(self::FIXTURE_TABLE);
        if (!$connection->getDatabasePlatform() instanceof AbstractMySQLPlatform) {
            self::markTestSkipped('Only MySQL and MariaDB cut a value that is too long instead of failing the write.');
        }

        $connection->insert(self::FIXTURE_TABLE, ['uid' => 1, self::SHORT_COLUMN => 'short-plaintext']);
        $sqlMode = $connection->executeQuery('SELECT @@SESSION.sql_mode')->fetchOne();
        self::assertIsString($sqlMode);
        $connection->executeStatement("SET SESSION sql_mode = ''");

        try {
            $tester = new CommandTester($this->get(VaultMigrateFieldCommand::class));
            $tester->setInputs(['yes']);
            $exitCode = $tester->execute(['table' => self::FIXTURE_TABLE, 'field' => self::SHORT_COLUMN]);
        } finally {
            $connection->executeStatement('SET SESSION sql_mode = ' . $connection->quote($sqlMode));
        }

        self::assertSame(1, $exitCode, $tester->getDisplay());
        self::assertSame('short-plaintext', $connection->select([self::SHORT_COLUMN], self::FIXTURE_TABLE, ['uid' => 1])->fetchOne());
        self::assertStringContainsString(
            'stored, field not updated: the column did not keep the full identifier',
            (string) preg_replace(self::WHITESPACE_RUN, ' ', $tester->getDisplay()),
        );

        $vaultService = $this->get(VaultServiceInterface::class);
        $secrets      = $vaultService->list();
        self::assertCount(1, $secrets);
        self::assertSame('short-plaintext', $vaultService->retrieve($secrets[0]->identifier));
        $vaultService->delete($secrets[0]->identifier, self::CLEANUP_REASON);
    }

    /**
     * Rows that share a --uid-field value but hold different plaintext: each
     * write matches one row, and reading the field back by that value also
     * returns the other row. Both are migrated.
     */
    #[Test]
    public function rowsThatShareTheUidFieldValueWithDifferentValuesAreMigrated(): void
    {
        $this->createFixtureTable();
        $connection = $this->get(ConnectionPool::class)->getConnectionForTable(self::FIXTURE_TABLE);
        $connection->insert(self::FIXTURE_TABLE, ['uid' => 1, 'legacy_id' => 'customer-A', self::FIXTURE_COLUMN => 'first-plaintext']);
        $connection->insert(self::FIXTURE_TABLE, ['uid' => 2, 'legacy_id' => 'customer-A', self::FIXTURE_COLUMN => 'second-plaintext']);

        $tester = new CommandTester($this->get(VaultMigrateFieldCommand::class));
        $tester->setInputs(['yes']);

        $exitCode = $tester->execute(['table' => self::FIXTURE_TABLE, 'field' => self::FIXTURE_COLUMN, '--uid-field' => 'legacy_id']);

        self::assertSame(0, $exitCode, $tester->getDisplay());
        $vaultService = $this->get(VaultServiceInterface::class);
        $values       = [];
        foreach ($connection->select([self::FIXTURE_COLUMN], self::FIXTURE_TABLE, [], [], ['uid' => 'ASC'])->fetchFirstColumn() as $identifier) {
            self::assertIsString($identifier);
            $values[] = $vaultService->retrieve($identifier);
            $vaultService->delete($identifier, self::CLEANUP_REASON);
        }

        self::assertSame(['first-plaintext', 'second-plaintext'], $values);
    }

    /**
     * A `%vault(...)%` reference is no plaintext: the frontend expands it.
     * Writing an identifier over it would break the reference and store its
     * text as a secret. Such a field is left alone, with and without
     * --force; a plaintext row beside it is migrated.
     */
    #[Test]
    public function aVaultReferenceIsLeftAlone(): void
    {
        $this->createFixtureTable();
        $connection = $this->get(ConnectionPool::class)->getConnectionForTable(self::FIXTURE_TABLE);
        $connection->insert(self::FIXTURE_TABLE, ['uid' => 1, self::FIXTURE_COLUMN => '%vault(published_api_key)%']);
        $connection->insert(self::FIXTURE_TABLE, ['uid' => 2, self::FIXTURE_COLUMN => 'reference-neighbour-plaintext']);

        foreach ([[], ['--force' => true]] as $options) {
            $tester = new CommandTester($this->get(VaultMigrateFieldCommand::class));
            $tester->setInputs(['yes']);
            $tester->execute(['table' => self::FIXTURE_TABLE, 'field' => self::FIXTURE_COLUMN] + $options);

            self::assertSame('%vault(published_api_key)%', $connection->select([self::FIXTURE_COLUMN], self::FIXTURE_TABLE, ['uid' => 1])->fetchOne());
        }

        $migrated = $connection->select([self::FIXTURE_COLUMN], self::FIXTURE_TABLE, ['uid' => 2])->fetchOne();
        self::assertIsString($migrated);
        $vaultService = $this->get(VaultServiceInterface::class);
        self::assertSame('reference-neighbour-plaintext', $vaultService->retrieve($migrated));
        foreach ($vaultService->list() as $secret) {
            $vaultService->delete($secret->identifier, self::CLEANUP_REASON);
        }
    }

    /**
     * The identifiers of the secrets the migration linked to the fixture
     * table, by the uid of their record.
     *
     * @return array<int, string>
     */
    private function migratedSecretsByUid(): array
    {
        $byUid = [];
        foreach ($this->get(VaultServiceInterface::class)->list() as $secret) {
            $reference = SecretRecordLink::referenceFrom($secret->metadata);
            if ($reference instanceof OrphanReference && $reference->table === self::FIXTURE_TABLE) {
                $byUid[$reference->uid] = $secret->identifier;
            }
        }

        ksort($byUid);

        return $byUid;
    }

    /**
     * A table with the soft delete and enable columns of a TCA table, so the
     * default query restrictions apply to it.
     */
    private function createFixtureTable(): void
    {
        $schemaManager = $this->get(ConnectionPool::class)
            ->getConnectionForTable(self::FIXTURE_TABLE)
            ->createSchemaManager();

        // Explicit uids, no auto-increment: setPrimaryKey() is deprecated
        // and its replacement needs doctrine/dbal 4.3.
        $table = new Table(self::FIXTURE_TABLE);
        $table->addColumn('uid', Types::INTEGER, ['unsigned' => true]);
        $table->addColumn('deleted', Types::SMALLINT, ['default' => 0]);
        $table->addColumn('legacy_id', Types::STRING, ['length' => 32, 'default' => '']);
        $table->addColumn('hidden', Types::SMALLINT, ['default' => 0]);
        $table->addColumn('starttime', Types::INTEGER, ['default' => 0]);
        $table->addColumn('endtime', Types::INTEGER, ['default' => 0]);
        $table->addColumn(self::FIXTURE_COLUMN, Types::TEXT, ['notnull' => false]);
        $table->addColumn(self::SHORT_COLUMN, Types::STRING, ['length' => 20, 'notnull' => false]);
        $table->addUniqueIndex(['uid']);

        $schemaManager->createTable($table);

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
}
