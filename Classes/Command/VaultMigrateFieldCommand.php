<?php

/*
 * Copyright (c) 2025-2026 Netresearch DTT GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Command;

use Doctrine\DBAL\Exception as DbalException;
use Netresearch\NrVault\Domain\Dto\SecretRecordLink;
use Netresearch\NrVault\Exception\AccessDeniedException;
use Netresearch\NrVault\Exception\SecretNotFoundException;
use Netresearch\NrVault\Exception\VaultException;
use Netresearch\NrVault\Hook\RecordLinkFactoryInterface;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Utility\IdentifierValidator;
use SensitiveParameter;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Helper\ProgressBar;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Style\SymfonyStyle;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\Database\Query\Restriction\EndTimeRestriction;
use TYPO3\CMS\Core\Database\Query\Restriction\HiddenRestriction;
use TYPO3\CMS\Core\Database\Query\Restriction\StartTimeRestriction;

use function array_slice;
use function assert;
use function count;
use function is_int;
use function is_string;
use function sprintf;
use function strlen;

/**
 * CLI command to migrate existing plaintext fields to vault storage.
 *
 * This command helps extensions transition from storing sensitive data
 * in plaintext database columns to using vault-backed TCA fields.
 *
 * Usage:
 *   vendor/bin/typo3 vault:migrate-field tx_myext_settings api_key
 *   vendor/bin/typo3 vault:migrate-field tx_myext_settings api_key --dry-run
 *   vendor/bin/typo3 vault:migrate-field tx_myext_settings api_key --batch-size=100
 */
#[AsCommand(
    name: 'vault:migrate-field',
    description: 'Migrate existing plaintext database field values to vault storage',
)]
final class VaultMigrateFieldCommand extends Command
{
    public function __construct(
        private readonly VaultServiceInterface $vaultService,
        private readonly ConnectionPool $connectionPool,
        private readonly RecordLinkFactoryInterface $recordLinkFactory,
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this
            ->addArgument(
                'table',
                InputArgument::REQUIRED,
                'Database table name (e.g., tx_myext_settings)',
            )
            ->addArgument(
                'field',
                InputArgument::REQUIRED,
                'Field name containing plaintext values to migrate',
            )
            ->addOption(
                'dry-run',
                null,
                InputOption::VALUE_NONE,
                'Show what would be migrated without making changes',
            )
            ->addOption(
                'batch-size',
                'b',
                InputOption::VALUE_REQUIRED,
                'Number of records to process per batch',
                100,
            )
            ->addOption(
                'where',
                'w',
                InputOption::VALUE_REQUIRED,
                'Additional WHERE clause to filter records (e.g., "pid=1")',
            )
            ->addOption(
                'force',
                'f',
                InputOption::VALUE_NONE,
                'Also migrate values that look like vault identifiers but name no secret',
            )
            ->addOption(
                'clear-source',
                null,
                InputOption::VALUE_NONE,
                'Deprecated, has no effect: the field holds the vault identifier after the migration',
            )
            ->addOption(
                'uid-field',
                null,
                InputOption::VALUE_REQUIRED,
                'Name of the UID field',
                'uid',
            );
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $io = new SymfonyStyle($input, $output);

        $table    = $input->getArgument('table');
        $field    = $input->getArgument('field');
        $uidField = $input->getOption('uid-field');

        assert(is_string($table));
        assert(is_string($field));
        assert(is_string($uidField));

        if (trim($uidField) === '') {
            $io->error('--uid-field must be a non-empty column name.');

            return Command::FAILURE;
        }

        $dryRun      = (bool) $input->getOption('dry-run');
        $batchSize   = $input->getOption('batch-size');
        $whereClause = $input->getOption('where');
        $force       = (bool) $input->getOption('force');

        assert(is_int($batchSize) && $batchSize >= 1);
        assert($whereClause === null || is_string($whereClause));

        $io->title('Vault Field Migration');
        $io->text([
            sprintf('Table: <info>%s</info>', $table),
            sprintf('Field: <info>%s</info>', $field),
            sprintf('Mode: <info>%s</info>', $dryRun ? 'Dry Run' : 'Live'),
        ]);

        if ((bool) $input->getOption('clear-source')) {
            $io->warning('--clear-source is deprecated and has no effect: the field holds the vault identifier after the migration.');
        }

        // Validate table exists
        if (!$this->tableExists($table)) {
            $io->error(sprintf('Table "%s" does not exist', $table));

            return Command::FAILURE;
        }

        // Validate field exists
        if (!$this->fieldExists($table, $field)) {
            $io->error(sprintf('Field "%s" does not exist in table "%s"', $field, $table));

            return Command::FAILURE;
        }

        // Get records to migrate
        $records      = $this->getRecordsToMigrate($table, $field, $uidField, $whereClause, $force);
        $totalRecords = count($records);

        if ($totalRecords === 0) {
            $io->success('No records found to migrate');

            return Command::SUCCESS;
        }

        $io->text(sprintf('Found <info>%d</info> records to migrate', $totalRecords));

        if ($dryRun) {
            $io->section('Records that would be migrated:');
            $this->showDryRunResults($io, $records, $field, $uidField);

            return Command::SUCCESS;
        }

        // Confirm migration
        if (!$io->confirm('Proceed with migration?', false)) {
            $io->warning('Migration cancelled');

            return Command::SUCCESS;
        }

        // Process in batches
        $io->section('Migrating records...');
        $progressBar = $io->createProgressBar($totalRecords);
        $progressBar->start();

        ['migrated' => $migrated, 'failed' => $failed, 'errors' => $errors, 'unwritten' => $unwritten] = $this->migrateRecords(
            $records,
            $batchSize,
            $table,
            $field,
            $uidField,
            $force,
            $progressBar,
        );

        $progressBar->finish();
        $io->newLine(2);
        $notWritten = count($unwritten);

        // Summary
        $io->section('Migration Summary');
        $io->definitionList(
            ['Total records' => $totalRecords],
            ['Secrets stored' => $migrated],
            ['Failed' => $failed],
            ['Stored, field not updated' => $notWritten],
        );

        $this->reportErrors($io, $errors);
        $this->reportUnwritten($io, $unwritten);

        if ($failed > 0 || $notWritten > 0) {
            $io->warning(sprintf('Migration completed with %d errors', $failed + $notWritten));

            return Command::FAILURE;
        }

        $io->success('Migration completed successfully');

        // Show next steps
        $io->section('Next Steps');
        $io->listing([
            'Update TCA configuration to use renderType => "vaultSecret" for this field',
            'Test that the field displays correctly in the TYPO3 backend',
            'Update any code that reads this field to use VaultFieldResolver::resolveFields()',
        ]);

        return Command::SUCCESS;
    }

    /**
     * Processes the records in batches, storing each value in the vault and
     * writing its identifier into the field.
     *
     * @param array<int, array<string, mixed>> $records
     * @param int<1, max>                      $batchSize
     *
     * @return array{migrated: int, failed: int, errors: list<string>, unwritten: list<string>}
     */
    private function migrateRecords(
        #[SensitiveParameter]
        array $records,
        int $batchSize,
        string $table,
        string $field,
        string $uidField,
        bool $force,
        ProgressBar $progressBar,
    ): array {
        $migrated  = 0;
        $failed    = 0;
        $errors    = [];
        $unwritten = [];

        foreach (array_chunk($records, $batchSize) as $batch) {
            foreach ($batch as $record) {
                ['stored' => $stored, 'error' => $error] = $this->migrateRecord($record, $table, $field, $uidField, $force);
                if ($stored) {
                    ++$migrated;
                } else {
                    ++$failed;
                }

                if ($error !== null && $stored) {
                    $unwritten[] = $error;
                } elseif ($error !== null) {
                    $errors[] = $error;
                }

                $progressBar->advance();
            }
        }

        return ['migrated' => $migrated, 'failed' => $failed, 'errors' => $errors, 'unwritten' => $unwritten];
    }

    /**
     * Migrate one record. `stored` says whether the vault holds the value
     * now; `error` is the line to report, also for a stored value whose
     * identifier could not be written into the field.
     *
     * @param array<string, mixed> $record
     *
     * @return array{stored: bool, error: ?string}
     */
    private function migrateRecord(
        #[SensitiveParameter]
        array $record,
        string $table,
        string $field,
        string $uidField,
        bool $force,
    ): array {
        $uid   = $record[$uidField];
        $value = $record[$field];

        assert(is_int($uid) || is_string($uid));
        assert(is_string($value) || is_int($value) || $value === null);

        $uidInt   = (int) $uid;
        $valueStr = (string) $value;

        $identifier = IdentifierValidator::generateUuid();

        try {
            // --force re-migrates values that only look like identifiers.
            // One that names a secret is a working reference: storing it
            // would replace the reference with a secret holding it.
            if ($force && IdentifierValidator::looksLikeVaultIdentifier($valueStr) && $this->namesExistingSecret($valueStr)) {
                return ['stored' => false, 'error' => sprintf('UID %s: the field holds the identifier of existing secret %s, left unchanged', $uid, $valueStr)];
            }

            // The record link names the `uid` column, which orphan cleanup
            // looks the record up by; a value from another --uid-field column
            // would point it at the wrong record, so such a secret gets no
            // link. A failed live-uid lookup fails this row, not the run.
            $metadata = $uidField === 'uid'
                ? $this->recordLink($table, $field, $uidInt)
                : ['migrated_at' => time()];

            $this->vaultService->store($identifier, $valueStr, ['metadata' => $metadata]);
        } catch (VaultException|DbalException $e) {
            return ['stored' => false, 'error' => sprintf('UID %s: %s', $uid, $e->getMessage())];
        } finally {
            if (is_string($value)) {
                sodium_memzero($value);
            }
        }

        return ['stored' => true, 'error' => $this->writeIdentifierAfterStore($table, $field, $uidField, $uid, $valueStr, $identifier)];
    }

    /**
     * Does a secret, a disabled one included, hold this identifier? The
     * lookup is the one store() classifies a write by. A secret the user may
     * not read exists too.
     */
    private function namesExistingSecret(string $identifier): bool
    {
        try {
            $this->vaultService->getMetadata($identifier);

            return true;
        } catch (SecretNotFoundException) {
            return false;
        } catch (AccessDeniedException) {
            return true;
        }
    }

    /**
     * Write the identifier of a value the vault now holds into its field. A
     * failure is reported with the identifier: the secret exists, nothing
     * references it, and a re-run would store the value a second time.
     *
     * The uid stays as read: a --uid-field column may hold strings.
     */
    private function writeIdentifierAfterStore(
        string $table,
        string $field,
        string $uidField,
        int|string $uid,
        #[SensitiveParameter]
        string $value,
        string $identifier,
    ): ?string {
        try {
            $written = $this->replaceFieldValue($table, $field, $uidField, $uid, $value, $identifier);
            if ($written === 1) {
                return $this->confirmIdentifierWritten($table, $field, $uidField, $uid, $value, $identifier);
            }

            $reason = 'the record changed since it was read';
            if ($written > 1) {
                // A --uid-field column need not be unique. Every row it
                // matched held the same value; give each its value back.
                $this->replaceFieldValue($table, $field, $uidField, $uid, $identifier, $value);
                $reason = sprintf('%d rows hold this UID', $written);
            }
        } catch (DbalException $e) {
            $reason = $e->getMessage();
        }

        return sprintf('UID %s: secret %s stored, field not updated: %s', $uid, $identifier, $reason);
    }

    /**
     * Read the written field back. Without strict SQL mode, MySQL and
     * MariaDB cut a value longer than the column and still count the row as
     * written: the field would hold a broken reference and no longer the
     * plaintext. Such a field gets the value back that was read.
     *
     * A non-unique --uid-field also reads rows the write did not match. The
     * write succeeded when one of them holds the identifier; only a cut
     * identifier is written back, never the value of another row.
     */
    private function confirmIdentifierWritten(
        string $table,
        string $field,
        string $uidField,
        int|string $uid,
        #[SensitiveParameter]
        string $value,
        string $identifier,
    ): ?string {
        $report = sprintf('UID %s: secret %s stored, field not updated: ', $uid, $identifier);

        try {
            $readBack = $this->fieldValues($table, $field, $uidField, $uid);
        } catch (DbalException $e) {
            return $report . 'the field could not be read back, check whether it holds the identifier: ' . $e->getMessage();
        }

        foreach ($readBack as $read) {
            if (is_string($read) && hash_equals($identifier, $read)) {
                return null;
            }
        }

        $cut = array_values(array_filter(
            $readBack,
            static fn (mixed $read): bool => is_string($read) && $read !== '' && str_starts_with($identifier, $read),
        ));

        $restored = 0;
        $failure  = 'the written row is not the only one that holds a part of the identifier';
        if (count($cut) === 1) {
            try {
                $restored = $this->replaceFieldValue($table, $field, $uidField, $uid, $cut[0], $value);
                $failure  = 'the field changed in between';
            } catch (DbalException $e) {
                $failure = $e->getMessage();
            }
        }

        $reason = 'the column did not keep the full identifier';
        if ($restored !== 1) {
            $reason .= sprintf('; restoring the value failed (%s), the secret holds it', $failure);
        }

        return $report . $reason;
    }

    /**
     * The field values of every row with this uid, hidden and
     * time-scheduled rows included, like the write reaches them.
     *
     * @return list<mixed>
     */
    private function fieldValues(string $table, string $field, string $uidField, int|string $uid): array
    {
        $queryBuilder = $this->connectionPool->getQueryBuilderForTable($table);
        $queryBuilder->getRestrictions()->removeAll();

        return $queryBuilder
            ->select($field)
            ->from($table)
            ->where($queryBuilder->expr()->eq($uidField, $queryBuilder->createNamedParameter($uid)))
            ->executeQuery()
            ->fetchFirstColumn();
    }

    /**
     * @param list<string> $errors
     */
    private function reportErrors(SymfonyStyle $io, array $errors): void
    {
        if ($errors === []) {
            return;
        }

        $io->section('Errors');
        foreach (array_slice($errors, 0, 10) as $error) {
            $io->text('<error>✗</error> ' . $error);
        }

        if (count($errors) > 10) {
            $io->text(sprintf('... and %d more errors', count($errors) - 10));
        }
    }

    /**
     * Every stored value whose identifier could not be written into its
     * field, without a limit: the operator needs each identifier to write
     * it by hand.
     *
     * @param list<string> $unwritten
     */
    private function reportUnwritten(SymfonyStyle $io, array $unwritten): void
    {
        if ($unwritten === []) {
            return;
        }

        $io->section('Stored, field not updated');
        foreach ($unwritten as $line) {
            $io->text('<comment>!</comment> ' . $line);
        }
    }

    private function tableExists(string $table): bool
    {
        $connection = $this->connectionPool->getConnectionByName(ConnectionPool::DEFAULT_CONNECTION_NAME);

        return $connection->createSchemaManager()->tablesExist([$table]);
    }

    private function fieldExists(string $table, string $field): bool
    {
        $connection = $this->connectionPool->getConnectionByName(ConnectionPool::DEFAULT_CONNECTION_NAME);
        $columns    = $connection->createSchemaManager()->listTableColumns($table);

        return isset($columns[$field]) || isset($columns[strtolower($field)]);
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    private function getRecordsToMigrate(
        string $table,
        string $field,
        string $uidField,
        ?string $whereClause,
        bool $force,
    ): array {
        // Hidden and time-scheduled records hold plaintext too (#595); only
        // soft-deleted ones stay out, through TCA and the check below.
        $queryBuilder = $this->connectionPool->getQueryBuilderForTable($table);
        $restrictions = $queryBuilder->getRestrictions();
        $restrictions->removeByType(HiddenRestriction::class);
        $restrictions->removeByType(StartTimeRestriction::class);
        $restrictions->removeByType(EndTimeRestriction::class);
        $queryBuilder
            ->select($uidField, $field)
            ->from($table)
            ->where(
                $queryBuilder->expr()->neq($field, $queryBuilder->createNamedParameter('')),
                $queryBuilder->expr()->isNotNull($field),
            );

        // A %vault(...)% reference is expanded where it is published; it is
        // no plaintext, and writing an identifier over it would break it.
        // Never migrated, also not with --force.
        $queryBuilder->andWhere(
            $queryBuilder->expr()->notLike(
                $field,
                $queryBuilder->createNamedParameter('\\%vault(%)\\%'),
            ),
        );

        // Skip records that already have vault identifiers (UUIDs) (unless forced)
        if (!$force) {
            // UUID v7 pattern: 8-4-4-4-12 hex chars with version 7 and correct variant
            $queryBuilder->andWhere(
                $queryBuilder->expr()->notLike(
                    $field,
                    $queryBuilder->createNamedParameter('________-____-7___-____-____________'),
                ),
            );
        }

        // Apply additional where clause
        if ($whereClause !== null && $whereClause !== '') {
            $queryBuilder->andWhere($whereClause);
        }

        // Check for deleted field
        if ($this->fieldExists($table, 'deleted')) {
            $queryBuilder->andWhere(
                $queryBuilder->expr()->eq('deleted', 0),
            );
        }

        return $queryBuilder->executeQuery()->fetchAllAssociative();
    }

    /**
     * @param array<int, array<string, mixed>> $records
     */
    private function showDryRunResults(
        SymfonyStyle $io,
        #[SensitiveParameter]
        array $records,
        string $field,
        string $uidField,
    ): void {
        $rows = [];
        foreach (array_slice($records, 0, 20) as $record) {
            $uid   = $record[$uidField];
            $value = $record[$field];

            $rows[] = [
                $uid,
                $this->truncateValue($value, 30),
                '(new UUID will be generated)',
            ];
        }

        $io->table(
            ['UID', 'Current Value', 'Vault Identifier'],
            $rows,
        );

        if (count($records) > 20) {
            $io->text(sprintf('... and %d more records', count($records) - 20));
        }
    }

    private function truncateValue(#[SensitiveParameter] mixed $value, int $maxLength): string
    {
        if (!is_string($value)) {
            return '(non-string)';
        }

        if (strlen($value) <= $maxLength) {
            return str_repeat('*', strlen($value));
        }

        return str_repeat('*', $maxLength - 3) . '...';
    }

    /**
     * The record link of a migrated value. A workspace version is linked
     * through its live uid, like the vault field hooks link it.
     *
     * @return array<string, mixed>
     */
    private function recordLink(string $table, string $field, int $uid): array
    {
        return $this->recordLinkFactory->forField(
            SecretRecordLink::SOURCE_MIGRATION,
            $table,
            $field,
            $uid,
            ['migrated_at' => time()],
        );
    }

    /**
     * Replace the field's value, but only while the field still holds the
     * expected one: an edit made in between is kept. Returns the number of
     * rows written.
     */
    private function replaceFieldValue(
        string $table,
        string $field,
        string $uidField,
        int|string $uid,
        #[SensitiveParameter]
        string $expected,
        #[SensitiveParameter]
        string $replacement,
    ): int {
        $queryBuilder = $this->connectionPool->getQueryBuilderForTable($table);

        return $queryBuilder
            ->update($table)
            ->set($field, $replacement)
            ->where(
                $queryBuilder->expr()->eq($uidField, $queryBuilder->createNamedParameter($uid)),
                $queryBuilder->expr()->eq($field, $queryBuilder->createNamedParameter($expected)),
            )
            ->executeStatement();
    }
}
