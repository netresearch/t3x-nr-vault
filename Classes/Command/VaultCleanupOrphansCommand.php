<?php

/*
 * Copyright (c) 2025-2026 Netresearch DTT GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Command;

use Netresearch\NrVault\Domain\Dto\OrphanReference;
use Netresearch\NrVault\Domain\Dto\SecretRecordLink;
use Netresearch\NrVault\Exception\VaultException;
use Netresearch\NrVault\Service\OrphanReferenceCheckerInterface;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Logger\ConsoleLogger;
use Symfony\Component\Console\Output\BufferedOutput;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Style\SymfonyStyle;

use function array_slice;
use function count;
use function is_string;
use function sprintf;

/**
 * CLI command to clean up orphaned vault secrets from TCA fields.
 *
 * When records with vault-backed fields are deleted, the corresponding
 * vault secrets may become orphaned. This command identifies and removes
 * such orphaned secrets.
 *
 * Usage:
 *   vendor/bin/typo3 vault:cleanup-orphans --dry-run
 *   vendor/bin/typo3 vault:cleanup-orphans --retention-days=30
 *   vendor/bin/typo3 vault:cleanup-orphans
 *   vendor/bin/typo3 vault:cleanup-orphans --force   (unattended, e.g. cron)
 */
#[AsCommand(
    name: 'vault:cleanup-orphans',
    description: 'Clean up orphaned vault secrets from deleted TCA records',
)]
final class VaultCleanupOrphansCommand extends Command
{
    public function __construct(
        private readonly VaultServiceInterface $vaultService,
        private readonly OrphanReferenceCheckerInterface $orphanReferenceChecker,
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this
            ->addOption(
                'dry-run',
                null,
                InputOption::VALUE_NONE,
                'Show what would be deleted without making changes',
            )
            ->addOption(
                'retention-days',
                'r',
                InputOption::VALUE_REQUIRED,
                'Only delete orphans older than this many days',
                0,
            )
            ->addOption(
                'table',
                't',
                InputOption::VALUE_REQUIRED,
                'Only check secrets for this specific table',
            )
            ->addOption(
                'batch-size',
                'b',
                InputOption::VALUE_REQUIRED,
                'Number of secrets to check per batch',
                100,
            )
            ->addOption(
                'force',
                'f',
                InputOption::VALUE_NONE,
                'Delete without the confirmation prompt (for unattended runs)',
            );
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $io      = new SymfonyStyle($input, $output);
        $options = $this->parseOptions($input);

        $io->title('Vault Orphan Cleanup');
        $io->text([
            sprintf('Mode: <info>%s</info>', $options['dryRun'] ? 'Dry Run' : 'Live'),
            sprintf('Retention: <info>%d days</info>', $options['retentionDays']),
            $options['tableFilter'] !== null ? sprintf('Table filter: <info>%s</info>', $options['tableFilter']) : '',
        ]);

        $secrets = $this->getTcaSecrets($options['tableFilter']);
        if ($secrets === []) {
            $io->success('No TCA-sourced secrets found');

            return Command::SUCCESS;
        }

        $io->text(sprintf('Found <info>%d</info> TCA-sourced secrets to check', count($secrets)));

        $orphans     = $this->findOrphans($io, $secrets, $options['retentionDays'], $options['batchSize']);
        $orphanCount = count($orphans);
        if ($orphanCount === 0) {
            $io->success('No orphaned secrets found');

            return Command::SUCCESS;
        }

        $io->text(sprintf('Found <comment>%d</comment> orphaned secrets', $orphanCount));

        if ($options['dryRun']) {
            $io->section('Orphaned secrets that would be deleted:');
            $this->showOrphanTable($io, $orphans);

            return Command::SUCCESS;
        }

        if (!$options['force'] && (!$input->isInteractive() || !$io->confirm(sprintf('Delete %d orphaned secrets?', $orphanCount), false))) {
            // Without a terminal (-n), or when the input ends before the
            // answer, the question gets its default "no"; Symfony marks the
            // input non-interactive then. That is no cancellation.
            if (!$input->isInteractive()) {
                $io->error(sprintf(
                    'Deleted nothing: %d orphaned secrets need a confirmation, and this run cannot ask for one. Pass --force to delete them unattended.',
                    $orphanCount,
                ));

                return Command::FAILURE;
            }

            $io->warning('Cleanup cancelled');

            return Command::SUCCESS;
        }

        return $this->deleteOrphans($io, $orphans);
    }

    /**
     * Parse CLI options into a typed shape so the main flow stays readable.
     *
     * @return array{dryRun: bool, force: bool, retentionDays: int, tableFilter: ?string, batchSize: int}
     */
    private function parseOptions(InputInterface $input): array
    {
        $retentionDaysOption = $input->getOption('retention-days');
        $tableFilterOption   = $input->getOption('table');
        $batchSizeOption     = $input->getOption('batch-size');

        return [
            'dryRun'        => (bool) $input->getOption('dry-run'),
            'force'         => (bool) $input->getOption('force'),
            'retentionDays' => is_numeric($retentionDaysOption) ? (int) $retentionDaysOption : 0,
            'tableFilter'   => is_string($tableFilterOption) ? $tableFilterOption : null,
            'batchSize'     => is_numeric($batchSizeOption) && (int) $batchSizeOption > 0 ? (int) $batchSizeOption : 100,
        ];
    }

    /**
     * Iterate TCA-sourced secrets and classify each as orphaned when the
     * backing record no longer exists AND the secret is older than the
     * configured retention cutoff.
     *
     * @param array<int, array{identifier: string, metadata: array<string, mixed>, created_at: int}> $secrets
     *
     * @return list<array{identifier: string, table: string, field: string, uid: int, created_at: int}>
     */
    private function findOrphans(SymfonyStyle $io, array $secrets, int $retentionDays, int $batchSize): array
    {
        $io->section('Checking for orphaned secrets...');
        $progressBar = $io->createProgressBar(count($secrets));
        $progressBar->start();

        $orphans            = [];
        $retentionCutoff    = $retentionDays > 0 ? time() - ($retentionDays * 86400) : PHP_INT_MAX;
        $effectiveBatchSize = max(1, $batchSize);
        // Warnings about kept secrets are printed after the progress bar,
        // not into it.
        $warnings = new BufferedOutput($io->getVerbosity(), $io->isDecorated());
        $logger   = new ConsoleLogger($warnings);

        foreach (array_chunk($secrets, $effectiveBatchSize) as $batch) {
            foreach ($batch as $secret) {
                $orphan = $this->classifyOrphan($logger, $secret, $retentionCutoff);
                if ($orphan !== null) {
                    $orphans[] = $orphan;
                }

                $progressBar->advance();
            }
        }

        $progressBar->finish();
        $io->newLine(2);
        $io->write($warnings->fetch());

        return $orphans;
    }

    /**
     * Classify a single secret. Returns the orphan payload if retention has
     * elapsed and the linked record is gone (see OrphanReferenceChecker),
     * otherwise null.
     *
     * @param array{identifier: string, metadata: array<string, mixed>, created_at: int} $secret
     *
     * @return array{identifier: string, table: string, field: string, uid: int, created_at: int}|null
     */
    private function classifyOrphan(ConsoleLogger $logger, array $secret, int $retentionCutoff): ?array
    {
        $identifier   = $secret['identifier'];
        $createdAtRaw = $secret['created_at'] ?? 0;
        $createdAt    = is_numeric($createdAtRaw) ? (int) $createdAtRaw : 0;

        $reference = SecretRecordLink::referenceFrom($secret['metadata']);
        if (!$reference instanceof OrphanReference) {
            return null;
        }

        if ($createdAt >= $retentionCutoff || !$this->orphanReferenceChecker->isOrphaned($reference, $identifier, $logger)) {
            return null;
        }

        return [
            'identifier' => $identifier,
            'table'      => $reference->table,
            'field'      => $reference->field,
            'uid'        => $reference->uid,
            'created_at' => $createdAt,
        ];
    }

    /**
     * Delete the confirmed orphan list, printing a summary table. Returns
     * FAILURE if any deletion threw; the rest still proceed (best-effort
     * cleanup — vault state is consistent either way).
     *
     * @param list<array{identifier: string, table: string, field: string, uid: int, created_at: int}> $orphans
     */
    private function deleteOrphans(SymfonyStyle $io, array $orphans): int
    {
        $io->section('Deleting orphaned secrets...');
        $deleted = 0;
        $failed  = 0;
        $errors  = [];

        foreach ($orphans as $orphan) {
            try {
                $this->vaultService->delete($orphan['identifier'], 'Orphan cleanup');
                ++$deleted;
            } catch (VaultException $e) {
                ++$failed;
                $errors[] = sprintf('%s: %s', $orphan['identifier'], $e->getMessage());
            }
        }

        $io->section('Cleanup Summary');
        $io->definitionList(
            ['Orphans found' => count($orphans)],
            ['Successfully deleted' => $deleted],
            ['Failed' => $failed],
        );

        if ($errors !== []) {
            $io->section('Errors');
            foreach (array_slice($errors, 0, 10) as $error) {
                $io->text('<error>✗</error> ' . $error);
            }
        }

        if ($failed > 0) {
            $io->warning(sprintf('Cleanup completed with %d errors', $failed));

            return Command::FAILURE;
        }

        $io->success(sprintf('Successfully deleted %d orphaned secrets', $deleted));

        return Command::SUCCESS;
    }

    /**
     * Get all secrets that carry a record link (see SecretRecordLink).
     *
     * @return array<int, array{identifier: string, metadata: array<string, mixed>, created_at: int}>
     */
    private function getTcaSecrets(?string $tableFilter): array
    {
        $allSecrets = $this->vaultService->list();
        $tcaSecrets = [];

        foreach ($allSecrets as $secret) {
            $metadata  = $secret->metadata;
            $reference = SecretRecordLink::referenceFrom($metadata);
            if (!$reference instanceof OrphanReference) {
                continue;
            }

            // Apply table filter if specified
            if ($tableFilter !== null && $reference->table !== $tableFilter) {
                continue;
            }

            $tcaSecrets[] = [
                'identifier' => $secret->identifier,
                'metadata'   => $metadata,
                'created_at' => $secret->createdAt,
            ];
        }

        return $tcaSecrets;
    }

    /**
     * @param array<int, array{identifier: string, table: string, field: string, uid: int, created_at: int}> $orphans
     */
    private function showOrphanTable(SymfonyStyle $io, array $orphans): void
    {
        $rows = [];
        foreach (array_slice($orphans, 0, 20) as $orphan) {
            $rows[] = [
                $orphan['identifier'],
                $orphan['table'],
                $orphan['field'],
                $orphan['uid'],
                $orphan['created_at'] > 0 ? date('Y-m-d H:i', $orphan['created_at']) : 'Unknown',
            ];
        }

        $io->table(
            ['Identifier', 'Table', 'Field', 'UID', 'Created'],
            $rows,
        );

        if (count($orphans) > 20) {
            $io->text(sprintf('... and %d more orphans', count($orphans) - 20));
        }
    }
}
