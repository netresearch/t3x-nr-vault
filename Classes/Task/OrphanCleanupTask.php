<?php

/*
 * Copyright (c) 2025-2026 Netresearch DTT GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Task;

use Netresearch\NrVault\Domain\Dto\OrphanReference;
use Netresearch\NrVault\Domain\Dto\SecretRecordLink;
use Netresearch\NrVault\Domain\Repository\SecretRepositoryInterface;
use Netresearch\NrVault\Service\OrphanReferenceCheckerInterface;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;
use Throwable;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\Log\LogManager;
use TYPO3\CMS\Core\Utility\GeneralUtility;
use TYPO3\CMS\Scheduler\Task\AbstractTask;

use function count;
use function is_string;
use function sprintf;

/**
 * Scheduler task to clean up orphaned vault secrets.
 *
 * This task runs periodically to remove vault secrets whose source
 * TCA records have been deleted. It helps maintain vault hygiene
 * and prevents accumulation of unused encrypted data.
 *
 * Configuration (via TCA fields in tx_scheduler_task):
 * - nr_vault_retention_days: Only delete orphans older than this many days (default: 7)
 * - nr_vault_table_filter: Only check secrets for a specific table (optional)
 */
final class OrphanCleanupTask extends AbstractTask
{
    /** Page size for the UID-windowed secret scan (bounds peak memory). */
    private const PAGE_SIZE = 200;

    /** Only delete orphans older than this many days. */
    protected int $retentionDays = 7;

    /** Only check secrets for this specific table (optional). */
    protected string $tableFilter = '';

    /**
     * @param ConnectionPool|null $connectionPool Unused; kept so that a task an
     *                                            earlier version serialized
     *                                            unserializes without a dynamic
     *                                            property
     */
    public function __construct(
        // @phpstan-ignore property.onlyWritten (kept for tasks serialized by an earlier version)
        private readonly ?ConnectionPool $connectionPool = null, // NOSONAR php:S1068 — kept for tasks serialized by an earlier version
        private readonly ?VaultServiceInterface $vaultService = null,
        private readonly ?LogManager $logManager = null,
        private readonly ?SecretRepositoryInterface $secretRepository = null,
        private readonly ?OrphanReferenceCheckerInterface $orphanReferenceChecker = null,
    ) {
        parent::__construct();
    }

    /**
     * Get task parameters for TCA storage.
     *
     * Maps internal properties to TCA field names.
     *
     * @return array<string, mixed>
     */
    public function getTaskParameters(): array
    {
        return [
            'nr_vault_retention_days' => $this->retentionDays,
            'nr_vault_table_filter'   => $this->tableFilter,
        ];
    }

    /**
     * Set task parameters from TCA fields.
     *
     * @param array<string, mixed> $parameters
     */
    public function setTaskParameters(array $parameters): void
    {
        $retentionDays       = $parameters['nr_vault_retention_days'] ?? 7;
        $this->retentionDays = is_numeric($retentionDays) ? (int) $retentionDays : 7;

        $tableFilter       = $parameters['nr_vault_table_filter'] ?? '';
        $this->tableFilter = is_string($tableFilter) ? trim($tableFilter) : '';
    }

    public function execute(): bool
    {
        $vaultService = $this->getVaultService();
        $repository   = $this->getSecretRepository();
        $awareLogger  = $this->getLogger();
        $logger       = $awareLogger ?? new NullLogger();
        $checker      = $this->getOrphanReferenceChecker();

        $logger->info('Starting vault orphan cleanup', [
            'retentionDays' => $this->retentionDays,
            'tableFilter'   => $this->tableFilter ?: '(all)',
        ]);

        $retentionCutoff = $this->retentionDays > 0
            ? time() - ($this->retentionDays * 86400)
            : PHP_INT_MAX;

        // Walk the vault in UID-windowed pages so peak memory is bounded by
        // the page size, not the total vault size (PERFORMANCE-8). Identify
        // and delete orphans page-by-page; deletes still route through
        // VaultService (ACL + audit preserved).
        $afterUid     = 0;
        $checked      = 0;
        $orphansFound = 0;
        $success      = true;

        do {
            $page = $repository->findPaginatedAfterUid($afterUid, self::PAGE_SIZE);
            if ($page === []) {
                break;
            }

            foreach ($page as $secret) {
                $uid = $secret->getUid();
                if ($uid !== null) {
                    $afterUid = max($afterUid, $uid);
                }

                $reference = $this->resolveOrphanReference($secret->getMetadata());
                if (!$reference instanceof OrphanReference) {
                    continue;
                }

                ++$checked;

                // Only delete if the secret is older than the retention period
                // AND the linked record is gone (see OrphanReferenceChecker).
                if ($secret->getCrdate() >= $retentionCutoff || !$checker->isOrphaned($reference, $secret->getIdentifier(), $awareLogger)) {
                    continue;
                }

                ++$orphansFound;

                if (!$this->deleteOrphan($vaultService, $logger, $secret->getIdentifier())) {
                    $success = false;
                }
            }
        } while (count($page) === self::PAGE_SIZE);

        $logger->info('Orphan check complete', [
            'secretsChecked' => $checked,
            'orphansFound'   => $orphansFound,
        ]);

        return $success;
    }

    /**
     * Return additional information for the scheduler module display.
     */
    public function getAdditionalInformation(): string
    {
        $info   = [];
        $info[] = sprintf('Retention: %d days', $this->retentionDays);

        if ($this->tableFilter !== '') {
            $info[] = sprintf('Table filter: %s', $this->tableFilter);
        }

        return implode(', ', $info);
    }

    /**
     * Resolve a deletable orphan reference from a secret's metadata, or null
     * when the secret is no cleanup candidate (see SecretRecordLink) or is
     * excluded by the configured table filter.
     *
     * @param array<string, mixed> $metadata Secret metadata
     */
    private function resolveOrphanReference(array $metadata): ?OrphanReference
    {
        $reference = SecretRecordLink::referenceFrom($metadata);
        if (!$reference instanceof OrphanReference) {
            return null;
        }

        // Apply table filter if specified
        if ($this->tableFilter !== '' && $reference->table !== $this->tableFilter) {
            return null;
        }

        return $reference;
    }

    /**
     * Delete a single orphan secret through the VaultService (ACL + audit
     * preserved). Returns false when deletion failed.
     */
    private function deleteOrphan(VaultServiceInterface $vaultService, LoggerInterface $logger, string $identifier): bool
    {
        try {
            $vaultService->delete($identifier, 'Scheduler orphan cleanup');
            $logger->info('Deleted orphan secret', ['identifier' => $identifier]);

            return true;
        } catch (Throwable $e) {
            $logger->error('Failed to delete orphan secret', [
                'identifier' => $identifier,
                'error'      => $e->getMessage(),
            ]);

            return false;
        }
    }

    private function getVaultService(): VaultServiceInterface
    {
        return $this->vaultService ?? GeneralUtility::makeInstance(VaultServiceInterface::class);
    }

    private function getSecretRepository(): SecretRepositoryInterface
    {
        return $this->secretRepository ?? GeneralUtility::makeInstance(SecretRepositoryInterface::class);
    }

    private function getOrphanReferenceChecker(): OrphanReferenceCheckerInterface
    {
        return $this->orphanReferenceChecker ?? GeneralUtility::makeInstance(OrphanReferenceCheckerInterface::class);
    }

    /**
     * The injected LogManager's logger, else the one the scheduler sets on
     * the LoggerAwareInterface task (TYPO3 13.4 in __wakeup(), 14.3 through
     * makeInstance()). Null when neither is there: the orphan check then
     * logs through its own logger instead of a NullLogger.
     */
    private function getLogger(): ?LoggerInterface
    {
        return $this->logManager?->getLogger(self::class) ?? $this->logger;
    }
}
