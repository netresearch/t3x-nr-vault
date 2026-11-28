<?php

/*
 * Copyright (c) 2025-2026 Netresearch DTT GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Hook;

use Netresearch\NrVault\Domain\Dto\SecretRecordLink;
use TYPO3\CMS\Core\Database\Connection;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\Schema\TcaSchemaFactory;

use function is_numeric;

/**
 * Builds the `metadata` record link of a secret for the live record (see
 * RecordLinkFactoryInterface). A record created inside a workspace keeps its
 * uid on publish and is linked as is.
 */
final readonly class RecordLinkFactory implements RecordLinkFactoryInterface
{
    public function __construct(
        private ConnectionPool $connectionPool,
        private TcaSchemaFactory $tcaSchemaFactory,
    ) {}

    public function forField(string $source, string $table, string $field, int $uid, array $extra = []): array
    {
        return SecretRecordLink::forField($source, $table, $field, $this->liveUid($table, $uid), $extra);
    }

    public function forFlexField(string $source, string $table, string $flexField, int $uid, array $extra = []): array
    {
        return SecretRecordLink::forFlexField($source, $table, $flexField, $this->liveUid($table, $uid), $extra);
    }

    public function liveUid(string $table, int $uid): int
    {
        if ($uid <= 0
            || !$this->tcaSchemaFactory->has($table)
            || !$this->tcaSchemaFactory->get($table)->isWorkspaceAware()
        ) {
            return $uid;
        }

        $queryBuilder = $this->connectionPool->getQueryBuilderForTable($table);
        $queryBuilder->getRestrictions()->removeAll();

        $originalUid = $queryBuilder
            ->select('t3ver_oid')
            ->from($table)
            ->where(
                $queryBuilder->expr()->eq('uid', $queryBuilder->createNamedParameter($uid, Connection::PARAM_INT)),
            )
            ->executeQuery()
            ->fetchOne();

        return is_numeric($originalUid) && (int) $originalUid > 0 ? (int) $originalUid : $uid;
    }
}
