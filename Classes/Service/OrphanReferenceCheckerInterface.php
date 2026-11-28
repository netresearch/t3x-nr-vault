<?php

/*
 * Copyright (c) 2025-2026 Netresearch DTT GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Service;

use Netresearch\NrVault\Domain\Dto\OrphanReference;
use Psr\Log\LoggerInterface;

/**
 * Decides whether a linked secret is an orphan: the one question both orphan
 * cleanups (`OrphanCleanupTask`, `vault:cleanup-orphans`) ask before they
 * delete.
 */
interface OrphanReferenceCheckerInterface
{
    /**
     * True only when the linked record (table, uid) no longer exists, deleted
     * rows included. A reference that cannot be resolved answers false and is
     * logged as a warning, to $logger when given, else to the checker's own
     * logger.
     */
    public function isOrphaned(OrphanReference $reference, string $identifier, ?LoggerInterface $logger = null): bool;
}
