<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Upgrades;

use TYPO3\CMS\Core\Attribute\UpgradeWizard;
use TYPO3\CMS\Core\Upgrades\UpgradeWizardInterface;

/**
 * Offers {@see AuditHmacMigration} to the Install Tool and `upgrade:run` on
 * TYPO3 14, whose upgrade API lives in EXT:core.
 *
 * Registered by `Configuration/Services.php` only when that API exists; see
 * {@see AuditHmacMigrationWizardTrait} for why there are two shells.
 */
#[UpgradeWizard(AuditHmacMigration::IDENTIFIER)]
final class AuditHmacMigrationWizard implements UpgradeWizardInterface
{
    use AuditHmacMigrationWizardTrait;
}
