<?php

/*
 * Copyright (c) 2025-2026 Netresearch DTT GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Task;

use Netresearch\NrVault\Audit\AuditLogServiceInterface;
use Netresearch\NrVault\Hook\DataHandlerHook;
use Netresearch\NrVault\Tests\Functional\AbstractVaultFunctionalTestCase;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Information\Typo3Version;
use TYPO3\CMS\Core\Localization\LanguageServiceFactory;
use TYPO3\CMS\Core\Utility\GeneralUtility;

/**
 * A delete in a workspace of a record that exists only there discards the
 * record, and its secret goes with it. The vault's delete check runs before
 * core discards the record, as for a live delete: a refused secret delete
 * keeps both the record and the secret (#590). The same holds for a modified
 * version that TYPO3 13.4 discards, while TYPO3 14 turns it into a delete
 * placeholder that keeps its secret.
 */
#[CoversClass(DataHandlerHook::class)]
final class WorkspaceDeleteRefusalTest extends AbstractVaultFunctionalTestCase
{
    private const TABLE = 'tx_nrvaulttest_versioned';

    private const WORKSPACE = 1;

    private const WORKSPACE_TITLE = 'Workspace record';

    /** @var list<string> */
    protected array $testExtensionsToLoad = [
        'netresearch/nr-vault',
        __DIR__ . '/../Fixtures/Extensions/nr_vault_test',
    ];

    /** @var list<string> */
    protected array $coreExtensionsToLoad = ['backend', 'frontend', 'scheduler', 'workspaces'];

    protected ?string $backendUserFixture = __DIR__ . '/../Hook/Fixtures/be_users.csv';

    /** @var array<string, mixed> */
    protected array $extensionConfiguration = [
        'securityProfile'      => 'hardened',
        'masterKeyProvider'    => 'file',
        'disableAdminOverride' => 1,
        'auditHmacEpoch'       => 1,
    ];

    protected function setUp(): void
    {
        parent::setUp();

        $this->importCSVDataSet(__DIR__ . '/../Hook/Fixtures/pages.csv');
        $this->importCSVDataSet(__DIR__ . '/Fixtures/sys_workspace.csv');
    }

    /**
     * The refused delete writes an audit entry; the HMAC chain must still
     * verify afterwards (Tests/AGENTS.md). The parent cleanup runs even when
     * it does not.
     */
    protected function tearDown(): void
    {
        try {
            self::assertTrue(
                $this->get(AuditLogServiceInterface::class)->verifyHashChain()->isValid(),
                'The audit chain must verify after the scenario',
            );
        } finally {
            parent::tearDown();
        }
    }

    #[Test]
    public function aRefusedSecretDeleteKeepsTheWorkspaceOnlyRecord(): void
    {
        $this->grantDeleteOperation();
        $identifier = $this->seedSecret(owner: 2);
        $uid        = $this->seedWorkspaceOnlyRecord($identifier);

        $this->deleteInWorkspace($uid);

        self::assertSame(1, $this->getConnectionPool()->getConnectionForTable(self::TABLE)->count('*', self::TABLE, ['uid' => $uid]), 'The record must be kept');
        self::assertSame(
            0,
            $this->getConnectionPool()->getConnectionForTable('tx_nrvault_secret')->count('*', 'tx_nrvault_secret', ['identifier' => $identifier, 'deleted' => 1]),
            'The secret must be kept',
        );
        self::assertSame(
            1,
            $this->getConnectionPool()->getConnectionForTable('tx_nrvault_audit_log')->count('*', 'tx_nrvault_audit_log', ['secret_identifier' => $identifier, 'action' => 'access_denied', 'success' => 0]),
            'The vault refused the delete',
        );
    }

    /**
     * A modified version that holds a secret of its own, deleted by its own
     * uid. Either way the version row and its secret stay: TYPO3 14.3.11 and
     * later turn it into a delete placeholder; 13.4 and 14.3 before 14.3.11
     * discard it, and the refused secret delete cancels the discard.
     */
    #[Test]
    public function aDeletedModifiedVersionKeepsASecretTheUserMayNotDelete(): void
    {
        $this->grantDeleteOperation();
        $identifier = $this->seedSecret(owner: 2);
        $connection = $this->getConnectionPool()->getConnectionForTable(self::TABLE);
        $connection->insert(self::TABLE, ['pid' => 1, 'title' => 'Live record', 'api_key' => '']);

        $liveUid = (int) $connection->lastInsertId();
        $connection->insert(self::TABLE, [
            'pid'         => 1,
            'title'       => self::WORKSPACE_TITLE,
            'api_key'     => $identifier,
            't3ver_wsid'  => self::WORKSPACE,
            't3ver_oid'   => $liveUid,
            't3ver_state' => 0,
        ]);
        $versionUid = (int) $connection->lastInsertId();

        $this->deleteInWorkspace($versionUid);

        self::assertSame(1, $connection->count('*', self::TABLE, ['uid' => $versionUid]), 'The version row must be kept');
        self::assertSame(
            0,
            $this->getConnectionPool()->getConnectionForTable('tx_nrvault_secret')->count('*', 'tx_nrvault_secret', ['identifier' => $identifier, 'deleted' => 1]),
            'The secret must be kept',
        );
        if (version_compare((new Typo3Version())->getVersion(), '14.3.11', '>=')) {
            self::assertSame(2, (int) $connection->select(['t3ver_state'], self::TABLE, ['uid' => $versionUid])->fetchOne(), 'TYPO3 14.3.11 and later make the version a delete placeholder');
        }
    }

    /**
     * A delete of the live record whose version is already a delete
     * placeholder discards that placeholder. A secret only the placeholder
     * holds, which the user may not delete, cancels the command before core
     * discards anything, and the live record keeps its own secret.
     */
    #[Test]
    public function aDiscardedDeletePlaceholderKeepsASecretTheUserMayNotDelete(): void
    {
        $this->grantDeleteOperation();
        $liveId     = $this->seedSecret(owner: 1);
        $versionId  = $this->seedSecret(owner: 2);
        $connection = $this->getConnectionPool()->getConnectionForTable(self::TABLE);
        $connection->insert(self::TABLE, ['pid' => 1, 'title' => 'Live record', 'api_key' => $liveId]);

        $liveUid = (int) $connection->lastInsertId();
        $connection->insert(self::TABLE, [
            'pid'         => 1,
            'title'       => self::WORKSPACE_TITLE,
            'api_key'     => $versionId,
            't3ver_wsid'  => self::WORKSPACE,
            't3ver_oid'   => $liveUid,
            't3ver_state' => 2,
        ]);
        $versionUid = (int) $connection->lastInsertId();

        $this->deleteInWorkspace($liveUid);

        $secrets = $this->getConnectionPool()->getConnectionForTable('tx_nrvault_secret');
        self::assertSame(1, $connection->count('*', self::TABLE, ['uid' => $versionUid]), 'The placeholder must be kept');
        self::assertSame(0, $secrets->count('*', 'tx_nrvault_secret', ['identifier' => $versionId, 'deleted' => 1]), 'The secret of the placeholder must be kept');
        self::assertSame(0, $secrets->count('*', 'tx_nrvault_secret', ['identifier' => $liveId, 'deleted' => 1]), 'The live secret must be kept');
    }

    private function deleteInWorkspace(int $uid): void
    {
        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $GLOBALS['LANG'] = $this->get(LanguageServiceFactory::class)->createFromUserPreferences(null);
        $dataHandler     = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start([], [self::TABLE => [$uid => ['delete' => 1]]]);
        $dataHandler->process_cmdmap();
        $GLOBALS['BE_USER']->setWorkspace(0);
    }

    /**
     * A record created in the workspace: a row that exists only there
     * (`t3ver_state` 1, no live counterpart).
     */
    private function seedWorkspaceOnlyRecord(string $identifier): int
    {
        $connection = $this->getConnectionPool()->getConnectionForTable(self::TABLE);
        $connection->insert(self::TABLE, [
            'pid'         => 1,
            'title'       => self::WORKSPACE_TITLE,
            'api_key'     => $identifier,
            't3ver_wsid'  => self::WORKSPACE,
            't3ver_oid'   => 0,
            't3ver_state' => 1,
        ]);

        return (int) $connection->lastInsertId();
    }

    /**
     * A secret row owned by another user, which the hardened profile does
     * not let this user delete.
     */
    private function seedSecret(int $owner): string
    {
        $identifier = $this->generateUuidV7();
        $this->getConnectionPool()->getConnectionForTable('tx_nrvault_secret')->insert('tx_nrvault_secret', [
            'pid'        => 0,
            'identifier' => $identifier,
            'owner_uid'  => $owner,
            'deleted'    => 0,
        ]);

        return $identifier;
    }

    /**
     * The delete operation itself is granted, so the refusal comes from the
     * secret's ownership, not from a missing permission.
     */
    private function grantDeleteOperation(): void
    {
        $pool = $this->getConnectionPool();
        $pool->getConnectionForTable('be_groups')->insert('be_groups', [
            'uid'            => 21,
            'pid'            => 0,
            'title'          => 'Synthetic vault deleters',
            'custom_options' => 'tx_nrvault:secret.delete',
        ]);
        $pool->getConnectionForTable('be_users')->update('be_users', ['usergroup' => '21'], ['uid' => 1]);
        $this->setUpBackendUser(1);
    }
}
