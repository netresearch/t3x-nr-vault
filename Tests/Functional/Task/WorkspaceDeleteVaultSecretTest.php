<?php

/*
 * Copyright (c) 2025-2026 Netresearch DTT GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Task;

use Netresearch\NrVault\Audit\AuditLogServiceInterface;
use Netresearch\NrVault\Hook\DataHandlerHook;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Tests\Functional\AbstractVaultFunctionalTestCase;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use TYPO3\CMS\Core\Database\Connection;
use TYPO3\TestingFramework\Core\Functional\Framework\DataHandling\ActionService;

/**
 * Deleting a record in a workspace (#590).
 *
 * In a workspace core never deletes a live row of a workspace-aware table: it
 * turns the record's version into a delete placeholder, or discards a row
 * that exists only in the workspace. The live secret therefore stays until
 * the deletion is published; a secret only a discarded workspace row held is
 * deleted by the discard (#593).
 */
#[CoversClass(DataHandlerHook::class)]
final class WorkspaceDeleteVaultSecretTest extends AbstractVaultFunctionalTestCase
{
    private const TABLE = 'tx_nrvaulttest_versioned';

    private const WORKSPACE = 1;

    /** A workspace that allows live editing of tables without versioning. */
    private const LIVE_EDIT_WORKSPACE = 2;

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
        'auditHmacEpoch' => 1,
    ];

    protected function setUp(): void
    {
        parent::setUp();

        $this->importCSVDataSet(__DIR__ . '/../Hook/Fixtures/pages.csv');
        $this->importCSVDataSet(__DIR__ . '/Fixtures/sys_workspace.csv');
        $this->getConnectionPool()->getConnectionForTable('sys_workspace')->insert(
            'sys_workspace',
            ['uid' => self::LIVE_EDIT_WORKSPACE, 'pid' => 0, 'title' => 'Live edit workspace', 'live_edit' => 1],
        );
    }

    /**
     * Every scenario writes audit entries (store, delete); the HMAC chain must
     * still verify afterwards (Tests/AGENTS.md). The parent cleanup runs even
     * when it does not.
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
    public function deletingInAWorkspaceKeepsTheLiveSecret(): void
    {
        $actionService = new ActionService();
        $plaintext     = 'live-' . bin2hex(random_bytes(8));
        $liveUid       = $this->createRecord($actionService, self::TABLE, $plaintext);
        $identifier    = $this->fieldOf(self::TABLE, $liveUid);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->deleteRecord(self::TABLE, $liveUid);

        self::assertSame(2, $this->versionStateOf($liveUid), 'Core must have created a delete placeholder');
        self::assertSame($plaintext, $this->get(VaultServiceInterface::class)->retrieve($identifier), 'The live record keeps its secret until the deletion is published');
        self::assertSame(0, $this->auditEntries($identifier, 'Record deleted'));
    }

    /**
     * The record has a version that shares the live identifier; core turns
     * that version into the delete placeholder.
     */
    #[Test]
    public function deletingARecordWithAVersionInAWorkspaceKeepsTheLiveSecret(): void
    {
        $actionService = new ActionService();
        $plaintext     = 'live-' . bin2hex(random_bytes(8));
        $liveUid       = $this->createRecord($actionService, self::TABLE, $plaintext);
        $identifier    = $this->fieldOf(self::TABLE, $liveUid);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['title' => 'Workspace record']);
        $actionService->deleteRecord(self::TABLE, $liveUid);

        self::assertSame(2, $this->versionStateOf($liveUid), 'Core must have turned the version into a delete placeholder');
        self::assertSame($plaintext, $this->get(VaultServiceInterface::class)->retrieve($identifier), 'The live record keeps its secret until the deletion is published');
    }

    /**
     * The version holds a secret of its own when it is deleted: entered in
     * the workspace while the live record had none, before the live record
     * got its secret (an existing secret cannot be changed in a workspace,
     * #589). The delete placeholder keeps it; discarding the deletion
     * deletes it and keeps the live secret.
     */
    #[Test]
    public function discardingTheDeletionOfAVersionWithItsOwnSecretKeepsTheLiveSecret(): void
    {
        $actionService = new ActionService();
        $vaultService  = $this->get(VaultServiceInterface::class);
        $plaintext     = 'live-' . bin2hex(random_bytes(8));
        $liveUid       = $this->createRecord($actionService, self::TABLE, '');

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['title' => 'Workspace record', 'api_key' => 'version-' . bin2hex(random_bytes(8))]);
        $versionUid = $this->versionUidOf($liveUid);
        $versionId  = $this->fieldOf(self::TABLE, $versionUid);

        $GLOBALS['BE_USER']->setWorkspace(0);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['api_key' => $plaintext]);
        $liveId = $this->fieldOf(self::TABLE, $liveUid);
        self::assertNotSame('', $versionId, 'The version must hold a secret');
        self::assertNotSame($liveId, $versionId, 'The version must hold a secret of its own');

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->deleteRecord(self::TABLE, $liveUid);
        self::assertTrue($vaultService->exists($versionId), 'The delete placeholder keeps the secret of the version');

        $actionService->clearWorkspaceRecord(self::TABLE, $liveUid);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertFalse($vaultService->exists($versionId), 'Discarding deletes the secret only the version held');
        self::assertSame($plaintext, $vaultService->retrieve($liveId), 'The live record keeps its secret');
    }

    /**
     * A record created in the workspace exists only there; deleting it there
     * discards it, and its secret goes with it.
     */
    #[Test]
    public function deletingARecordCreatedInTheWorkspaceDeletesItsSecret(): void
    {
        $actionService = new ActionService();

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $uid        = $this->createRecord($actionService, self::TABLE, 'workspace-' . bin2hex(random_bytes(8)));
        $identifier = $this->fieldOf(self::TABLE, $uid);
        self::assertTrue($this->get(VaultServiceInterface::class)->exists($identifier));

        $actionService->deleteRecord(self::TABLE, $uid);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertFalse($this->rowExists(self::TABLE, $uid), 'Core must have discarded the workspace record');
        self::assertFalse($this->get(VaultServiceInterface::class)->exists($identifier), 'The secret of the discarded record is deleted');
    }

    /**
     * Publishing the deletion soft-deletes the live record through
     * deleteAction() without a delete command. The soft-deleted record keeps
     * its secret, as after a cascaded delete, so the recycler can restore it.
     */
    #[Test]
    public function publishingTheDeletionKeepsTheSecretOfTheSoftDeletedRecord(): void
    {
        $actionService = new ActionService();
        $plaintext     = 'live-' . bin2hex(random_bytes(8));
        $liveUid       = $this->createRecord($actionService, self::TABLE, $plaintext);
        $identifier    = $this->fieldOf(self::TABLE, $liveUid);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->deleteRecord(self::TABLE, $liveUid);
        $actionService->publishRecord(self::TABLE, $liveUid);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertSame(1, $this->deletedFlagOf($liveUid), 'Publishing must have soft-deleted the live record');
        self::assertSame($plaintext, $this->get(VaultServiceInterface::class)->retrieve($identifier), 'The soft-deleted record keeps its secret');
    }

    /**
     * A table without versioning is edited live in a workspace that allows
     * it, so deleting there deletes the record and its secret at once.
     */
    #[Test]
    public function deletingARecordOfATableWithoutVersioningInAWorkspaceDeletesItsSecret(): void
    {
        $actionService = new ActionService();
        $table         = 'tx_nrvaulttest_record';
        $uid           = $this->createRecord($actionService, $table, 'unversioned-' . bin2hex(random_bytes(8)));
        $identifier    = $this->fieldOf($table, $uid);

        $GLOBALS['BE_USER']->setWorkspace(self::LIVE_EDIT_WORKSPACE);
        $actionService->deleteRecord($table, $uid);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertFalse($this->get(VaultServiceInterface::class)->exists($identifier), 'The secret of a live-edited table is deleted with its record');
        self::assertSame(1, $this->auditEntries($identifier, 'Record deleted'));
    }

    private function createRecord(ActionService $actionService, string $table, string $plaintext): int
    {
        $created     = $actionService->createNewRecord($table, 1, ['title' => 'Record', 'api_key' => $plaintext]);
        $createdUids = $created[$table] ?? null;
        self::assertIsArray($createdUids);
        $uid = $createdUids[0] ?? null;
        self::assertIsInt($uid);

        return $uid;
    }

    private function versionUidOf(int $liveUid): int
    {
        $uid = $this->versionColumn($liveUid, 'uid');
        self::assertNotFalse($uid, 'The workspace must hold a version of the record');

        return (int) $uid;
    }

    private function versionStateOf(int $liveUid): int
    {
        $state = $this->versionColumn($liveUid, 't3ver_state');
        self::assertNotFalse($state, 'The workspace must hold a version of the record');

        return (int) $state;
    }

    private function versionColumn(int $liveUid, string $column): mixed
    {
        $queryBuilder = $this->getConnectionPool()->getQueryBuilderForTable(self::TABLE);
        $queryBuilder->getRestrictions()->removeAll();

        return $queryBuilder
            ->select($column)
            ->from(self::TABLE)
            ->where(
                $queryBuilder->expr()->eq('t3ver_oid', $queryBuilder->createNamedParameter($liveUid, Connection::PARAM_INT)),
                $queryBuilder->expr()->eq('t3ver_wsid', $queryBuilder->createNamedParameter(self::WORKSPACE, Connection::PARAM_INT)),
            )
            ->executeQuery()
            ->fetchOne();
    }

    private function deletedFlagOf(int $uid): int
    {
        $queryBuilder = $this->getConnectionPool()->getQueryBuilderForTable(self::TABLE);
        $queryBuilder->getRestrictions()->removeAll();

        return (int) $queryBuilder
            ->select('deleted')
            ->from(self::TABLE)
            ->where($queryBuilder->expr()->eq('uid', $queryBuilder->createNamedParameter($uid, Connection::PARAM_INT)))
            ->executeQuery()
            ->fetchOne();
    }

    private function fieldOf(string $table, int $uid): string
    {
        $queryBuilder = $this->getConnectionPool()->getQueryBuilderForTable($table);
        $queryBuilder->getRestrictions()->removeAll();

        $value = $queryBuilder
            ->select('api_key')
            ->from($table)
            ->where($queryBuilder->expr()->eq('uid', $queryBuilder->createNamedParameter($uid, Connection::PARAM_INT)))
            ->executeQuery()
            ->fetchOne();
        self::assertIsString($value);
        self::assertNotSame('', $value);

        return $value;
    }

    private function rowExists(string $table, int $uid): bool
    {
        $queryBuilder = $this->getConnectionPool()->getQueryBuilderForTable($table);
        $queryBuilder->getRestrictions()->removeAll();

        return (int) $queryBuilder
            ->count('uid')
            ->from($table)
            ->where($queryBuilder->expr()->eq('uid', $queryBuilder->createNamedParameter($uid, Connection::PARAM_INT)))
            ->executeQuery()
            ->fetchOne() > 0;
    }

    private function auditEntries(string $identifier, string $reason): int
    {
        return $this->getConnectionPool()
            ->getConnectionForTable('tx_nrvault_audit_log')
            ->count('*', 'tx_nrvault_audit_log', ['secret_identifier' => $identifier, 'reason' => $reason]);
    }
}
