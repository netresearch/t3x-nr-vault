<?php

/*
 * Copyright (c) 2025-2026 Netresearch DTT GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Task;

use Netresearch\NrVault\Audit\AuditLogServiceInterface;
use Netresearch\NrVault\Hook\DataHandlerHook;
use Netresearch\NrVault\Hook\PendingSecretPersister;
use Netresearch\NrVault\Tests\Functional\AbstractVaultFunctionalTestCase;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use TYPO3\CMS\Core\Database\Connection;
use TYPO3\TestingFramework\Core\Functional\Framework\DataHandling\ActionService;

/**
 * The publish invariant: publishing deletes or rewrites a live secret only
 * when the version holds a value the user entered in the workspace. A
 * workspace write whose store fails enters nothing, so the version must go
 * back to the identifier it held, and publishing it must leave the live
 * secret as it was.
 */
#[CoversClass(DataHandlerHook::class)]
#[CoversClass(PendingSecretPersister::class)]
final class WorkspaceWriteFailureTest extends AbstractVaultFunctionalTestCase
{
    private const TABLE = 'tx_nrvaulttest_versioned';

    private const WORKSPACE = 1;

    /** @var list<string> */
    protected array $testExtensionsToLoad = [
        'netresearch/nr-vault',
        __DIR__ . '/../Fixtures/Extensions/nr_vault_test',
    ];

    /** @var list<string> */
    protected array $coreExtensionsToLoad = ['backend', 'frontend', 'scheduler', 'workspaces'];

    protected ?string $backendUserFixture = __DIR__ . '/../Hook/Fixtures/be_users.csv';

    /**
     * The hardened profile without `secret.create`: every new secret is
     * refused, which is the failing store.
     *
     * @var array<string, mixed>
     */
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

        $pool = $this->getConnectionPool();
        $pool->getConnectionForTable('be_groups')->insert('be_groups', [
            'uid'            => 21,
            'pid'            => 0,
            'title'          => 'Synthetic vault editors without create',
            'custom_options' => 'tx_nrvault:secret.use,tx_nrvault:secret.rotate,tx_nrvault:secret.delete',
        ]);
        $pool->getConnectionForTable('be_users')->update('be_users', ['usergroup' => '21'], ['uid' => 1]);
        $this->setUpBackendUser(1);
    }

    /**
     * The refused store writes an audit entry; the HMAC chain must still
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

    /**
     * Clear and retype: the form sends a new value with the live identifier
     * and no checksum, which is a new secret. Its store fails.
     */
    #[Test]
    public function aFailedRetypeLeavesTheLiveSecretToThePublish(): void
    {
        $actionService = new ActionService();
        $connection    = $this->getConnectionPool()->getConnectionForTable(self::TABLE);
        $liveId        = $this->seedSecretOwnedBy(1);
        $connection->insert(self::TABLE, ['pid' => 1, 'title' => 'Live record', 'api_key' => $liveId]);

        $liveUid = (int) $connection->lastInsertId();

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['title' => 'Workspace record']);
        $versionUid = $this->versionUidOf($liveUid);
        $actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => [
            'value'             => 'retyped-' . bin2hex(random_bytes(8)),
            '_vault_identifier' => $liveId,
            '_vault_checksum'   => '',
        ]]);

        $actionService->publishRecord(self::TABLE, $liveUid, false);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertSame($liveId, $this->fieldOf($liveUid), 'The live record keeps its identifier');
        self::assertSame(
            0,
            $this->getConnectionPool()->getConnectionForTable('tx_nrvault_secret')->count('*', 'tx_nrvault_secret', ['identifier' => $liveId, 'deleted' => 1]),
            'The live secret is not deleted',
        );
    }

    private function versionUidOf(int $liveUid): int
    {
        $queryBuilder = $this->getConnectionPool()->getQueryBuilderForTable(self::TABLE);
        $queryBuilder->getRestrictions()->removeAll();

        $uid = $queryBuilder
            ->select('uid')
            ->from(self::TABLE)
            ->where(
                $queryBuilder->expr()->eq('t3ver_oid', $queryBuilder->createNamedParameter($liveUid, Connection::PARAM_INT)),
                $queryBuilder->expr()->eq('t3ver_wsid', $queryBuilder->createNamedParameter(self::WORKSPACE, Connection::PARAM_INT)),
            )
            ->executeQuery()
            ->fetchOne();
        self::assertNotFalse($uid, 'The workspace edit must have created a version');

        return (int) $uid;
    }

    private function fieldOf(int $uid): string
    {
        $value = $this->getConnectionPool()->getConnectionForTable(self::TABLE)->select(['api_key'], self::TABLE, ['uid' => $uid])->fetchOne();
        self::assertIsString($value);

        return $value;
    }

    private function seedSecretOwnedBy(int $owner): string
    {
        $identifier = $this->generateUuidV7();
        $this->getConnectionPool()->getConnectionForTable('tx_nrvault_secret')->insert('tx_nrvault_secret', [
            'pid'        => 0,
            'identifier' => $identifier,
            'owner_uid'  => $owner,
            'version'    => 1,
            'deleted'    => 0,
        ]);

        return $identifier;
    }
}
