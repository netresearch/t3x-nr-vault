<?php

/*
 * Copyright (c) 2025-2026 Netresearch DTT GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Task;

use Netresearch\NrVault\Audit\AuditLogServiceInterface;
use Netresearch\NrVault\Hook\DataHandlerHook;
use Netresearch\NrVault\Service\VaultService;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Tests\Functional\AbstractVaultFunctionalTestCase;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use TYPO3\CMS\Core\Database\Connection;
use TYPO3\TestingFramework\Core\Functional\Framework\DataHandling\ActionService;

/**
 * Publishing a version whose vault field changed rotates the live secret in
 * place, which needs the publisher's rotate right on that secret. Without it
 * the field is not published: the live record keeps its identifier and its
 * value, the editor sees an error, and the version's draft secret is deleted
 * with the version.
 */
#[CoversClass(DataHandlerHook::class)]
#[CoversClass(VaultService::class)]
final class WorkspacePublishRefusalTest extends AbstractVaultFunctionalTestCase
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
        $this->grantVaultOperations();
    }

    /**
     * The refused rotate writes an audit entry; the HMAC chain must still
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
    public function aPublisherWithoutRotateRightsDoesNotPublishTheField(): void
    {
        $liveId  = $this->seedSecretOwnedBy(2);
        $draftId = $this->generateUuidV7();
        $this->get(VaultServiceInterface::class)->store($draftId, 'draft-' . bin2hex(random_bytes(8)));

        $connection = $this->getConnectionPool()->getConnectionForTable(self::TABLE);
        $connection->insert(self::TABLE, ['pid' => 1, 'title' => 'Live record', 'api_key' => $liveId]);

        $liveUid = (int) $connection->lastInsertId();
        $connection->insert(self::TABLE, [
            'pid'         => 1,
            'title'       => 'Workspace record',
            'api_key'     => $draftId,
            't3ver_wsid'  => self::WORKSPACE,
            't3ver_oid'   => $liveUid,
            't3ver_state' => 0,
        ]);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        (new ActionService())->publishRecord(self::TABLE, $liveUid, false);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertSame('Workspace record', $connection->select(['title'], self::TABLE, ['uid' => $liveUid])->fetchOne(), 'The other fields are published');
        self::assertSame($liveId, $connection->select(['api_key'], self::TABLE, ['uid' => $liveUid])->fetchOne(), 'The live record keeps its identifier');
        self::assertSame(1, (int) $this->getConnectionPool()->getConnectionForTable('tx_nrvault_secret')->select(['version'], 'tx_nrvault_secret', ['identifier' => $liveId])->fetchOne(), 'The live secret is not rotated');
        self::assertSame(1, $this->publishErrors(), 'The editor sees that the field was not published');
        self::assertFalse($this->get(VaultServiceInterface::class)->exists($draftId), 'The draft secret goes with the version');
    }

    private function publishErrors(): int
    {
        $queryBuilder = $this->getConnectionPool()->getQueryBuilderForTable('sys_log');

        return (int) $queryBuilder
            ->count('uid')
            ->from('sys_log')
            ->where(
                $queryBuilder->expr()->gt('error', $queryBuilder->createNamedParameter(0, Connection::PARAM_INT)),
                $queryBuilder->expr()->like('details', $queryBuilder->createNamedParameter('%was not published%')),
            )
            ->executeQuery()
            ->fetchOne();
    }

    /**
     * A secret row owned by another user, which the hardened profile does not
     * let this user rotate.
     */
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

    /**
     * The operations themselves are granted, so the refusal comes from the
     * live secret's ownership, not from a missing permission.
     */
    private function grantVaultOperations(): void
    {
        $pool = $this->getConnectionPool();
        $pool->getConnectionForTable('be_groups')->insert('be_groups', [
            'uid'            => 21,
            'pid'            => 0,
            'title'          => 'Synthetic vault editors',
            'custom_options' => 'tx_nrvault:secret.create,tx_nrvault:secret.use,tx_nrvault:secret.rotate,tx_nrvault:secret.delete',
        ]);
        $pool->getConnectionForTable('be_users')->update('be_users', ['usergroup' => '21'], ['uid' => 1]);
        $this->setUpBackendUser(1);
    }
}
