<?php

/*
 * Copyright (c) 2025-2026 Netresearch DTT GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Task;

use Netresearch\NrVault\Audit\AuditLogServiceInterface;
use Netresearch\NrVault\Crypto\EncryptionServiceInterface;
use Netresearch\NrVault\Hook\DataHandlerHook;
use Netresearch\NrVault\Hook\PendingSecretExtractor;
use Netresearch\NrVault\Hook\PendingSecretPersister;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Tests\Functional\AbstractVaultFunctionalTestCase;
use Netresearch\NrVault\Utility\TranslationSharedSecretResolver;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use ReflectionProperty;
use TYPO3\CMS\Core\Database\Connection;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Information\Typo3Version;
use TYPO3\CMS\Core\Utility\GeneralUtility;
use TYPO3\TestingFramework\Core\Functional\Framework\DataHandling\ActionService;

/**
 * Writing a vault field in a workspace.
 *
 * The first save of a live record in a workspace reaches the hook under the
 * live uid, while core writes the version it creates under the version uid
 * (#582). A version core creates copies the live row, so it holds the live
 * record's identifier until its vault field is written; that write must give
 * the version a secret of its own instead of rotating the live one (#589).
 * Publishing then hands the version's secret to the live record and deletes
 * the secret the live record held before, unless a row still holds it.
 */
#[CoversClass(DataHandlerHook::class)]
#[CoversClass(PendingSecretExtractor::class)]
#[CoversClass(PendingSecretPersister::class)]
#[CoversClass(TranslationSharedSecretResolver::class)]
final class WorkspaceVersionVaultSecretTest extends AbstractVaultFunctionalTestCase
{
    private const TABLE = 'tx_nrvaulttest_versioned';

    /** Workspace-aware and translated, with an `l10n_mode = exclude` vault field. */
    private const TRANSLATED_TABLE = 'tx_nrvaulttest_versionedl10n';

    private const WORKSPACE = 1;

    private const LIVE_KEEPS_SECRET = 'The live record keeps its secret';

    private const VERSION_SECRET_STORED = 'The secret of the version must be stored';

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
        $this->writeSiteConfiguration();
    }

    /**
     * Every scenario writes audit entries (store, rotate, delete); the HMAC
     * chain must still verify afterwards (Tests/AGENTS.md). The parent cleanup
     * runs even when it does not.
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
     * #582: the save that creates the version submits the live uid.
     */
    #[Test]
    public function theFirstSaveInAWorkspaceStoresTheSecretOfTheVersion(): void
    {
        $actionService = new ActionService();
        $plaintext     = 'first-save-' . bin2hex(random_bytes(8));
        $liveUid       = $this->createLiveRecord($actionService, []);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['api_key' => $plaintext]);
        $versionUid = $this->versionUidOf($liveUid);

        $identifier = $this->fieldOf($versionUid);
        self::assertNotSame('', $identifier, 'The version must reference a secret');
        self::assertSame($plaintext, $this->get(VaultServiceInterface::class)->retrieve($identifier), self::VERSION_SECRET_STORED);
        self::assertSame('', $this->fieldOf($liveUid), 'The live record must stay without a secret');
    }

    /**
     * #582 and #589 together: the save that creates the version submits the
     * live uid and the live record's identifier with its checksum, the shape
     * the vault form element sends for a changed secret.
     */
    #[Test]
    public function theFirstSaveInAWorkspaceKeepsTheLiveSecret(): void
    {
        $actionService = new ActionService();
        $vaultService  = $this->get(VaultServiceInterface::class);
        $liveValue     = 'live-' . bin2hex(random_bytes(8));
        $versionValue  = 'version-' . bin2hex(random_bytes(8));
        $liveUid       = $this->createLiveRecord($actionService, ['api_key' => $liveValue]);
        $liveId        = $this->fieldOf($liveUid);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['api_key' => $this->changedValue($versionValue, $liveId, $liveValue)]);
        $versionUid = $this->versionUidOf($liveUid);

        $versionId = $this->fieldOf($versionUid);
        self::assertSame($liveValue, $vaultService->retrieve($liveId), 'The live record keeps its secret until publish');
        self::assertNotSame($liveId, $versionId, 'The version must get a secret of its own');
        self::assertSame($versionValue, $vaultService->retrieve($versionId), self::VERSION_SECRET_STORED);
    }

    /**
     * #589: a version created by editing another field shares the live
     * identifier; writing its vault field must not rotate the live secret.
     */
    #[Test]
    public function editingTheVersionKeepsTheLiveSecret(): void
    {
        $actionService                   = new ActionService();
        $vaultService                    = $this->get(VaultServiceInterface::class);
        $liveValue                       = 'live-' . bin2hex(random_bytes(8));
        $versionValue                    = 'version-' . bin2hex(random_bytes(8));
        [$liveUid, $versionUid, $liveId] = $this->createSharingVersion($actionService, $liveValue);

        $actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => $this->changedValue($versionValue, $liveId, $liveValue)]);

        $versionId = $this->fieldOf($versionUid);
        self::assertSame($liveValue, $vaultService->retrieve($liveId), 'The live record keeps its secret until publish');
        self::assertSame($liveId, $this->fieldOf($liveUid), 'The live record keeps its identifier');
        self::assertNotSame($liveId, $versionId, 'The version must get a secret of its own');
        self::assertSame($versionValue, $vaultService->retrieve($versionId), self::VERSION_SECRET_STORED);
    }

    /**
     * A version that already holds a secret of its own rotates that secret.
     */
    #[Test]
    public function editingTheVersionAgainRotatesItsOwnSecret(): void
    {
        $actionService           = new ActionService();
        $vaultService            = $this->get(VaultServiceInterface::class);
        $liveValue               = 'live-' . bin2hex(random_bytes(8));
        $firstValue              = 'first-' . bin2hex(random_bytes(8));
        $secondValue             = 'second-' . bin2hex(random_bytes(8));
        [, $versionUid, $liveId] = $this->createSharingVersion($actionService, $liveValue);

        $actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => $this->changedValue($firstValue, $liveId, $liveValue)]);
        $versionId = $this->fieldOf($versionUid);
        $actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => $this->changedValue($secondValue, $versionId, $firstValue)]);

        self::assertSame($versionId, $this->fieldOf($versionUid), 'The version keeps its own identifier');
        self::assertSame($secondValue, $vaultService->retrieve($versionId), 'The secret of the version is rotated');
        self::assertSame($liveValue, $vaultService->retrieve($liveId), self::LIVE_KEEPS_SECRET);
    }

    /**
     * Clearing the vault field of a version that shares the live identifier
     * empties the version's field and leaves the live secret alone.
     */
    #[Test]
    public function clearingTheVersionKeepsTheLiveSecret(): void
    {
        $actionService                   = new ActionService();
        $vaultService                    = $this->get(VaultServiceInterface::class);
        $liveValue                       = 'live-' . bin2hex(random_bytes(8));
        [$liveUid, $versionUid, $liveId] = $this->createSharingVersion($actionService, $liveValue);

        $actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => [
            'value'             => '',
            '_vault_identifier' => $liveId,
            '_vault_checksum'   => '',
        ]]);

        self::assertSame('', $this->fieldOf($versionUid), 'The version no longer references a secret');
        self::assertSame($liveId, $this->fieldOf($liveUid), 'The live record keeps its identifier');
        self::assertSame($liveValue, $vaultService->retrieve($liveId), self::LIVE_KEEPS_SECRET);
    }

    /**
     * Publishing rotates the live secret in place with the version's value:
     * the live record keeps its identifier, and the version's draft secret
     * is deleted, so no secret is left behind without a row.
     */
    #[Test]
    public function publishingRotatesTheLiveSecretInPlace(): void
    {
        $actionService                   = new ActionService();
        $vaultService                    = $this->get(VaultServiceInterface::class);
        $liveValue                       = 'live-' . bin2hex(random_bytes(8));
        $versionValue                    = 'version-' . bin2hex(random_bytes(8));
        [$liveUid, $versionUid, $liveId] = $this->createSharingVersion($actionService, $liveValue);
        $actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => $this->changedValue($versionValue, $liveId, $liveValue)]);
        $draftId = $this->fieldOf($versionUid);

        $actionService->publishRecord(self::TABLE, $liveUid);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertSame($liveId, $this->fieldOf($liveUid), 'The live record keeps its identifier');
        self::assertSame($versionValue, $vaultService->retrieve($liveId), 'The live secret holds the published value');
        self::assertFalse($vaultService->exists($draftId), 'The draft secret of the version is deleted');
    }

    /**
     * The published secret is the live secret, rotated: its owner, groups,
     * expiry and description stay. A new secret would carry the default
     * policy of the editor who wrote the version.
     */
    #[Test]
    public function publishingKeepsThePolicyOfTheLiveSecret(): void
    {
        $actionService                   = new ActionService();
        $vaultService                    = $this->get(VaultServiceInterface::class);
        $liveValue                       = 'live-' . bin2hex(random_bytes(8));
        [$liveUid, $versionUid, $liveId] = $this->createSharingVersion($actionService, $liveValue);
        $GLOBALS['BE_USER']->setWorkspace(0);
        $vaultService->store($liveId, $liveValue, ['groups' => [5], 'description' => 'restricted', 'expiresAt' => time() + 86400]);
        $before = $vaultService->getMetadata($liveId);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => $this->changedValue('version-' . bin2hex(random_bytes(8)), $liveId, $liveValue)]);
        $actionService->publishRecord(self::TABLE, $liveUid);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertSame($liveId, $this->fieldOf($liveUid));
        $after = $vaultService->getMetadata($liveId);
        self::assertSame([5], $after->groups, 'The groups stay');
        self::assertSame($before->expiresAt, $after->expiresAt, 'The expiry stays');
        self::assertSame('restricted', $after->description, 'The description stays');
        self::assertSame($before->ownerUid, $after->ownerUid, 'The owner stays');
    }

    /**
     * A field cleared in the workspace is published as cleared: the live
     * record loses the identifier, and the secret no row holds any more is
     * deleted.
     */
    #[Test]
    public function publishingAClearedFieldClearsTheLiveRecord(): void
    {
        $actionService                   = new ActionService();
        $vaultService                    = $this->get(VaultServiceInterface::class);
        [$liveUid, $versionUid, $liveId] = $this->createSharingVersion($actionService, 'live-' . bin2hex(random_bytes(8)));
        $actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => ['value' => '', '_vault_identifier' => $liveId, '_vault_checksum' => '']]);

        $actionService->publishRecord(self::TABLE, $liveUid);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertSame('', $this->fieldOf($liveUid), 'The live record is published as cleared');
        self::assertFalse($vaultService->exists($liveId), 'The secret no row holds any more is deleted');
    }

    /**
     * A secret entered on a version of a live record without one becomes the
     * live record's secret on publish; there is no live secret to rotate.
     */
    #[Test]
    public function publishingANewSecretGivesItToTheLiveRecord(): void
    {
        $actionService = new ActionService();
        $plaintext     = 'new-' . bin2hex(random_bytes(8));
        $liveUid       = $this->createLiveRecord($actionService, []);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['api_key' => $plaintext]);
        $versionId = $this->fieldOf($this->versionUidOf($liveUid));
        $actionService->publishRecord(self::TABLE, $liveUid);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertSame($versionId, $this->fieldOf($liveUid), 'The live record holds the secret entered on the version');
        self::assertSame($plaintext, $this->get(VaultServiceInterface::class)->retrieve($versionId));
    }

    /**
     * A second browser tab still shows the live identifier after the version
     * got a secret of its own. Its save rotates the version's own secret
     * instead of creating another one and leaving the first behind.
     */
    #[Test]
    public function aStaleFormRotatesTheVersionsOwnSecret(): void
    {
        $actionService                   = new ActionService();
        $vaultService                    = $this->get(VaultServiceInterface::class);
        $liveValue                       = 'live-' . bin2hex(random_bytes(8));
        $staleValue                      = 'stale-' . bin2hex(random_bytes(8));
        [$liveUid, $versionUid, $liveId] = $this->createSharingVersion($actionService, $liveValue);
        $actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => $this->changedValue('first-' . bin2hex(random_bytes(8)), $liveId, $liveValue)]);
        $draftId = $this->fieldOf($versionUid);

        $actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => $this->changedValue($staleValue, $liveId, $liveValue)]);

        self::assertSame($draftId, $this->fieldOf($versionUid), 'The version keeps its own secret');
        self::assertSame($staleValue, $vaultService->retrieve($draftId), 'The own secret is rotated');
        self::assertSame($liveValue, $vaultService->retrieve($liveId), self::LIVE_KEEPS_SECRET);
        self::assertSame($liveId, $this->fieldOf($liveUid));
    }

    /**
     * Publishing a version that still shares the live identifier changes
     * nothing about the secret.
     */
    #[Test]
    public function publishingASharingVersionKeepsTheSecret(): void
    {
        $actionService        = new ActionService();
        $vaultService         = $this->get(VaultServiceInterface::class);
        $liveValue            = 'live-' . bin2hex(random_bytes(8));
        [$liveUid, , $liveId] = $this->createSharingVersion($actionService, $liveValue);

        $actionService->publishRecord(self::TABLE, $liveUid);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertSame($liveId, $this->fieldOf($liveUid));
        self::assertSame($liveValue, $vaultService->retrieve($liveId), self::LIVE_KEEPS_SECRET);
    }

    /**
     * Discarding a version that got its own secret deletes that secret and
     * keeps the live one.
     */
    #[Test]
    public function discardingTheVersionKeepsTheLiveSecret(): void
    {
        $actionService                   = new ActionService();
        $vaultService                    = $this->get(VaultServiceInterface::class);
        $liveValue                       = 'live-' . bin2hex(random_bytes(8));
        [$liveUid, $versionUid, $liveId] = $this->createSharingVersion($actionService, $liveValue);
        $actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => $this->changedValue('version-' . bin2hex(random_bytes(8)), $liveId, $liveValue)]);
        $versionId = $this->fieldOf($versionUid);

        $actionService->clearWorkspaceRecord(self::TABLE, $liveUid);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertFalse($vaultService->exists($versionId), 'The secret of the discarded version is deleted');
        self::assertSame($liveValue, $vaultService->retrieve($liveId), self::LIVE_KEEPS_SECRET);
    }

    /**
     * A translation shares the default record's secret for an
     * `l10n_mode = exclude` field. When the default record's version gets a
     * secret of its own, the translation's version must share that one, not
     * keep the live identifier: after publishing, both records would hold
     * different credentials.
     */
    #[Test]
    public function aTranslationSharesTheSecretOfTheDefaultRecordsVersion(): void
    {
        $actionService = new ActionService();
        $vaultService  = $this->get(VaultServiceInterface::class);
        $liveValue     = 'live-' . bin2hex(random_bytes(8));
        $versionValue  = 'version-' . bin2hex(random_bytes(8));

        $created     = $actionService->createNewRecord(self::TRANSLATED_TABLE, 1, ['title' => 'Default record', 'api_token' => $liveValue]);
        $createdUids = $created[self::TRANSLATED_TABLE] ?? null;
        self::assertIsArray($createdUids);
        $defaultUid = $createdUids[0] ?? null;
        self::assertIsInt($defaultUid);
        $liveId = $this->tokenOf($defaultUid);

        $localized     = $actionService->localizeRecord(self::TRANSLATED_TABLE, $defaultUid, 1);
        $localizedUids = $localized[self::TRANSLATED_TABLE] ?? null;
        self::assertIsArray($localizedUids);
        $translationUid = $localizedUids[$defaultUid] ?? null;
        self::assertIsInt($translationUid);
        self::assertSame($liveId, $this->tokenOf($translationUid), 'The translation shares the live identifier');

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TRANSLATED_TABLE, $defaultUid, ['api_token' => $this->changedValue($versionValue, $liveId, $liveValue)]);

        $defaultVersionId = $this->tokenOf($this->versionUidOf($defaultUid, self::TRANSLATED_TABLE));
        self::assertNotSame($liveId, $defaultVersionId, "The default record's version must get a secret of its own");
        self::assertSame($versionValue, $vaultService->retrieve($defaultVersionId));
        self::assertSame($defaultVersionId, $this->tokenOf($this->versionUidOf($translationUid, self::TRANSLATED_TABLE)), "The translation's version shares the secret of the default record's version");
        self::assertSame($liveValue, $vaultService->retrieve($liveId), self::LIVE_KEEPS_SECRET);

        $actionService->publishRecords([self::TRANSLATED_TABLE => [$defaultUid, $translationUid]]);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertSame($liveId, $this->tokenOf($defaultUid), 'The default record keeps its identifier');
        self::assertSame($liveId, $this->tokenOf($translationUid), 'The translation keeps sharing it');
        self::assertSame($versionValue, $vaultService->retrieve($liveId), 'The shared secret holds the published value');
        self::assertFalse($vaultService->exists($defaultVersionId), 'The draft secret is deleted');
    }

    /**
     * Publishing only the default record rotates the identifier its live
     * translation shares, so both live records hold the published value; the
     * translation's version follows the live identifier again.
     */
    #[Test]
    public function publishingOnlyTheDefaultRecordKeepsTheTranslationInStep(): void
    {
        $actionService = new ActionService();
        $vaultService  = $this->get(VaultServiceInterface::class);
        $liveValue     = 'live-' . bin2hex(random_bytes(8));
        $versionValue  = 'version-' . bin2hex(random_bytes(8));

        $created     = $actionService->createNewRecord(self::TRANSLATED_TABLE, 1, ['title' => 'Default record', 'api_token' => $liveValue]);
        $createdUids = $created[self::TRANSLATED_TABLE] ?? null;
        self::assertIsArray($createdUids);
        $defaultUid = $createdUids[0] ?? null;
        self::assertIsInt($defaultUid);
        $liveId        = $this->tokenOf($defaultUid);
        $localized     = $actionService->localizeRecord(self::TRANSLATED_TABLE, $defaultUid, 1);
        $localizedUids = $localized[self::TRANSLATED_TABLE] ?? null;
        self::assertIsArray($localizedUids);
        $translationUid = $localizedUids[$defaultUid] ?? null;
        self::assertIsInt($translationUid);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TRANSLATED_TABLE, $defaultUid, ['api_token' => $this->changedValue($versionValue, $liveId, $liveValue)]);
        $translationVersionUid = $this->versionUidOf($translationUid, self::TRANSLATED_TABLE);
        $actionService->publishRecord(self::TRANSLATED_TABLE, $defaultUid);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertSame($liveId, $this->tokenOf($translationUid), 'The live translation keeps the shared identifier');
        self::assertSame($versionValue, $vaultService->retrieve($liveId), 'Both live records read the published value');
        self::assertSame($liveId, $this->tokenOf($translationVersionUid), "The translation's version follows the live identifier again");
    }

    /**
     * A translation follows its default record for a shared field. Publishing
     * only the translation publishes none of the default record's change: both
     * live records keep the live secret and its value, and the default
     * record's version keeps its draft.
     */
    #[Test]
    public function publishingOnlyTheTranslationLeavesTheSharedSecretToTheDefaultRecord(): void
    {
        $actionService = new ActionService();
        $vaultService  = $this->get(VaultServiceInterface::class);
        $liveValue     = 'live-' . bin2hex(random_bytes(8));
        $versionValue  = 'version-' . bin2hex(random_bytes(8));

        $created     = $actionService->createNewRecord(self::TRANSLATED_TABLE, 1, ['title' => 'Default record', 'api_token' => $liveValue]);
        $createdUids = $created[self::TRANSLATED_TABLE] ?? null;
        self::assertIsArray($createdUids);
        $defaultUid = $createdUids[0] ?? null;
        self::assertIsInt($defaultUid);
        $liveId        = $this->tokenOf($defaultUid);
        $localized     = $actionService->localizeRecord(self::TRANSLATED_TABLE, $defaultUid, 1);
        $localizedUids = $localized[self::TRANSLATED_TABLE] ?? null;
        self::assertIsArray($localizedUids);
        $translationUid = $localizedUids[$defaultUid] ?? null;
        self::assertIsInt($translationUid);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TRANSLATED_TABLE, $defaultUid, ['api_token' => $this->changedValue($versionValue, $liveId, $liveValue)]);
        $defaultVersionUid = $this->versionUidOf($defaultUid, self::TRANSLATED_TABLE);
        $draftId           = $this->tokenOf($defaultVersionUid);
        $actionService->publishRecord(self::TRANSLATED_TABLE, $translationUid);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertSame($liveId, $this->tokenOf($translationUid), 'The live translation keeps the shared identifier');
        self::assertSame($liveValue, $vaultService->retrieve($liveId), 'The live secret is not rotated');
        self::assertSame($draftId, $this->tokenOf($defaultVersionUid), "The default record's version keeps its draft");
        self::assertSame($versionValue, $vaultService->retrieve($draftId), 'The draft stays');
    }

    /**
     * A DataHandler with `bypassWorkspaceRestrictions` writes the live row
     * even for a user in a workspace, so a changed secret is rotated in place
     * as in the live workspace.
     */
    #[Test]
    public function aWriteThatBypassesTheWorkspaceRotatesTheLiveSecret(): void
    {
        if ((new Typo3Version())->getMajorVersion() >= 14) {
            self::markTestSkipped('TYPO3 14 removed DataHandler::$bypassWorkspaceRestrictions');
        }

        $actionService = new ActionService();
        $liveValue     = 'live-' . bin2hex(random_bytes(8));
        $newValue      = 'new-' . bin2hex(random_bytes(8));
        $liveUid       = $this->createLiveRecord($actionService, ['api_key' => $liveValue]);
        $liveId        = $this->fieldOf($liveUid);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        // Only TYPO3 13.4 declares the property (the test is skipped on 14).
        $bypass      = 'bypassWorkspaceRestrictions';
        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        (new ReflectionProperty($dataHandler, $bypass))->setValue($dataHandler, true);
        $dataHandler->start([self::TABLE => [$liveUid => ['api_key' => $this->changedValue($newValue, $liveId, $liveValue)]]], []);
        $dataHandler->process_datamap();
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertSame($liveId, $this->fieldOf($liveUid), 'The live record keeps its identifier');
        self::assertSame($newValue, $this->get(VaultServiceInterface::class)->retrieve($liveId), 'The live secret is rotated');
    }

    /**
     * The publish invariant for a live write on TYPO3 13.4: with
     * `bypassWorkspaceRestrictions` core writes the live translation, which
     * must take the live default record's identifier, never the draft of
     * the default record's workspace version.
     */
    #[Test]
    public function aLiveTranslationWriteThatBypassesTheWorkspaceKeepsTheLiveIdentifier(): void
    {
        if ((new Typo3Version())->getMajorVersion() >= 14) {
            self::markTestSkipped('TYPO3 14 removed DataHandler::$bypassWorkspaceRestrictions');
        }

        $actionService = new ActionService();
        $liveValue     = 'live-' . bin2hex(random_bytes(8));
        $created       = $actionService->createNewRecord(self::TRANSLATED_TABLE, 1, ['title' => 'Default record', 'api_token' => $liveValue]);
        $createdUids   = $created[self::TRANSLATED_TABLE] ?? null;
        self::assertIsArray($createdUids);
        $defaultUid = $createdUids[0] ?? null;
        self::assertIsInt($defaultUid);
        $liveId        = $this->tokenOf($defaultUid);
        $localized     = $actionService->localizeRecord(self::TRANSLATED_TABLE, $defaultUid, 1);
        $localizedUids = $localized[self::TRANSLATED_TABLE] ?? null;
        self::assertIsArray($localizedUids);
        $translationUid = $localizedUids[$defaultUid] ?? null;
        self::assertIsInt($translationUid);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TRANSLATED_TABLE, $defaultUid, ['api_token' => $this->changedValue('version-' . bin2hex(random_bytes(8)), $liveId, $liveValue)]);

        $bypass      = 'bypassWorkspaceRestrictions';
        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        (new ReflectionProperty($dataHandler, $bypass))->setValue($dataHandler, true);
        $dataHandler->start([self::TRANSLATED_TABLE => [$translationUid => ['title' => 'Live translation', 'api_token' => 'ignored']]], []);
        $dataHandler->process_datamap();
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertSame($liveId, $this->tokenOf($translationUid), 'The live translation keeps the live identifier');
    }

    /**
     * The translation's version follows the default record's version, so it
     * is no other holder of the version's own secret: a second edit rotates
     * that secret instead of giving the version yet another one and leaving
     * the first behind with no row holding it.
     */
    #[Test]
    public function editingATranslatedVersionAgainRotatesItsOwnSecret(): void
    {
        $actionService = new ActionService();
        $vaultService  = $this->get(VaultServiceInterface::class);
        $liveValue     = 'live-' . bin2hex(random_bytes(8));
        $firstValue    = 'first-' . bin2hex(random_bytes(8));
        $secondValue   = 'second-' . bin2hex(random_bytes(8));

        $created     = $actionService->createNewRecord(self::TRANSLATED_TABLE, 1, ['title' => 'Default record', 'api_token' => $liveValue]);
        $createdUids = $created[self::TRANSLATED_TABLE] ?? null;
        self::assertIsArray($createdUids);
        $defaultUid = $createdUids[0] ?? null;
        self::assertIsInt($defaultUid);
        $liveId = $this->tokenOf($defaultUid);
        $actionService->localizeRecord(self::TRANSLATED_TABLE, $defaultUid, 1);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TRANSLATED_TABLE, $defaultUid, ['api_token' => $this->changedValue($firstValue, $liveId, $liveValue)]);
        $defaultVersionUid = $this->versionUidOf($defaultUid, self::TRANSLATED_TABLE);
        $versionId         = $this->tokenOf($defaultVersionUid);
        $actionService->modifyRecord(self::TRANSLATED_TABLE, $defaultVersionUid, ['api_token' => $this->changedValue($secondValue, $versionId, $firstValue)]);

        self::assertSame($versionId, $this->tokenOf($defaultVersionUid), 'The version keeps its own identifier');
        self::assertSame($secondValue, $vaultService->retrieve($versionId), 'The secret of the version is rotated');
        self::assertSame($liveValue, $vaultService->retrieve($liveId), self::LIVE_KEEPS_SECRET);
    }

    /**
     * @param array<string, mixed> $values
     */
    private function createLiveRecord(ActionService $actionService, array $values): int
    {
        $created     = $actionService->createNewRecord(self::TABLE, 1, ['title' => 'Live record'] + $values);
        $createdUids = $created[self::TABLE] ?? null;
        self::assertIsArray($createdUids);
        $liveUid = $createdUids[0] ?? null;
        self::assertIsInt($liveUid);

        return $liveUid;
    }

    /**
     * A live record with a secret, and a workspace version created by editing
     * its title, so the version holds the live identifier. Leaves the backend
     * user in the workspace.
     *
     * @return array{int, int, string} live uid, version uid, live identifier
     */
    private function createSharingVersion(ActionService $actionService, string $liveValue): array
    {
        $liveUid = $this->createLiveRecord($actionService, ['api_key' => $liveValue]);
        $liveId  = $this->fieldOf($liveUid);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['title' => 'Workspace record']);
        $versionUid = $this->versionUidOf($liveUid);
        self::assertSame($liveId, $this->fieldOf($versionUid), 'The version shares the live identifier');

        return [$liveUid, $versionUid, $liveId];
    }

    /**
     * The value the vault form element submits when an editor replaces a
     * stored secret: the new plaintext, the stored identifier and the
     * checksum of the stored plaintext.
     *
     * @return array{value: string, _vault_identifier: string, _vault_checksum: string}
     */
    private function changedValue(string $newValue, string $identifier, string $storedValue): array
    {
        return [
            'value'             => $newValue,
            '_vault_identifier' => $identifier,
            '_vault_checksum'   => $this->get(EncryptionServiceInterface::class)->calculateChecksum($storedValue),
        ];
    }

    private function versionUidOf(int $liveUid, string $table = self::TABLE): int
    {
        $queryBuilder = $this->getConnectionPool()->getQueryBuilderForTable($table);
        $queryBuilder->getRestrictions()->removeAll();

        $uid = $queryBuilder
            ->select('uid')
            ->from($table)
            ->where(
                $queryBuilder->expr()->eq('t3ver_oid', $queryBuilder->createNamedParameter($liveUid, Connection::PARAM_INT)),
                $queryBuilder->expr()->eq('t3ver_wsid', $queryBuilder->createNamedParameter(self::WORKSPACE, Connection::PARAM_INT)),
            )
            ->executeQuery()
            ->fetchOne();
        self::assertNotFalse($uid, 'The first workspace save must have created a version');

        return (int) $uid;
    }

    private function fieldOf(int $uid): string
    {
        $queryBuilder = $this->getConnectionPool()->getQueryBuilderForTable(self::TABLE);
        $queryBuilder->getRestrictions()->removeAll();

        $value = $queryBuilder
            ->select('api_key')
            ->from(self::TABLE)
            ->where($queryBuilder->expr()->eq('uid', $queryBuilder->createNamedParameter($uid, Connection::PARAM_INT)))
            ->executeQuery()
            ->fetchOne();
        self::assertIsString($value);

        return $value;
    }

    private function tokenOf(int $uid): string
    {
        $queryBuilder = $this->getConnectionPool()->getQueryBuilderForTable(self::TRANSLATED_TABLE);
        $queryBuilder->getRestrictions()->removeAll();

        $value = $queryBuilder
            ->select('api_token')
            ->from(self::TRANSLATED_TABLE)
            ->where($queryBuilder->expr()->eq('uid', $queryBuilder->createNamedParameter($uid, Connection::PARAM_INT)))
            ->executeQuery()
            ->fetchOne();
        self::assertIsString($value);

        return $value;
    }

    /**
     * A site with a second language, which `localize` needs to resolve the
     * target language.
     */
    private function writeSiteConfiguration(): void
    {
        $path = $this->instancePath . '/typo3conf/sites/testsite';
        GeneralUtility::mkdir_deep($path);
        file_put_contents($path . '/config.yaml', <<<'YAML'
            rootPageId: 1
            base: /
            languages:
              - title: English
                enabled: true
                languageId: 0
                base: /
                locale: en_US.UTF-8
                flag: us
              - title: German
                enabled: true
                languageId: 1
                base: /de/
                locale: de_DE.UTF-8
                flag: de
            YAML);
    }
}
