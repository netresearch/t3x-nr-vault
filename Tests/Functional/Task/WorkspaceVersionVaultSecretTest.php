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
 * An existing secret (the live record's field holds an identifier) can only
 * be changed in the live workspace: in a workspace a rotate, clear or retype
 * of it is refused with a visible error, and the record's other fields still
 * save (#589). A new secret, where the live record has none, is stored for
 * the version and goes live on publish; the first save in a workspace stores
 * it although it reaches the hook under the live uid (#582).
 *
 * The publish invariant: publishing never rotates, rewrites or deletes a
 * secret a live row holds; the vault writes at publish are handing a new
 * draft secret to a live row that had none, and deleting a draft secret no
 * row holds any more.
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

    private const LIVE_KEEPS_IDENTIFIER = 'The live record keeps its identifier';

    private const REFUSAL_SHOWN = 'The editor sees that the change was refused';

    private const WORKSPACE_TITLE = 'Workspace record';

    private const WORKSPACE_CHANGED_TITLE = 'Changed in the workspace';

    private const VERSION_KEEPS_IDENTIFIER = 'The version keeps the live identifier';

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
    public function theFirstSaveInAWorkspaceStoresANewSecretForTheVersion(): void
    {
        $actionService = new ActionService();
        $plaintext     = 'first-save-' . bin2hex(random_bytes(8));
        $liveUid       = $this->createLiveRecord($actionService, []);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['api_key' => $plaintext]);
        $versionUid = $this->versionUidOf($liveUid);

        $identifier = $this->fieldOf($versionUid);
        self::assertNotSame('', $identifier, 'The version must reference a secret');
        self::assertSame($plaintext, $this->get(VaultServiceInterface::class)->retrieve($identifier), 'The secret of the version must be stored');
        self::assertSame('', $this->fieldOf($liveUid), 'The live record stays without a secret');
    }

    /**
     * A save by the live uid while the version already exists: core writes
     * the existing version, which is not in its map of versions created in
     * this request (#582).
     */
    #[Test]
    public function aSaveByTheLiveUidStoresANewSecretForAnExistingVersion(): void
    {
        $actionService = new ActionService();
        $plaintext     = 'existing-version-' . bin2hex(random_bytes(8));
        $liveUid       = $this->createLiveRecord($actionService, []);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['title' => self::WORKSPACE_TITLE]);
        $versionUid = $this->versionUidOf($liveUid);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['api_key' => $plaintext]);

        $identifier = $this->fieldOf($versionUid);
        self::assertNotSame('', $identifier, 'The version must reference a secret');
        self::assertSame($plaintext, $this->get(VaultServiceInterface::class)->retrieve($identifier), 'The secret of the version must be stored');
    }

    /**
     * A new secret entered on a version goes live on publish.
     */
    #[Test]
    public function aNewSecretOnAVersionGoesLiveOnPublish(): void
    {
        $actionService = new ActionService();
        $plaintext     = 'new-' . bin2hex(random_bytes(8));
        $liveUid       = $this->createLiveRecord($actionService, []);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['api_key' => $plaintext]);
        $draftId = $this->fieldOf($this->versionUidOf($liveUid));
        $actionService->publishRecord(self::TABLE, $liveUid);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertSame($draftId, $this->fieldOf($liveUid), 'The live record holds the secret entered on the version');
        self::assertSame($plaintext, $this->get(VaultServiceInterface::class)->retrieve($draftId));
    }

    /**
     * A draft secret the version holds, where the live record has none, can
     * be changed again in the workspace.
     */
    #[Test]
    public function editingTheDraftAgainRotatesIt(): void
    {
        $actionService = new ActionService();
        $firstValue    = 'first-' . bin2hex(random_bytes(8));
        $secondValue   = 'second-' . bin2hex(random_bytes(8));
        $liveUid       = $this->createLiveRecord($actionService, []);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['api_key' => $firstValue]);
        $versionUid = $this->versionUidOf($liveUid);
        $draftId    = $this->fieldOf($versionUid);
        $actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => $this->changedValue($secondValue, $draftId, $firstValue)]);

        self::assertSame($draftId, $this->fieldOf($versionUid), 'The version keeps its draft identifier');
        self::assertSame($secondValue, $this->get(VaultServiceInterface::class)->retrieve($draftId), 'The draft is rotated');
        self::assertSame(0, $this->refusals(), 'A draft is no existing secret');
    }

    /**
     * #589: a change of an existing secret on the version is refused; the
     * title saved in the same write goes through.
     */
    #[Test]
    public function changingAnExistingSecretInAWorkspaceIsRefused(): void
    {
        $actionService                   = new ActionService();
        $liveValue                       = 'live-' . bin2hex(random_bytes(8));
        [$liveUid, $versionUid, $liveId] = $this->createSharingVersion($actionService, $liveValue);

        $actionService->modifyRecord(self::TABLE, $versionUid, [
            'title'   => self::WORKSPACE_CHANGED_TITLE,
            'api_key' => $this->changedValue('version-' . bin2hex(random_bytes(8)), $liveId, $liveValue),
        ]);

        self::assertSame($liveId, $this->fieldOf($versionUid), self::VERSION_KEEPS_IDENTIFIER);
        self::assertSame(self::WORKSPACE_CHANGED_TITLE, $this->titleOf($versionUid), 'The other fields still save');
        self::assertSame($liveValue, $this->get(VaultServiceInterface::class)->retrieve($liveId), self::LIVE_KEEPS_SECRET);
        self::assertSame($liveId, $this->fieldOf($liveUid), self::LIVE_KEEPS_IDENTIFIER);
        self::assertSame(1, $this->refusals(), self::REFUSAL_SHOWN);
    }

    /**
     * #582 and #589 together: the save that creates the version names the
     * live uid and changes the existing secret.
     */
    #[Test]
    public function theFirstSaveOfAnExistingSecretInAWorkspaceIsRefused(): void
    {
        $actionService = new ActionService();
        $liveValue     = 'live-' . bin2hex(random_bytes(8));
        $liveUid       = $this->createLiveRecord($actionService, ['api_key' => $liveValue]);
        $liveId        = $this->fieldOf($liveUid);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TABLE, $liveUid, [
            'title'   => self::WORKSPACE_CHANGED_TITLE,
            'api_key' => $this->changedValue('version-' . bin2hex(random_bytes(8)), $liveId, $liveValue),
        ]);
        $versionUid = $this->versionUidOf($liveUid);

        self::assertSame($liveId, $this->fieldOf($versionUid), self::VERSION_KEEPS_IDENTIFIER);
        self::assertSame($liveValue, $this->get(VaultServiceInterface::class)->retrieve($liveId), self::LIVE_KEEPS_SECRET);
        self::assertSame(1, $this->refusals(), self::REFUSAL_SHOWN);
    }

    #[Test]
    public function clearingAnExistingSecretInAWorkspaceIsRefused(): void
    {
        $actionService           = new ActionService();
        $liveValue               = 'live-' . bin2hex(random_bytes(8));
        [, $versionUid, $liveId] = $this->createSharingVersion($actionService, $liveValue);

        $actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => ['value' => '', '_vault_identifier' => $liveId, '_vault_checksum' => '']]);

        self::assertSame($liveId, $this->fieldOf($versionUid), self::VERSION_KEEPS_IDENTIFIER);
        self::assertSame($liveValue, $this->get(VaultServiceInterface::class)->retrieve($liveId), self::LIVE_KEEPS_SECRET);
        self::assertSame(1, $this->refusals(), self::REFUSAL_SHOWN);
    }

    /**
     * Clear and retype sends a new value without a checksum, which would be a
     * new secret; it still replaces the existing one and is refused.
     */
    #[Test]
    public function retypingAnExistingSecretInAWorkspaceIsRefused(): void
    {
        $actionService           = new ActionService();
        $liveValue               = 'live-' . bin2hex(random_bytes(8));
        [, $versionUid, $liveId] = $this->createSharingVersion($actionService, $liveValue);

        $actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => ['value' => 'retyped-' . bin2hex(random_bytes(8)), '_vault_identifier' => $liveId, '_vault_checksum' => '']]);

        self::assertSame($liveId, $this->fieldOf($versionUid), self::VERSION_KEEPS_IDENTIFIER);
        self::assertSame(1, $this->refusals(), self::REFUSAL_SHOWN);
    }

    /**
     * Publish invariant: after a refused change, publishing keeps the live
     * secret, its value and its policy.
     */
    #[Test]
    public function publishingKeepsTheLiveSecretAndItsPolicy(): void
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

        $after = $vaultService->getMetadata($liveId);
        self::assertSame($liveId, $this->fieldOf($liveUid), self::LIVE_KEEPS_IDENTIFIER);
        self::assertSame($liveValue, $vaultService->retrieve($liveId), self::LIVE_KEEPS_SECRET);
        self::assertSame([5], $after->groups, 'The groups stay');
        self::assertSame($before->expiresAt, $after->expiresAt, 'The expiry stays');
        self::assertSame('restricted', $after->description, 'The description stays');
        self::assertSame($before->version, $after->version, 'The live secret is not rotated');
    }

    /**
     * Publish invariant: a version created while the field was empty does not
     * clear a secret the live record got later.
     */
    #[Test]
    public function anUntouchedVersionKeepsASecretTheLiveRecordGotLater(): void
    {
        $actionService = new ActionService();
        $liveValue     = 'later-' . bin2hex(random_bytes(8));
        $liveUid       = $this->createLiveRecord($actionService, []);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['title' => self::WORKSPACE_TITLE]);
        $GLOBALS['BE_USER']->setWorkspace(0);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['api_key' => $liveValue]);
        $liveId = $this->fieldOf($liveUid);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->publishRecord(self::TABLE, $liveUid);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertSame($liveId, $this->fieldOf($liveUid), self::LIVE_KEEPS_IDENTIFIER);
        self::assertSame($liveValue, $this->get(VaultServiceInterface::class)->retrieve($liveId), self::LIVE_KEEPS_SECRET);
    }

    /**
     * Publish invariant, second half: a draft entered on a version before
     * the live record got a secret is not handed over; it is deleted once no
     * row holds it, and the live secret stays unchanged.
     */
    #[Test]
    public function aDraftTheLiveRecordDidNotTakeIsDeletedOnPublish(): void
    {
        $actionService = new ActionService();
        $vaultService  = $this->get(VaultServiceInterface::class);
        $liveValue     = 'live-' . bin2hex(random_bytes(8));
        $liveUid       = $this->createLiveRecord($actionService, []);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['api_key' => 'draft-' . bin2hex(random_bytes(8))]);
        $draftId = $this->fieldOf($this->versionUidOf($liveUid));
        $GLOBALS['BE_USER']->setWorkspace(0);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['api_key' => $liveValue]);
        $liveId = $this->fieldOf($liveUid);
        $before = $vaultService->getMetadata($liveId);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->publishRecord(self::TABLE, $liveUid);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertSame($liveId, $this->fieldOf($liveUid), self::LIVE_KEEPS_IDENTIFIER);
        self::assertSame($liveValue, $vaultService->retrieve($liveId), self::LIVE_KEEPS_SECRET);
        self::assertSame($before->version, $vaultService->getMetadata($liveId)->version, 'The live secret is not rotated');
        self::assertFalse($vaultService->exists($draftId), 'The draft no row holds any more is deleted');
    }

    /**
     * Publish invariant: a version that still holds a former live identifier
     * does not roll the live record back to it.
     */
    #[Test]
    public function aVersionWithAFormerLiveIdentifierDoesNotRollTheLiveRecordBack(): void
    {
        $actionService          = new ActionService();
        $formerValue            = 'former-' . bin2hex(random_bytes(8));
        $newValue               = 'new-' . bin2hex(random_bytes(8));
        [$liveUid, , $formerId] = $this->createSharingVersion($actionService, $formerValue);

        $GLOBALS['BE_USER']->setWorkspace(0);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['api_key' => ['value' => $newValue, '_vault_identifier' => $formerId, '_vault_checksum' => '']]);
        $liveId = $this->fieldOf($liveUid);
        self::assertNotSame($formerId, $liveId, 'A clear and retype gives the live record a new identifier');

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->publishRecord(self::TABLE, $liveUid);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertSame($liveId, $this->fieldOf($liveUid), self::LIVE_KEEPS_IDENTIFIER);
        self::assertSame($newValue, $this->get(VaultServiceInterface::class)->retrieve($liveId), self::LIVE_KEEPS_SECRET);
        self::assertFalse($this->get(VaultServiceInterface::class)->exists($formerId), 'The former secret, which no row holds after the publish, is deleted');
    }

    /**
     * Publish invariant for a shared field: a refused change and a publish
     * of only the translation leave both live records on the live secret.
     */
    #[Test]
    public function publishingOnlyTheTranslationKeepsTheSharedLiveSecret(): void
    {
        $actionService                 = new ActionService();
        $liveValue                     = 'live-' . bin2hex(random_bytes(8));
        [$defaultUid, $translationUid] = $this->createTranslatedRecord($actionService, $liveValue);
        $liveId                        = $this->tokenOf($defaultUid);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TRANSLATED_TABLE, $defaultUid, ['api_token' => $this->changedValue('version-' . bin2hex(random_bytes(8)), $liveId, $liveValue)]);
        $actionService->modifyRecord(self::TRANSLATED_TABLE, $translationUid, ['title' => 'Translation in the workspace']);
        $actionService->publishRecord(self::TRANSLATED_TABLE, $translationUid);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertSame($liveId, $this->tokenOf($defaultUid), 'The live default record keeps its identifier');
        self::assertSame($liveId, $this->tokenOf($translationUid), 'The live translation keeps sharing it');
        self::assertSame($liveValue, $this->get(VaultServiceInterface::class)->retrieve($liveId), self::LIVE_KEEPS_SECRET);
    }

    /**
     * A new secret on a default record without one: the translation's
     * version follows the draft, and publishing both hands it to both.
     */
    #[Test]
    public function aNewSharedSecretGoesLiveForTheDefaultRecordAndItsTranslation(): void
    {
        $actionService                 = new ActionService();
        $plaintext                     = 'new-' . bin2hex(random_bytes(8));
        [$defaultUid, $translationUid] = $this->createTranslatedRecord($actionService, null);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TRANSLATED_TABLE, $defaultUid, ['api_token' => $plaintext]);
        $draftId = $this->tokenOf($this->versionUidOf($defaultUid, self::TRANSLATED_TABLE));
        self::assertSame($draftId, $this->tokenOf($this->versionUidOf($translationUid, self::TRANSLATED_TABLE)), "The translation's version follows the draft");
        $actionService->publishRecords([self::TRANSLATED_TABLE => [$defaultUid, $translationUid]]);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertSame($draftId, $this->tokenOf($defaultUid));
        self::assertSame($draftId, $this->tokenOf($translationUid));
        self::assertSame($plaintext, $this->get(VaultServiceInterface::class)->retrieve($draftId));
    }

    /**
     * A DataHandler with `bypassWorkspaceRestrictions` writes the live row
     * even for a user in a workspace (TYPO3 13.4), so a changed secret is
     * rotated as in the live workspace.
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
        $this->bypassingDataHandler([self::TABLE => [$liveUid => ['api_key' => $this->changedValue($newValue, $liveId, $liveValue)]]])->process_datamap();
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertSame($liveId, $this->fieldOf($liveUid), self::LIVE_KEEPS_IDENTIFIER);
        self::assertSame($newValue, $this->get(VaultServiceInterface::class)->retrieve($liveId), 'The live secret is rotated');
        self::assertSame(0, $this->refusals(), 'A live write is not refused');
    }

    /**
     * Publish invariant for a live write on TYPO3 13.4: with
     * `bypassWorkspaceRestrictions` core writes the live translation, which
     * must take the live default record's identifier, never a draft of the
     * default record's workspace version.
     */
    #[Test]
    public function aLiveTranslationWriteThatBypassesTheWorkspaceTakesNoDraft(): void
    {
        if ((new Typo3Version())->getMajorVersion() >= 14) {
            self::markTestSkipped('TYPO3 14 removed DataHandler::$bypassWorkspaceRestrictions');
        }

        $actionService                 = new ActionService();
        [$defaultUid, $translationUid] = $this->createTranslatedRecord($actionService, null);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TRANSLATED_TABLE, $defaultUid, ['api_token' => 'draft-' . bin2hex(random_bytes(8))]);
        $this->bypassingDataHandler([self::TRANSLATED_TABLE => [$translationUid => ['title' => 'Live translation', 'api_token' => 'ignored']]])->process_datamap();
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertSame('', $this->tokenOf($translationUid), 'The live translation takes no draft identifier');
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
     * A live default record, with a secret when $plaintext is given, and its
     * translation, which shares the `l10n_mode = exclude` field.
     *
     * @return array{int, int} default uid, translation uid
     */
    private function createTranslatedRecord(ActionService $actionService, ?string $plaintext): array
    {
        $values = ['title' => 'Default record'];
        if ($plaintext !== null) {
            $values['api_token'] = $plaintext;
        }

        $created     = $actionService->createNewRecord(self::TRANSLATED_TABLE, 1, $values);
        $createdUids = $created[self::TRANSLATED_TABLE] ?? null;
        self::assertIsArray($createdUids);
        $defaultUid = $createdUids[0] ?? null;
        self::assertIsInt($defaultUid);

        $localized     = $actionService->localizeRecord(self::TRANSLATED_TABLE, $defaultUid, 1);
        $localizedUids = $localized[self::TRANSLATED_TABLE] ?? null;
        self::assertIsArray($localizedUids);
        $translationUid = $localizedUids[$defaultUid] ?? null;
        self::assertIsInt($translationUid);

        return [$defaultUid, $translationUid];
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
        $actionService->modifyRecord(self::TABLE, $liveUid, ['title' => self::WORKSPACE_TITLE]);
        $versionUid = $this->versionUidOf($liveUid);
        self::assertSame($liveId, $this->fieldOf($versionUid), 'The version shares the live identifier');

        return [$liveUid, $versionUid, $liveId];
    }

    /**
     * @param array<string, array<int, array<string, mixed>>> $data
     */
    private function bypassingDataHandler(array $data): DataHandler
    {
        // Only TYPO3 13.4 declares the property (the callers are skipped on 14).
        $bypass      = 'bypassWorkspaceRestrictions';
        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        (new ReflectionProperty($dataHandler, $bypass))->setValue($dataHandler, true);
        $dataHandler->start($data, []);

        return $dataHandler;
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
        self::assertNotFalse($uid, 'The workspace save must have created a version');

        return (int) $uid;
    }

    private function fieldOf(int $uid): string
    {
        return $this->columnOf(self::TABLE, $uid, 'api_key');
    }

    private function titleOf(int $uid): string
    {
        return $this->columnOf(self::TABLE, $uid, 'title');
    }

    private function tokenOf(int $uid): string
    {
        return $this->columnOf(self::TRANSLATED_TABLE, $uid, 'api_token');
    }

    private function columnOf(string $table, int $uid, string $column): string
    {
        $queryBuilder = $this->getConnectionPool()->getQueryBuilderForTable($table);
        $queryBuilder->getRestrictions()->removeAll();

        $value = $queryBuilder
            ->select($column)
            ->from($table)
            ->where($queryBuilder->expr()->eq('uid', $queryBuilder->createNamedParameter($uid, Connection::PARAM_INT)))
            ->executeQuery()
            ->fetchOne();
        self::assertIsString($value);

        return $value;
    }

    /**
     * Error entries telling the editor that an existing secret can only be
     * changed in the live workspace.
     */
    private function refusals(): int
    {
        $queryBuilder = $this->getConnectionPool()->getQueryBuilderForTable('sys_log');

        return (int) $queryBuilder
            ->count('uid')
            ->from('sys_log')
            ->where(
                $queryBuilder->expr()->gt('error', $queryBuilder->createNamedParameter(0, Connection::PARAM_INT)),
                $queryBuilder->expr()->like('details', $queryBuilder->createNamedParameter('%only be changed in the live workspace%')),
            )
            ->executeQuery()
            ->fetchOne();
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
