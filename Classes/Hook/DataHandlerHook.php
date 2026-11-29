<?php

/*
 * Copyright (c) 2025-2026 Netresearch DTT GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Hook;

use Exception;
use Netresearch\NrVault\Domain\Dto\SecretRecordLink;
use Netresearch\NrVault\Exception\SecretNotFoundException;
use Netresearch\NrVault\Hook\Dto\PendingSecret;
use Netresearch\NrVault\Service\VaultFieldPermission;
use Netresearch\NrVault\Service\VaultFieldPermissionService;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Utility\IdentifierValidator;
use Netresearch\NrVault\Utility\TranslationSharedSecretResolver;
use Netresearch\NrVault\Utility\VaultFieldResolver;
use Throwable;
use TYPO3\CMS\Core\Authentication\BackendUserAuthentication;
use TYPO3\CMS\Core\Database\Connection;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Information\Typo3Version;

use function array_filter;
use function array_key_last;
use function array_splice;
use function array_values;
use function count;
use function in_array;
use function is_array;
use function is_numeric;
use function is_string;
use function spl_object_id;
use function sprintf;

/**
 * DataHandler hook for vault secret TCA fields.
 *
 * Intercepts record save operations to store vault secrets
 * and handles record deletion to clean up secrets.
 *
 * Vault identifiers are UUIDs stored directly in the database field.
 * This allows:
 * - Direct use of field value as vault identifier
 * - Reuse of secrets across multiple records (future)
 * - Portability (identifiers don't depend on table/field/uid)
 */
final class DataHandlerHook
{
    /**
     * The DataHandler commands that duplicate a record.
     *
     * Every one of them writes the new record through a nested
     * `process_datamap()` pass in which the vault field carries the SOURCE
     * record's identifier as a plain string — indistinguishable from a freshly
     * typed secret. {@see processDatamap_preProcessFieldArray()} therefore
     * refuses to interpret such a value while one of these commands is running,
     * and {@see processCmdmap_postProcess()} clones the source secrets
     * afterwards, for every record the command duplicated.
     */
    private const DUPLICATION_COMMANDS = ['copy', 'localize', 'copyToLanguage', 'inlineLocalizeSynchronize'];

    /** The scope notice of a delete cancelled before its first secret was deleted. */
    private const NOTHING_DELETED_NOTICE = 'No secret of this record was deleted.';

    /**
     * Pending secrets to be stored after database operations.
     *
     * @var array<string, array<string|int, array<string, PendingSecret>>>
     */
    private array $pendingSecrets = [];

    /**
     * The identifier a workspace version shared before a write gave it a
     * secret of its own, keyed like $pendingSecrets; the rollback value when
     * storing that secret fails.
     *
     * @var array<string, array<string|int, array<string, string>>>
     */
    private array $sharedIdentifiers = [];

    /**
     * The DataHandler instances that are currently between the
     * `processCmdmap_preProcess()` and `processCmdmap_postProcess()` call of a
     * duplicating command, each with the number of such commands in flight.
     *
     * Counted rather than flagged: a hook of another extension may run a nested
     * command inside one, and the inner command's postProcess must not end the
     * outer one's duplication context.
     *
     * This is the ONLY signal the datamap pass uses. Keying on "the value looks
     * like a vault identifier" instead would let any caller point a new record
     * at an existing secret by submitting its identifier, bypassing that
     * secret's access control.
     *
     * @var array<int, int> spl_object_id() of the DataHandler => commands in flight
     */
    private array $duplicationCommands = [];

    /** @var array<string, list<string>> Per-table cache of vault field names */
    private array $vaultFieldCache = [];

    /** @var array<string, list<string>> Per-table cache of vault fields shared with translations */
    private array $sharedVaultFieldCache = [];

    /**
     * Record deletes (keyed by table) whose vault-secret cleanup failed in
     * processCmdmap_preProcess() and that must therefore be cancelled in
     * processCmdmap(): deleting the record while its secret survives would
     * orphan the secret AND hide the failed (possibly denied) vault delete
     * behind an apparently successful record removal. Entries are consumed
     * when the cancel is applied.
     *
     * @var array<string, array<int, true>>
     */
    private array $deniedDeletions = [];

    /**
     * The DataHandlers whose command is in flight, innermost last. Core calls
     * processCmdmap_discardAction() without the DataHandler, so the hook takes
     * it, and the workspace it discards in, from here.
     *
     * @var list<DataHandler>
     */
    private array $commandHandlers = [];

    /**
     * Vault fields of workspace versions a discard was asked for, collected in
     * processCmdmap_discardAction() and settled in processCmdmap_postProcess()
     * of the same DataHandler, once core has decided whether it removed the
     * version.
     *
     * @var array<int, array<string, array<int, array<string, string>>>> spl_object_id() of the DataHandler => table => version uid => field => identifier
     */
    private array $discardedVersionSecrets = [];

    /**
     * Vault fields a publish clears: the live record holds a secret, the
     * version an empty field. Collected in processCmdmap_preProcess() and
     * settled in processCmdmap_postProcess() of the same DataHandler: a
     * secret no row holds after the publish is deleted.
     *
     * @var array<int, array<string, array<int, array<string, string>>>> spl_object_id() of the DataHandler => table => live uid => field => identifier
     */
    private array $publishedLiveSecrets = [];

    /**
     * Vault fields a publish changes: the live record and its version hold
     * different secrets. Settled in processCmdmap_postProcess() once core has
     * copied the version's identifier onto the live row: the live secret is
     * rotated in place to the version's value, the live identifier is written
     * back, and the version's draft secret is deleted.
     *
     * @var array<int, array<string, array<int, array<string, array{live: string, draft: string}>>>> spl_object_id() of the DataHandler => table => live uid => field => identifiers
     */
    private array $publishRotations = [];

    public function __construct(
        private readonly ConnectionPool $connectionPool,
        private readonly VaultServiceInterface $vaultService,
        private readonly VaultFieldResolver $vaultFieldResolver,
        private readonly TranslationSharedSecretResolver $translationSharedSecretResolver,
        private readonly PendingSecretExtractor $pendingSecretExtractor,
        private readonly PendingSecretPersister $pendingSecretPersister,
        private readonly VaultFailureReporter $failureReporter,
        private readonly VaultFieldPermissionService $fieldPermissionService,
        private readonly FlexFormVaultHook $flexFormVaultHook,
        private readonly RecordLinkFactoryInterface $recordLinkFactory,
    ) {}

    /**
     * Called before database operations.
     * Extracts vault field values and generates UUIDs for new secrets.
     *
     * @param array<string, mixed> $fieldArray
     * @param DataHandler|null     $dataHandler Passed by DataHandler::process_datamap();
     *                                          optional so the hook stays callable with
     *                                          the three documented arguments
     */
    public function processDatamap_preProcessFieldArray(// NOSONAR: TYPO3 DataHandler hook method name (fixed API contract)
        array &$fieldArray,
        string $table,
        string|int $id,
        ?DataHandler $dataHandler = null,
    ): void {
        $vaultFieldNames = $this->getVaultFieldNames($table);

        foreach ($vaultFieldNames as $fieldName) {
            // Check if field is in the data being saved
            if (!isset($fieldArray[$fieldName])) {
                continue;
            }

            // The field is not translatable (`l10n_mode = exclude`) and this
            // record is a translation: its secret is the default-language
            // record's secret. Core's DataMapProcessor pushes the default
            // record's value into every translation's data map — as the stored
            // identifier on an ordinary update, and as the whole submitted
            // value when the default record's field is written — and both
            // shapes reach this hook under a translation's uid. The only
            // correct outcome is the identifier the DEFAULT record holds, read
            // from the database and never from the request, so nothing a caller
            // submits can point a translation at a foreign secret.
            $sharedIdentifier = $this->resolveSharedTranslationIdentifier($table, $fieldName, $id, $fieldArray, $dataHandler);
            if ($sharedIdentifier !== null) {
                $fieldArray[$fieldName] = $sharedIdentifier;
                continue;
            }

            // A duplicating command (copy, localize, …) is running and this is
            // the nested pass that writes the new record: the value is the
            // SOURCE record's stored identifier, not a secret anybody typed.
            // Clear it — processCmdmap_postProcess() clones the source secret
            // into the new record afterwards. Keeping the identifier would let
            // the two records share one secret until then; storing it as a
            // value would create a secret whose plaintext is an identifier.
            if ($this->isRecordDuplicationPass($fieldArray[$fieldName], $id, $dataHandler)) {
                $fieldArray[$fieldName] = '';
                continue;
            }

            $pending = $this->pendingSecretExtractor->extract($fieldArray[$fieldName]);

            // Skip if empty and no existing value
            if (!$pending instanceof PendingSecret) {
                unset($fieldArray[$fieldName]);
                continue;
            }

            // A value change was submitted for this field - re-check the TSconfig
            // permission the FormEngine element only enforced in the markup.
            if (!$this->isFieldWritable($table, $fieldName)) {
                unset($fieldArray[$fieldName]);
                $this->logDeniedWrite($table, $id, $fieldName, $dataHandler);
                continue;
            }

            // In a workspace the write goes to a version, which core created
            // as a copy of the live row, so it may still hold the live
            // record's identifier. Rotating or deleting that secret would
            // change the live record before anything is published (#589):
            // the version gets a secret of its own instead, and a clear only
            // empties the version's field.
            unset($this->sharedIdentifiers[$table][$id][$fieldName]);

            try {
                $held = $pending->isNew
                    ? null
                    : $this->valueOfSharedWorkspaceWrite($table, $fieldName, $id, $pending->identifier, $dataHandler);

                // A new secret (a clear and retype, or a first value) whose
                // store fails must leave the workspace row on what it held:
                // an empty field would publish as a clear and delete the
                // live secret.
                $rollback = $pending->isNew ? $this->currentValueOfWorkspaceWrite($table, $fieldName, $id, $dataHandler) : '';
                if ($rollback !== '') {
                    $this->sharedIdentifiers[$table][$id][$fieldName] = $rollback;
                }
            } catch (Throwable $e) {
                // Without the holders neither a rotate nor a new secret is
                // safe: leave the field and its secret as they are.
                unset($fieldArray[$fieldName]);
                $this->logVaultLookupFailure($dataHandler, $e, $table, is_numeric($id) ? (int) $id : 0, 'workspace_holder_lookup', 'The value submitted for field "' . $fieldName . '" was not saved and the stored secret was left unchanged.');
                continue;
            }

            if ($held !== null && $held['own']) {
                // The version already holds a secret of its own (a second
                // browser tab still showed the live identifier): rotate or
                // clear that one, so the first is not left behind.
                $pending = $pending->value === ''
                    ? PendingSecret::createUpdate('', $held['value'], '')
                    : PendingSecret::createUpdate($pending->value, $held['value'], $pending->originalChecksum);
            } elseif ($held !== null) {
                if ($pending->value === '') {
                    $fieldArray[$fieldName] = '';
                    continue;
                }

                // A failed store must leave the version on the identifier it
                // holds, not empty it: a publish would then delete the live
                // secret no row holds any more. The value comes from the
                // database, never from the request.
                $this->sharedIdentifiers[$table][$id][$fieldName] = $held['value'];
                $pending                                          = PendingSecret::createNew($pending->value, IdentifierValidator::generateUuid());
            }

            // Store pending secret for post-processing
            $this->pendingSecrets[$table][$id][$fieldName] = $pending;

            // Store UUID in the database field (empty string if clearing)
            $fieldArray[$fieldName] = $pending->value !== '' ? $pending->identifier : '';
        }
    }

    /**
     * Called after database operations.
     * Stores vault secrets with the generated UUIDs.
     *
     * @param array<string, mixed> $fieldArray
     */
    public function processDatamap_afterDatabaseOperations(// NOSONAR: TYPO3 DataHandler hook method name (fixed API contract)
        string $status,
        string $table,
        string|int $id,
        array $fieldArray,
        DataHandler $dataHandler,
    ): void {
        // Get actual UID for new records
        $uidRaw = $id;
        if ($status === 'new') {
            $uidRaw = $dataHandler->substNEWwithIDs[$id] ?? $id;
        }

        $uid = is_numeric($uidRaw) ? (int) $uidRaw : 0;

        // Process pending secrets for this record. In a workspace core writes
        // a live uid's data to its version and passes the version uid here,
        // while the pending secret was registered under the live uid (#582).
        $pendingKey       = $this->pendingKeyOf($table, $id, $uid, $status, $dataHandler);
        $pendingForRecord = $this->pendingSecrets[$table][$pendingKey] ?? [];

        foreach ($pendingForRecord as $fieldName => $pending) {
            // Roll back the dangling UUID - clear the field so no orphan
            // reference remains. New records always clear (no prior value);
            // updates keep the prior identifier IFF a prior checksum was
            // captured (i.e. the old secret actually existed).
            // A workspace version given its own secret goes back to the
            // identifier it shared.
            $rollbackValue = $this->sharedIdentifiers[$table][$pendingKey][$fieldName] ?? '';
            if (!$pending->isNew && $pending->originalChecksum !== '') {
                $rollbackValue = $pending->identifier;
            }

            // Filled by the failure-message factory below when persist() catches.
            // Captured here so the flash message and the DataHandler log detail —
            // which core replays to the same user — carry the SAME correlation
            // reference for one failure, and neither carries the cause.
            $userMessage = '';

            $error = $this->pendingSecretPersister->persist(
                $pending,
                // Built only for a new secret, inside the persister's failure
                // handling: the live-uid lookup is a query that may fail.
                fn (): array => [
                    'metadata' => $this->recordLinkFactory->forField(
                        SecretRecordLink::SOURCE_TCA_FIELD,
                        $table,
                        $fieldName,
                        $uid,
                    ),
                ],
                'TCA field cleared',
                'TCA field updated',
                function (Throwable $e) use ($table, $fieldName, $uid, $pending, &$userMessage): string {
                    $userMessage = $this->failureReporter->report($e, [
                        'table'      => $table,
                        'field'      => $fieldName,
                        'uid'        => $uid,
                        'identifier' => $pending->identifier,
                        'operation'  => 'tca_field',
                    ]);

                    return sprintf(
                        'Vault storage failed for field "%s" on %s:%d: %s The field value has been rolled back.',
                        $fieldName,
                        $table,
                        $uid,
                        $userMessage,
                    );
                },
                function () use ($table, $uid, $fieldName, $rollbackValue): void {
                    $this->rollBackField($table, $uid, $fieldName, $rollbackValue);
                },
            );

            if ($error instanceof Throwable) {
                /** @phpstan-ignore method.internal */
                $dataHandler->log(
                    $table,
                    $uid,
                    $status === 'new' ? 1 : 2,
                    null,
                    1,
                    'Vault error for field "' . $fieldName . '": ' . $userMessage,
                );
            }
        }

        // Clean up pending secrets
        unset($this->pendingSecrets[$table][$pendingKey], $this->sharedIdentifiers[$table][$pendingKey]);
    }

    /**
     * Called before every command.
     * Removes the vault secrets of a deleted record, and remembers the
     * secrets of a live record whose workspace version is published.
     *
     * @param bool|array<string, mixed> $pasteUpdate TYPO3 core defaults this to `false`
     *                                               but reassigns it to `$value['update']`
     *                                               (an array) on the localize / copy-to-
     *                                               language path, so the type must accept
     *                                               both to avoid a TypeError before the
     *                                               command guard below runs
     */
    public function processCmdmap_preProcess(// NOSONAR: TYPO3 DataHandler hook method name (fixed API contract)
        string $command,
        string $table,
        string|int $id,
        mixed $value,
        DataHandler $dataHandler,
        bool|array $pasteUpdate,
    ): void {
        $this->commandHandlers[] = $dataHandler;

        if (in_array($command, self::DUPLICATION_COMMANDS, true)) {
            $handlerId                             = spl_object_id($dataHandler);
            $this->duplicationCommands[$handlerId] = ($this->duplicationCommands[$handlerId] ?? 0) + 1;
        }

        if ($command === 'version') {
            try {
                $this->collectLiveSecretsOfPublish($table, $id, $value, $dataHandler);
            } catch (Throwable $e) {
                $this->logVaultLookupFailure($dataHandler, $e, $table, is_numeric($id) ? (int) $id : 0, 'publish_lookup', "The vault fields of this record could not be compared before publishing; a changed vault field is published with the version's own secret.");
            }

            return;
        }

        if ($command !== 'delete') {
            return;
        }

        $vaultFields = $this->getVaultFieldNames($table);
        if ($vaultFields === []) {
            return;
        }

        // Read the whole row: the vault fields hold the UUIDs, and the FlexForm
        // preflight below resolves its data structure from the record-type
        // columns.
        $connection = $this->connectionPool
            ->getConnectionForTable($table);

        $record = $connection->select(
            ['*'],
            $table,
            ['uid' => (int) $id],
        )->fetchAssociative();

        if ($record === false) {
            return;
        }

        // In a workspace core never deletes a live row of a workspace-aware
        // table: a delete of the live record, or of its modified version,
        // turns that version into a delete placeholder, and the live record
        // keeps its secret until the deletion is published (#590). A live
        // record whose version is already a placeholder has that version
        // discarded instead; its own secrets are checked before core does it.
        if ($this->deleteMakesAPlaceholder($table, $record, $dataHandler)) {
            $this->preflightDiscardOfVersion($table, $record, $vaultFields, $dataHandler);

            return;
        }

        $uid = (int) $id;

        /** @var array<string, string> $identifiers field name => vault identifier */
        $identifiers = [];
        foreach ($vaultFields as $fieldName) {
            $vaultIdentifier = $record[$fieldName] ?? '';
            if (!is_string($vaultIdentifier)) {
                continue;
            }

            if ($vaultIdentifier === '') {
                continue;
            }

            $identifiers[$fieldName] = $vaultIdentifier;
        }

        // A secret another live record still references is not this record's to
        // delete: a translation shares the default-language record's secret for
        // every `l10n_mode = exclude` field, so deleting the translation must
        // leave that secret — and the default record's credential — intact.
        foreach ($identifiers as $fieldName => $vaultIdentifier) {
            if ($this->isIdentifierReferencedElsewhere($table, $fieldName, $vaultIdentifier, $uid)) {
                unset($identifiers[$fieldName]);
            }
        }

        if ($identifiers === []) {
            return;
        }

        // Preflight: a vault delete cannot be undone through the vault (no
        // restore path), so a partially applied multi-field cleanup cannot be
        // compensated. Assert
        // every field's delete gate BEFORE removing the first secret — a record
        // whose second field is denied must lose neither secret.
        foreach ($identifiers as $fieldName => $vaultIdentifier) {
            try {
                $this->vaultService->assertDeletable($vaultIdentifier);
            } catch (Throwable $e) {
                $this->cancelRecordDeletion(
                    $table,
                    $uid,
                    $fieldName,
                    $vaultIdentifier,
                    $e,
                    $dataHandler,
                    self::NOTHING_DELETED_NOTICE,
                );

                return;
            }
        }

        // FlexFormVaultHook deletes the record's FlexForm references later,
        // while core runs the delete. Preflight them now, before the first
        // plain secret goes: a FlexForm reference refused there would keep the
        // record after its plain secrets were already deleted.
        $flexFieldName  = '';
        $flexIdentifier = null;

        try {
            $this->flexFormVaultHook->preflightRecordDeletion($table, $uid, $record, $flexFieldName, $flexIdentifier);
        } catch (Throwable $e) {
            $this->cancelRecordDeletion(
                $table,
                $uid,
                $flexFieldName,
                $flexIdentifier ?? '',
                $e,
                $dataHandler,
                self::NOTHING_DELETED_NOTICE,
            );

            return;
        }

        $deletedCount = 0;
        foreach ($identifiers as $fieldName => $vaultIdentifier) {
            try {
                $this->vaultService->delete($vaultIdentifier, 'Record deleted');
                ++$deletedCount;
            } catch (SecretNotFoundException) {
                // Idempotent: the goal state — no secret under this identifier
                // — already holds, so a dangling reference must not make the
                // record undeletable forever.
                continue;
            } catch (Throwable $e) {
                // The preflight passed, so this is a failure the gates cannot
                // predict (audit write, vault outage, revoked in between).
                // Stop the loop: every further delete would enlarge the
                // unrecoverable damage while the record is preserved anyway.
                $this->cancelRecordDeletion(
                    $table,
                    $uid,
                    $fieldName,
                    $vaultIdentifier,
                    $e,
                    $dataHandler,
                    $deletedCount === 0
                        ? self::NOTHING_DELETED_NOTICE
                        : $deletedCount . ' secret(s) of preceding fields were already deleted and cannot be restored.',
                );

                return;
            }
        }
    }

    /**
     * Called for every record core is asked to discard from a workspace.
     *
     * Core calls this hook before its own checks (workspace support, edit and
     * delete access), with the live row when it is asked to discard by a live
     * uid; it then discards that row's version in the DataHandler user's
     * workspace without calling the hook again, so the version is looked up
     * here. Nothing is deleted here: the vault fields of a version row are
     * only collected, and processCmdmap_postProcess() of the same DataHandler
     * deletes a secret once no row of the table holds the identifier any more,
     * the version row included. A version that shares the live record's
     * secret therefore leaves it alone, and so does a discard core refused.
     *
     * A discard while no DataHandler command map is being processed is not
     * collected: no processCmdmap_postProcess() would settle it, and its
     * secret stays. Core's `cleanup:versions` command calls deleteAction()
     * this way. A deleteAction() inside a command, as version_swap makes, is
     * collected.
     *
     * @param array<string, mixed> $record
     */
    public function processCmdmap_discardAction(// NOSONAR: TYPO3 DataHandler hook method name (fixed API contract)
        string $table,
        int $uid,
        array $record,
    ): void {
        $vaultFields = $this->getVaultFieldNames($table);
        if ($vaultFields === [] || !$this->isWorkspaceAware($table)) {
            return;
        }

        $dataHandler = $this->commandHandlers[array_key_last($this->commandHandlers) ?? -1] ?? null;
        if ($dataHandler === null) {
            return;
        }

        $workspace = $record['t3ver_wsid'] ?? 0;
        if (!is_numeric($workspace) || (int) $workspace <= 0) {
            // The live row: core discards the version of the DataHandler
            // user's workspace, which it looks up after this hook. Look it up
            // the same way; without a workspace there is nothing to discard.
            $record = $this->workspaceVersionOf($table, $uid, $this->workspaceOf($dataHandler));
            if ($record === null) {
                return;
            }
        }

        $versionUid = $record['uid'] ?? null;
        if (!is_numeric($versionUid)) {
            return;
        }

        foreach ($vaultFields as $fieldName) {
            $identifier = $record[$fieldName] ?? '';
            if (is_string($identifier) && $identifier !== '') {
                $this->discardedVersionSecrets[spl_object_id($dataHandler)][$table][(int) $versionUid][$fieldName] = $identifier;
            }
        }
    }

    /**
     * Cancels a record delete whose vault-secret cleanup failed in
     * processCmdmap_preProcess(). Setting $commandIsProcessed = true makes
     * core skip its own deleteAction() (DataHandler runs this hook before the
     * command switch), so the record survives together with its secret.
     */
    public function processCmdmap(// NOSONAR: TYPO3 DataHandler hook method name (fixed API contract)
        string $command,
        string $table,
        string|int $id,
        mixed $value,
        bool &$commandIsProcessed,
        DataHandler $dataHandler,
        mixed $pasteUpdate,
    ): void {
        if ($command !== 'delete') {
            return;
        }

        $uid = is_numeric($id) ? (int) $id : 0;
        if (($this->deniedDeletions[$table][$uid] ?? false) === true) {
            unset($this->deniedDeletions[$table][$uid]);
            $commandIsProcessed = true;
        }
    }

    /**
     * Called after a record was duplicated.
     * Gives every new record its own clone of the source record's secrets.
     *
     * The command names one record, but a single command duplicates many: a
     * page copy duplicates the records on the page, a copy or localize carries
     * the inline children along (through `copyRecord_raw()`, which runs no
     * datamap hook at all), and a copy also duplicates the source's
     * translations. DataHandler records all of them in `copyMappingArray`, so
     * that map — not the command's own uid — is the list of records that need a
     * secret of their own.
     *
     * @param bool|array<string, mixed> $pasteUpdate TYPO3 core defaults this to `false`
     *                                               but reassigns it to `$value['update']`
     *                                               (an array) on the localize / copy-to-
     *                                               language path, so the type must accept
     *                                               both to avoid a TypeError before the
     *                                               command guard below runs
     */
    public function processCmdmap_postProcess(// NOSONAR: TYPO3 DataHandler hook method name (fixed API contract)
        string $command,
        string $table,
        string|int $id,
        mixed $value,
        DataHandler $dataHandler,
        bool|array $pasteUpdate,
    ): void {
        $this->endCommand($dataHandler);
        $isDuplication = in_array($command, self::DUPLICATION_COMMANDS, true);

        try {
            $this->settlePublishRotations($dataHandler);
            $this->deleteSecretsOfDiscardedVersions($dataHandler);

            if (!$isDuplication) {
                return;
            }

            /** @phpstan-ignore property.internal */
            foreach ($dataHandler->copyMappingArray as $duplicatedTable => $idMap) {
                if (!is_string($duplicatedTable) || !is_array($idMap)) {
                    continue;
                }

                $vaultFields = $this->getVaultFieldNames($duplicatedTable);
                if ($vaultFields === []) {
                    continue;
                }

                $connection = $this->connectionPool->getConnectionForTable($duplicatedTable);

                /** @var mixed $newIdRaw */
                foreach ($idMap as $sourceIdRaw => $newIdRaw) {
                    $sourceUid = is_numeric($sourceIdRaw) ? (int) $sourceIdRaw : 0;
                    $newUid    = is_numeric($newIdRaw) ? (int) $newIdRaw : 0;
                    if ($sourceUid <= 0 || $newUid <= 0) {
                        continue;
                    }

                    $this->cloneSecretsIntoDuplicate(
                        $connection,
                        $duplicatedTable,
                        $sourceUid,
                        $newUid,
                        $vaultFields,
                        $dataHandler,
                    );
                }
            }
        } finally {
            // Leaving the context set would make the datamap pass discard a
            // scalar vault value of a later, unrelated write in this request.
            if ($isDuplication) {
                $this->endDuplicationCommand($dataHandler);
            }
        }
    }

    /**
     * Called when a DataHandler starts a command map. A DataHandler is never
     * nested in itself, so an entry it still has on the stack, and its
     * candidates, are left over from a command that threw before
     * processCmdmap_postProcess(); core has no try/finally to report that.
     * They are dropped here, and the secrets they name are kept. A copy or
     * localize that threw also leaves its duplication context armed, which
     * would make the datamap pass discard a later scalar vault value; it is
     * dropped too.
     */
    public function processCmdmap_beforeStart(DataHandler $dataHandler): void // NOSONAR: TYPO3 DataHandler hook method name (fixed API contract)
    {
        $handlerId             = spl_object_id($dataHandler);
        $this->commandHandlers = array_values(array_filter(
            $this->commandHandlers,
            static fn (DataHandler $handler): bool => $handler !== $dataHandler,
        ));
        unset(
            $this->discardedVersionSecrets[$handlerId],
            $this->publishedLiveSecrets[$handlerId],
            $this->publishRotations[$handlerId],
            $this->duplicationCommands[$handlerId],
        );
    }

    /**
     * A delete of a live record whose version in the user's workspace is
     * already a placeholder (a delete or move placeholder) makes core discard
     * that version. Assert the delete of every secret only the version holds
     * before core does it, and cancel the command when one is refused; the
     * discard settle step deletes them once the version is gone.
     *
     * @param array<string, mixed> $record
     * @param list<string>         $vaultFields
     */
    private function preflightDiscardOfVersion(string $table, array $record, array $vaultFields, DataHandler $dataHandler): void
    {
        $liveUid         = $record['uid'] ?? null;
        $recordWorkspace = $record['t3ver_wsid'] ?? 0;
        $version         = is_numeric($liveUid) && is_numeric($recordWorkspace) && (int) $recordWorkspace === 0
            ? $this->workspaceVersionOf($table, (int) $liveUid, $this->workspaceOf($dataHandler))
            : null;
        $state = $version['t3ver_state'] ?? 0;
        if ($version === null || !is_numeric($state) || (int) $state === 0 || !is_numeric($version['uid'] ?? null)) {
            return;
        }

        foreach ($vaultFields as $fieldName) {
            $identifier = $version[$fieldName] ?? '';
            if (!is_string($identifier) || $identifier === '' || $identifier === ($record[$fieldName] ?? null)
                || $this->isIdentifierReferencedElsewhere($table, $fieldName, $identifier, (int) $version['uid'])
            ) {
                continue;
            }

            try {
                $this->vaultService->assertDeletable($identifier);
            } catch (Throwable $e) {
                $this->cancelRecordDeletion($table, (int) $liveUid, $fieldName, $identifier, $e, $dataHandler, self::NOTHING_DELETED_NOTICE);

                return;
            }
        }
    }

    /**
     * Does a delete command for this row, in the DataHandler user's
     * workspace, make core keep the live record behind a delete placeholder?
     * The rule follows `DataHandler::deleteAction()`: a live row always does;
     * a modified version of the user's workspace does from TYPO3 14.3.11 on,
     * which deletes its live record instead. Any other workspace row, and on
     * 13.4 and 14.3 before 14.3.11 every workspace row, is discarded: its own
     * secrets go with it, behind the same preflight as a live delete.
     *
     * @param array<string, mixed> $record
     */
    private function deleteMakesAPlaceholder(string $table, array $record, DataHandler $dataHandler): bool
    {
        $workspace = $this->workspaceOf($dataHandler);
        if ($workspace <= 0 || !$this->isWorkspaceAware($table)) {
            return false;
        }

        $recordWorkspace = $record['t3ver_wsid'] ?? 0;
        if (!is_numeric($recordWorkspace) || (int) $recordWorkspace === 0) {
            return true;
        }

        $liveUid      = $record['t3ver_oid'] ?? 0;
        $versionState = $record['t3ver_state'] ?? 0;

        return version_compare((new Typo3Version())->getVersion(), '14.3.11', '>=')
            && (int) $recordWorkspace === $workspace
            && is_numeric($liveUid) && (int) $liveUid > 0
            && is_numeric($versionState) && (int) $versionState === 0;
    }

    /**
     * The version of a live record in a workspace, or null in the live
     * workspace or when there is none.
     *
     * @return array<string, mixed>|null
     */
    private function workspaceVersionOf(string $table, int $liveUid, int $workspace): ?array
    {
        if ($workspace <= 0) {
            return null;
        }

        $queryBuilder = $this->connectionPool->getQueryBuilderForTable($table);
        $queryBuilder->getRestrictions()->removeAll();

        $row = $queryBuilder
            ->select('*')
            ->from($table)
            ->where(
                $queryBuilder->expr()->eq('t3ver_oid', $queryBuilder->createNamedParameter($liveUid, Connection::PARAM_INT)),
                $queryBuilder->expr()->eq('t3ver_wsid', $queryBuilder->createNamedParameter($workspace, Connection::PARAM_INT)),
            )
            ->executeQuery()
            ->fetchAssociative();

        return is_array($row) ? $row : null;
    }

    /**
     * Compare the vault fields of a live record and of the version a publish
     * of it was asked for (`version` command, action `swap` or `publish`,
     * called with the live uid and `swapWith` the version uid), before core
     * copies the version's values onto the live row. A field the version
     * changed is settled in processCmdmap_postProcess(): a cleared one may
     * delete the live secret, a changed one rotates it in place. A version
     * that holds a secret where the live record holds none needs nothing:
     * its secret becomes the live record's.
     */
    private function collectLiveSecretsOfPublish(string $table, string|int $id, mixed $value, DataHandler $dataHandler): void
    {
        $versionUid  = is_array($value) ? ($value['swapWith'] ?? null) : null;
        $vaultFields = $this->getVaultFieldNames($table);
        if (!is_array($value)
            || !in_array($value['action'] ?? null, ['swap', 'publish'], true)
            || !is_numeric($versionUid)
            || !is_numeric($id)
            || $vaultFields === []
            || !$this->isWorkspaceAware($table)
        ) {
            return;
        }

        $connection = $this->connectionPool->getConnectionForTable($table);
        $live       = $connection->select($vaultFields, $table, ['uid' => (int) $id])->fetchAssociative();
        $version    = $connection->select($vaultFields, $table, ['uid' => (int) $versionUid])->fetchAssociative();
        if ($live === false || $version === false) {
            return;
        }

        $handlerId = spl_object_id($dataHandler);
        foreach ($vaultFields as $fieldName) {
            $liveId  = is_string($live[$fieldName] ?? null) ? $live[$fieldName] : '';
            $draftId = is_string($version[$fieldName] ?? null) ? $version[$fieldName] : '';
            if ($liveId === '' || $liveId === $draftId) {
                continue;
            }

            if ($draftId === '') {
                $this->publishedLiveSecrets[$handlerId][$table][(int) $id][$fieldName] = $liveId;
            } else {
                $this->publishRotations[$handlerId][$table][(int) $id][$fieldName] = ['live' => $liveId, 'draft' => $draftId];
            }
        }
    }

    /**
     * Settle the changed vault fields of the publishes this DataHandler ran.
     */
    private function settlePublishRotations(DataHandler $dataHandler): void
    {
        $handlerId  = spl_object_id($dataHandler);
        $candidates = $this->publishRotations[$handlerId] ?? [];
        unset($this->publishRotations[$handlerId]);

        foreach ($candidates as $table => $records) {
            foreach ($records as $liveUid => $fields) {
                foreach ($fields as $fieldName => $identifiers) {
                    $this->settlePublishRotation($dataHandler, $table, $liveUid, $fieldName, $identifiers['live'], $identifiers['draft']);
                }
            }
        }
    }

    /**
     * Rotate the live secret in place to the value of the version's draft
     * secret, so its identifier, owner, groups, expiry, description and
     * record link stay; then put the live identifier back on every row core
     * or a following translation version gave the draft identifier, and
     * delete the draft secret.
     *
     * Only when core did publish: the live row holds the draft identifier.
     * The rotate needs the publisher's rights to read the draft and rotate
     * the live secret. Without them the field is not published: the live
     * identifier goes back with its old value, the error is logged on the
     * DataHandler, and the draft secret, whose version core removed, is
     * deleted.
     */
    private function settlePublishRotation(
        DataHandler $dataHandler,
        string $table,
        int $liveUid,
        string $fieldName,
        string $liveId,
        string $draftId,
    ): void {
        try {
            $this->applyPublishRotation($dataHandler, $table, $liveUid, $fieldName, $liveId, $draftId);
        } catch (Throwable $e) {
            // One field must not stop the remaining fields or the discard
            // cleanup that follows in postProcess.
            $this->logRefusedPublish($dataHandler, $e, $table, $liveUid, $fieldName, $liveId);
        }
    }

    private function applyPublishRotation(
        DataHandler $dataHandler,
        string $table,
        int $liveUid,
        string $fieldName,
        string $liveId,
        string $draftId,
    ): void {
        $connection = $this->connectionPool->getConnectionForTable($table);
        if ($connection->select([$fieldName], $table, ['uid' => $liveUid])->fetchOne() !== $draftId) {
            return;
        }

        // A translation follows its default record for a shared field: its
        // live row keeps the shared identifier, and the draft stays with the
        // default record's version until that one is published.
        if (in_array($fieldName, $this->getTranslationSharedFields($table), true)
            && $this->translationSharedSecretResolver->isTranslation($table, $liveUid)
        ) {
            $connection->update($table, [$fieldName => $liveId], ['uid' => $liveUid]);
            $this->deleteSecretOfDiscardedVersion($dataHandler, $table, $liveUid, $fieldName, $draftId, 'Workspace version published');

            return;
        }

        $refusal   = null;
        $plaintext = null;

        try {
            $plaintext = $this->vaultService->retrieve($draftId);
            if ($plaintext === null) {
                throw SecretNotFoundException::forIdentifier($draftId);
            }

            $this->vaultService->rotate($liveId, $plaintext, 'Published from a workspace version');
        } catch (Throwable $e) {
            $refusal = $e;
        } finally {
            if ($plaintext !== null && $plaintext !== '') {
                sodium_memzero($plaintext);
            }
        }

        $this->writeBackLiveIdentifier($table, $fieldName, $liveUid, $liveId, $draftId);

        if ($refusal instanceof Throwable) {
            $this->logRefusedPublish($dataHandler, $refusal, $table, $liveUid, $fieldName, $liveId);
        }

        $this->deleteSecretOfDiscardedVersion($dataHandler, $table, $liveUid, $fieldName, $draftId, 'Workspace version published');
    }

    /**
     * Put the live identifier back where core or a following translation
     * version holds the draft: the live row, and the workspace versions of
     * the record's translations. No other row is touched.
     */
    private function writeBackLiveIdentifier(string $table, string $fieldName, int $liveUid, string $liveId, string $draftId): void
    {
        $queryBuilder = $this->connectionPool->getQueryBuilderForTable($table);
        $queryBuilder->getRestrictions()->removeAll();
        $rows        = [$queryBuilder->expr()->eq('uid', $queryBuilder->createNamedParameter($liveUid, Connection::PARAM_INT))];
        $parentField = $this->vaultFieldResolver->getTranslationParentField($table);
        if ($parentField !== null) {
            $rows[] = $queryBuilder->expr()->and(
                $queryBuilder->expr()->gt('t3ver_wsid', $queryBuilder->createNamedParameter(0, Connection::PARAM_INT)),
                $queryBuilder->expr()->eq($parentField, $queryBuilder->createNamedParameter($liveUid, Connection::PARAM_INT)),
            );
        }

        $queryBuilder
            ->update($table)
            ->set($fieldName, $liveId)
            ->where(
                $queryBuilder->expr()->eq($fieldName, $queryBuilder->createNamedParameter($draftId)),
                $queryBuilder->expr()->or(...$rows),
            )
            ->executeStatement();
    }

    private function logRefusedPublish(
        DataHandler $dataHandler,
        Throwable $error,
        string $table,
        int $liveUid,
        string $fieldName,
        string $liveId,
    ): void {
        try {
            $userMessage = $this->failureReporter->report($error, [
                'table'      => $table,
                'field'      => $fieldName,
                'uid'        => $liveUid,
                'identifier' => $liveId,
                'operation'  => 'publish',
            ]);

            /** @phpstan-ignore method.internal */
            $dataHandler->log(
                $table,
                $liveUid,
                2,
                null,
                1,
                'Vault field "' . $fieldName . '" was not published: ' . $userMessage
                . ' The live record keeps its secret; the value entered in the workspace was discarded.',
            );
        } catch (Throwable) {
            // Reporting must not stop the remaining fields.
        }
    }

    /**
     * Is an identifier submitted for a record in a workspace held by a row
     * other than the workspace row the write ends up in? That row is the
     * record itself when it is a workspace row, or the version of the live
     * record in the DataHandler's workspace; a version core has yet to create
     * is no row yet, so then every holder counts, the live record included.
     *
     * Returns null when no other row holds it, otherwise the value the
     * workspace row holds now (the live row's for a version core has yet to
     * create, since it copies that row), the rollback value of a failed
     * store. Only in a workspace and for a workspace-aware table: there core
     * never writes a live row. A failing lookup throws.
     *
     * The workspace versions of the record's translations do not count for a
     * field they share with it (`l10n_mode = exclude`): they follow the
     * record's identifier, so they hold the version's own secret too.
     *
     * `own` is true when the workspace row already holds a secret of its own
     * that differs from the submitted identifier, for instance after a save
     * from a second browser tab that still shows the live identifier: that
     * own secret is the one to rotate or clear.
     *
     * @return array{value: string, own: bool}|null
     */
    private function valueOfSharedWorkspaceWrite(
        string $table,
        string $fieldName,
        string|int $id,
        string $identifier,
        ?DataHandler $dataHandler,
    ): ?array {
        $workspace = $dataHandler instanceof DataHandler && !$this->bypassesWorkspace($dataHandler) ? $this->workspaceOf($dataHandler) : 0;
        if ($workspace <= 0 || !is_numeric($id) || !$this->isWorkspaceAware($table)) {
            return null;
        }

        $target    = $this->workspaceWriteTarget($table, $fieldName, (int) $id, $workspace);
        $followers = $target !== null && in_array($fieldName, $this->getTranslationSharedFields($table), true)
            ? ['workspace' => $workspace, 'parent' => $target['liveUid']]
            : null;
        if ($target === null || $this->countOtherHolders($table, $fieldName, $identifier, $target['uid'], $followers) === 0) {
            return null;
        }

        $held = $target['value'];

        return [
            'value' => $held,
            'own'   => $held !== '' && $held !== $identifier && $target['uid'] > 0
                && $this->countOtherHolders($table, $fieldName, $held, $target['uid'], $followers) === 0,
        ];
    }

    /**
     * The workspace row a write of $uid ends up in, and what its field holds
     * now; uid 0 for a version core has yet to create from the live row.
     *
     * @return array{uid: int, liveUid: int, value: string}|null null when $uid has no row
     */
    private function workspaceWriteTarget(string $table, string $fieldName, int $uid, int $workspace): ?array
    {
        $record = $this->connectionPool
            ->getConnectionForTable($table)
            ->select(['t3ver_wsid', 't3ver_oid', $fieldName], $table, ['uid' => $uid])
            ->fetchAssociative();
        if ($record === false) {
            return null;
        }

        $recordWorkspace = $record['t3ver_wsid'] ?? 0;
        $isWorkspaceRow  = is_numeric($recordWorkspace) && (int) $recordWorkspace > 0;
        $liveUid         = $record['t3ver_oid'] ?? 0;
        $target          = $isWorkspaceRow
            ? ['uid' => $uid] + $record
            : $this->workspaceVersionOf($table, $uid, $workspace) ?? ['uid' => 0] + $record;
        $targetUid = $target['uid'] ?? 0;
        $value     = $target[$fieldName] ?? '';

        return [
            'uid'     => is_numeric($targetUid) ? (int) $targetUid : 0,
            'liveUid' => $isWorkspaceRow && is_numeric($liveUid) && (int) $liveUid > 0 ? (int) $liveUid : $uid,
            'value'   => is_string($value) ? $value : '',
        ];
    }

    /**
     * The rows of the table other than $targetUid whose field holds the
     * identifier, soft-deleted rows and other versions included; with
     * $followers, not the workspace versions of the record's translations.
     *
     * @param array{workspace: int, parent: int}|null $followers
     */
    private function countOtherHolders(string $table, string $fieldName, string $identifier, int $targetUid, ?array $followers): int
    {
        $queryBuilder = $this->connectionPool->getQueryBuilderForTable($table);
        $queryBuilder->getRestrictions()->removeAll();
        $queryBuilder
            ->count('uid')
            ->from($table)
            ->where(
                $queryBuilder->expr()->eq($fieldName, $queryBuilder->createNamedParameter($identifier)),
                $queryBuilder->expr()->neq('uid', $queryBuilder->createNamedParameter($targetUid, Connection::PARAM_INT)),
            );

        $parentField = $this->vaultFieldResolver->getTranslationParentField($table);
        if ($followers !== null && $followers['parent'] > 0 && $parentField !== null) {
            $queryBuilder->andWhere($queryBuilder->expr()->or(
                $queryBuilder->expr()->neq('t3ver_wsid', $queryBuilder->createNamedParameter($followers['workspace'], Connection::PARAM_INT)),
                $queryBuilder->expr()->neq($parentField, $queryBuilder->createNamedParameter($followers['parent'], Connection::PARAM_INT)),
            ));
        }

        $count = $queryBuilder->executeQuery()->fetchOne();

        // Anything but a count proves nothing: count it as a holder.
        return is_numeric($count) ? (int) $count : 1;
    }

    /**
     * The key processDatamap_preProcessFieldArray() registered a record's
     * pending secrets under. That is the id core passes, except in a
     * workspace: a live uid's data is written to its version, and core passes
     * the version uid after the write, so the pending secrets are found under
     * the version's live uid (`t3ver_oid`).
     */
    private function pendingKeyOf(string $table, string|int $id, int $uid, string $status, DataHandler $dataHandler): string|int
    {
        if (isset($this->pendingSecrets[$table][$id])
            || ($this->pendingSecrets[$table] ?? []) === []
            || $status !== 'update'
            || $uid <= 0
            || !$this->isWorkspaceAware($table)
        ) {
            return $id;
        }

        // The version core created in this request is in its map; a version
        // that existed before is read from its row.
        /** @phpstan-ignore property.internal */
        $created = array_search($uid, $dataHandler->autoVersionIdMap[$table] ?? [], true);
        $liveUid = is_numeric($created) ? (int) $created : 0;

        if ($liveUid === 0) {
            try {
                $version = $this->connectionPool
                    ->getConnectionForTable($table)
                    ->select(['t3ver_oid'], $table, ['uid' => $uid])
                    ->fetchAssociative();
                $liveUid = is_array($version) && is_numeric($version['t3ver_oid'] ?? null) ? (int) $version['t3ver_oid'] : 0;
            } catch (Throwable $e) {
                $this->logVaultLookupFailure($dataHandler, $e, $table, $uid, 'workspace_version_lookup', 'The vault value entered for this record could not be matched to its workspace version and was not stored.');
            }
        }

        return $liveUid > 0 && isset($this->pendingSecrets[$table][$liveUid]) ? $liveUid : $id;
    }

    /**
     * What the workspace row a write of $id ends up in holds now: the
     * version's value, or the live row's for a version core has yet to
     * create. '' outside a workspace write. A failing lookup throws.
     */
    private function currentValueOfWorkspaceWrite(string $table, string $fieldName, string|int $id, ?DataHandler $dataHandler): string
    {
        $workspace = $dataHandler instanceof DataHandler && !$this->bypassesWorkspace($dataHandler) ? $this->workspaceOf($dataHandler) : 0;
        if ($workspace <= 0 || !is_numeric($id) || !$this->isWorkspaceAware($table)) {
            return '';
        }

        return $this->workspaceWriteTarget($table, $fieldName, (int) $id, $workspace)['value'] ?? '';
    }

    /**
     * TYPO3 13.4's `bypassWorkspaceRestrictions` makes core write the live row
     * for a user in a workspace; TYPO3 14 removed the property.
     */
    private function bypassesWorkspace(DataHandler $dataHandler): bool
    {
        return property_exists($dataHandler, 'bypassWorkspaceRestrictions')
            && $dataHandler->bypassWorkspaceRestrictions === true;
    }

    /**
     * The workspace the DataHandler's user works in right now. Core switches
     * it while it discards the versions of a deleted live record, so it is
     * read when the discard happens, not when the command starts.
     */
    private function workspaceOf(DataHandler $dataHandler): int
    {
        /** @phpstan-ignore isset.initializedProperty */
        return isset($dataHandler->BE_USER) ? $dataHandler->BE_USER->workspace : 0;
    }

    /**
     * Only a table with `ctrl.versioningWS` has versions and the t3ver_*
     * columns; core calls the discard hook for any table.
     */
    private function isWorkspaceAware(string $table): bool
    {
        /** @var array<string, array{ctrl?: array{versioningWS?: mixed}}> $tca */
        $tca = $GLOBALS['TCA'] ?? [];

        return (bool) ($tca[$table]['ctrl']['versioningWS'] ?? false);
    }

    /**
     * Forget the innermost command of this DataHandler.
     */
    private function endCommand(DataHandler $dataHandler): void
    {
        for ($i = count($this->commandHandlers) - 1; $i >= 0; --$i) {
            if ($this->commandHandlers[$i] === $dataHandler) {
                array_splice($this->commandHandlers, $i, 1);

                return;
            }
        }
    }

    /**
     * Delete the secrets of discarded workspace versions that nothing else
     * holds. A version row that still exists (core refused the discard)
     * holds its identifier itself, so its secret is kept.
     */
    private function deleteSecretsOfDiscardedVersions(DataHandler $dataHandler): void
    {
        $handlerId = spl_object_id($dataHandler);
        $settle    = [
            'Workspace version discarded'              => $this->discardedVersionSecrets[$handlerId] ?? [],
            'Cleared by a published workspace version' => $this->publishedLiveSecrets[$handlerId] ?? [],
        ];
        unset($this->discardedVersionSecrets[$handlerId], $this->publishedLiveSecrets[$handlerId]);

        foreach ($settle as $reason => $candidates) {
            foreach ($candidates as $table => $records) {
                foreach ($records as $recordUid => $fields) {
                    foreach ($fields as $fieldName => $identifier) {
                        $this->deleteSecretOfDiscardedVersion($dataHandler, $table, $recordUid, $fieldName, $identifier, $reason);
                    }
                }
            }
        }
    }

    /**
     * Delete one discarded version's secret, or one a publish replaced,
     * unless a row still holds it. A failure is reported and logged on the
     * DataHandler.
     */
    private function deleteSecretOfDiscardedVersion(
        DataHandler $dataHandler,
        string $table,
        int $versionUid,
        string $fieldName,
        string $identifier,
        string $reason,
    ): void {
        try {
            if ($this->fieldHoldsIdentifier($table, $fieldName, $identifier)) {
                return;
            }
        } catch (Throwable $e) {
            // A lookup that fails proves nothing: the secret is kept.
            $this->logDiscardFailure($dataHandler, $e, $table, $versionUid, $fieldName, $identifier, lookupFailed: true);

            return;
        }

        try {
            $this->vaultService->delete($identifier, $reason);
        } catch (SecretNotFoundException) {
            return;
        } catch (Throwable $e) {
            $this->logDiscardFailure($dataHandler, $e, $table, $versionUid, $fieldName, $identifier, lookupFailed: false);
        }
    }

    private function logDiscardFailure(
        DataHandler $dataHandler,
        Throwable $e,
        string $table,
        int $versionUid,
        string $fieldName,
        string $identifier,
        bool $lookupFailed,
    ): void {
        try {
            $userMessage = $this->failureReporter->report($e, [
                'table'      => $table,
                'field'      => $fieldName,
                'uid'        => $versionUid,
                'identifier' => $identifier,
                'operation'  => $lookupFailed ? 'discard_lookup' : 'discard',
            ]);
            $outcome = $lookupFailed ? 'kept, its holders could not be checked' : 'could not be deleted';

            /** @phpstan-ignore method.internal */
            $dataHandler->log(
                $table,
                $versionUid,
                3,
                null,
                1,
                'Vault secret of field "' . $fieldName . '" ' . $outcome . ': ' . $userMessage,
            );
        } catch (Throwable) {
            // Reporting must not stop the remaining candidates or the
            // duplication clone step that follows in postProcess.
        }
    }

    /**
     * Does any row of the table, soft-deleted rows and other versions
     * included, hold the identifier in this field? A soft-deleted row counts:
     * a cascade (a page, inline children, translations) and the publish of a
     * delete placeholder discard the versions of a record they only
     * soft-delete, and that record can come back from the recycler. A record
     * deleted by its own delete command has lost its secret in
     * processCmdmap_preProcess() already, unless another row that is not
     * soft-deleted, such as one of its versions, holds it (#596).
     */
    private function fieldHoldsIdentifier(string $table, string $fieldName, string $identifier): bool
    {
        $queryBuilder = $this->connectionPool->getQueryBuilderForTable($table);
        $queryBuilder->getRestrictions()->removeAll();
        $queryBuilder
            ->count('uid')
            ->from($table)
            ->where($queryBuilder->expr()->eq($fieldName, $queryBuilder->createNamedParameter($identifier)));

        $count = $queryBuilder->executeQuery()->fetchOne();

        return !is_numeric($count) || (int) $count > 0;
    }

    /**
     * Forget one duplicating command of this DataHandler.
     */
    private function endDuplicationCommand(DataHandler $dataHandler): void
    {
        $handlerId = spl_object_id($dataHandler);
        $remaining = ($this->duplicationCommands[$handlerId] ?? 0) - 1;

        if ($remaining > 0) {
            $this->duplicationCommands[$handlerId] = $remaining;

            return;
        }

        unset($this->duplicationCommands[$handlerId]);
    }

    /**
     * Decide whether a submitted vault field value is the nested pass of a
     * record duplication rather than a value a user entered.
     *
     * All three conditions must hold, and none of them is under the control of
     * a datamap caller:
     * - a duplicating command of THIS hook instance is currently running,
     * - the record is being created (`NEW…`), as every duplication does,
     * - the DataHandler is core's internal copy instance, which `getLocalTCE()`
     *   marks by disabling transformations.
     *
     * Array-shaped values are never duplication input: they are what the vault
     * FormEngine element submits.
     */
    private function isRecordDuplicationPass(mixed $value, string|int $id, ?DataHandler $dataHandler): bool
    {
        return $this->duplicationCommands !== []
            && !is_array($value)
            && is_string($id)
            && str_starts_with($id, 'NEW')
            && $dataHandler instanceof DataHandler
            && $dataHandler->dontProcessTransformations;
    }

    /**
     * Clone every vault secret of a source record into the record that was
     * duplicated from it.
     *
     * @param list<string> $vaultFields
     */
    private function cloneSecretsIntoDuplicate(
        Connection $connection,
        string $table,
        int $id,
        int $newId,
        array $vaultFields,
        DataHandler $dataHandler,
    ): void {
        $sourceRecord = $connection->select(
            $vaultFields,
            $table,
            ['uid' => $id],
        )->fetchAssociative();

        if ($sourceRecord === false) {
            return;
        }

        $updates = [];

        foreach ($vaultFields as $fieldName) {
            $sourceIdentifier = $sourceRecord[$fieldName] ?? '';
            if (!is_string($sourceIdentifier)) {
                continue;
            }

            if ($sourceIdentifier === '') {
                continue;
            }

            // The new record is a translation and this field is not
            // translatable: it holds the default-language record's identifier
            // on purpose. Cloning would fork the shared secret, so that
            // rotating the default record's credential would leave the
            // translation on the old one.
            if ($this->isSharedTranslationField($table, $fieldName, $newId)) {
                continue;
            }

            $sourceValue = null;

            try {
                // Get source secret
                $sourceValue = $this->vaultService->retrieve($sourceIdentifier);
                if ($sourceValue === null) {
                    // Not a skippable field: leaving the DataHandler-duplicated
                    // source identifier in place is precisely the outcome this
                    // method must prevent, so treat it as a copy failure.
                    throw SecretNotFoundException::forIdentifier($sourceIdentifier);
                }

                // Generate new UUID for copied record
                $newIdentifier = IdentifierValidator::generateUuid();

                // Store as new secret
                $this->vaultService->store($newIdentifier, $sourceValue, [
                    'metadata' => $this->recordLinkFactory->forField(
                        SecretRecordLink::SOURCE_RECORD_COPY,
                        $table,
                        $fieldName,
                        $newId,
                        ['copied_from' => $sourceIdentifier],
                    ),
                ]);

                // Track update for the copied record
                $updates[$fieldName] = $newIdentifier;
            } catch (Throwable $e) {
                // Fail closed across ALL vault fields: DataHandler has already
                // duplicated the source identifiers into the copy, so anything
                // short of clearing them leaves the copy sharing the SOURCE
                // record's secrets — rotating the copy would mutate the source,
                // deleting the copy would destroy the source's secret.
                $this->abandonCopiedSecrets(
                    $connection,
                    $table,
                    $newId,
                    $vaultFields,
                    $updates,
                    $fieldName,
                    $sourceIdentifier,
                    $e,
                    $dataHandler,
                );

                return;
            } finally {
                // Scrub the decrypted plaintext from memory (success or failure).
                if ($sourceValue !== null && $sourceValue !== '') {
                    sodium_memzero($sourceValue);
                }
            }
        }

        if ($updates !== []) {
            try {
                $connection->update($table, $updates, ['uid' => $newId]);
            } catch (Throwable $error) {
                $firstField       = array_key_first($updates);
                $sourceIdentifier = $sourceRecord[$firstField] ?? '';
                $this->abandonCopiedSecrets(
                    $connection,
                    $table,
                    $newId,
                    $vaultFields,
                    $updates,
                    $firstField,
                    is_string($sourceIdentifier) ? $sourceIdentifier : '',
                    $error,
                    $dataHandler,
                );
            }
        }
    }

    /**
     * Fail closed on a record delete whose vault cleanup did not fully succeed:
     * remember the cancellation for {@see processCmdmap()}, log the cause
     * server-side and tell the editor the record was preserved.
     *
     * Deleting the record while a secret survives would orphan that secret AND
     * hide the failed (possibly denied) vault delete behind an apparently
     * successful record removal.
     */
    private function cancelRecordDeletion(
        string $table,
        int $uid,
        string $fieldName,
        string $vaultIdentifier,
        Throwable $error,
        DataHandler $dataHandler,
        string $scopeNotice,
    ): void {
        $userMessage = $this->failureReporter->report($error, [
            'table'      => $table,
            'field'      => $fieldName,
            'uid'        => $uid,
            'identifier' => $vaultIdentifier,
            'operation'  => 'delete',
        ]);

        $this->deniedDeletions[$table][$uid] = true;

        /** @phpstan-ignore method.internal */
        $dataHandler->log(
            $table,
            $uid,
            3,
            null,
            1,
            'Vault error during delete for field "' . $fieldName . '": ' . $userMessage
            . ' The record was preserved. ' . $scopeNotice,
        );
    }

    /**
     * Undo a partially completed record copy.
     *
     * Deletes every secret already cloned for this copy and blanks EVERY vault
     * field of the copied record — not only the ones that were cloned, because
     * the untouched ones still carry the source identifiers DataHandler
     * duplicated. The copy therefore ends up with no secrets at all instead of
     * silently aliasing the source's.
     *
     * The failure is logged as a system error (`error = 2`), one level above
     * the per-field warning the previous implementation emitted: the editor now
     * has to re-enter the secrets of the copy, which is not a detail they may
     * miss in a flash-message list.
     *
     * @param list<string>          $vaultFields   every vault field of the table
     * @param array<string, string> $clonedUpdates field name => identifier of the secrets cloned so far
     */
    private function abandonCopiedSecrets(
        Connection $connection,
        string $table,
        int $newId,
        array $vaultFields,
        array $clonedUpdates,
        string $failedField,
        string $sourceIdentifier,
        Throwable $error,
        DataHandler $dataHandler,
    ): void {
        foreach ($clonedUpdates as $clonedField => $clonedIdentifier) {
            try {
                $this->vaultService->delete($clonedIdentifier, 'Record copy rolled back');
            } catch (Throwable $compensationError) {
                // The clone is orphaned rather than dangerous (nothing
                // references it any more) — record it for the administrator and
                // keep rolling back the remaining fields.
                $this->failureReporter->report($compensationError, [
                    'table'      => $table,
                    'field'      => $clonedField,
                    'uid'        => $newId,
                    'identifier' => $clonedIdentifier,
                    'operation'  => 'copy_rollback',
                ]);
            }
        }

        $blanked = $this->blankVaultFields($connection, $table, $newId, $vaultFields);

        $userMessage = $this->failureReporter->report($error, [
            'table'      => $table,
            'field'      => $failedField,
            'uid'        => $newId,
            'identifier' => $sourceIdentifier,
            'operation'  => 'copy',
        ]);

        /** @phpstan-ignore method.internal */
        $dataHandler->log(
            $table,
            $newId,
            1,
            null,
            2,
            'Vault error during copy for field "' . $failedField . '": ' . $userMessage
            . ($blanked
                ? ' No secret was copied; all vault fields of the new record were cleared and must be filled in again.'
                : ' No secret was copied, but clearing the vault fields of the new record FAILED — it may still'
                    . ' reference the secrets of the source record and needs manual review.'),
        );
    }

    /**
     * Clear every vault field of a record.
     *
     * Best-effort: if this write fails the copy keeps the source identifiers —
     * the caller's DataHandler log entry states which of the two end states was
     * reached. There is nothing better to fall back to; the copy exists either
     * way.
     *
     * @param list<string> $vaultFields
     *
     * @return bool True when the fields were cleared, false when the write failed
     */
    private function blankVaultFields(Connection $connection, string $table, int $uid, array $vaultFields): bool
    {
        if ($uid <= 0 || $vaultFields === []) {
            return false;
        }

        try {
            $connection->update($table, array_fill_keys($vaultFields, ''), ['uid' => $uid]);

            return true;
        } catch (Throwable) {
            return false;
        }
    }

    /**
     * The identifier a translation must hold for a vault field it shares with
     * its default-language record, or null when this is not such a case.
     *
     * In a workspace the default record is written to its version, which may
     * hold a secret of its own (#589); the translation, written to its own
     * version, shares that one. The translation points at the live default
     * record, so its version is looked up.
     *
     * @param array<string, mixed> $fieldArray
     */
    private function resolveSharedTranslationIdentifier(
        string $table,
        string $fieldName,
        string|int $id,
        array $fieldArray,
        ?DataHandler $dataHandler,
    ): ?string {
        if (!in_array($fieldName, $this->getTranslationSharedFields($table), true)) {
            return null;
        }

        $parentUid = $this->translationSharedSecretResolver->resolveParentUid($table, $id, $fieldArray);
        if ($parentUid <= 0) {
            return null;
        }

        $workspace     = $dataHandler instanceof DataHandler && !$this->bypassesWorkspace($dataHandler) ? $this->workspaceOf($dataHandler) : 0;
        $parentVersion = $workspace > 0 && $this->isWorkspaceAware($table)
            ? $this->workspaceVersionOf($table, $parentUid, $workspace)
            : null;
        $versionValue = $parentVersion[$fieldName] ?? null;

        return is_string($versionValue)
            ? $versionValue
            : $this->translationSharedSecretResolver->readColumn($table, $parentUid, $fieldName);
    }

    /**
     * A shared field of a translated record keeps the default-language
     * record's identifier, so a duplication must not clone it: the clone would
     * fork the shared secret.
     */
    private function isSharedTranslationField(string $table, string $fieldName, int $uid): bool
    {
        return in_array($fieldName, $this->getTranslationSharedFields($table), true)
            && $this->translationSharedSecretResolver->isTranslation($table, $uid);
    }

    /**
     * Whether a record other than $uid still references this secret in the same
     * field — a translation sharing its default record's secret, above all.
     */
    private function isIdentifierReferencedElsewhere(
        string $table,
        string $fieldName,
        string $identifier,
        int $uid,
    ): bool {
        return $this->translationSharedSecretResolver
            ->isValueReferencedElsewhere($table, $fieldName, $identifier, $uid);
    }

    /**
     * Vault fields of a table that translations share with the default-language
     * record, cached per table for the lifetime of this hook instance.
     *
     * @return list<string>
     */
    private function getTranslationSharedFields(string $table): array
    {
        return $this->sharedVaultFieldCache[$table]
            ??= $this->vaultFieldResolver->getTranslationSharedVaultFields($table);
    }

    /**
     * Decide whether the current backend user may write this vault field.
     *
     * Mirrors the FormEngine decision in
     * {@see \Netresearch\NrVault\Form\Element\VaultSecretElement}: that element
     * renders the input `readonly` when TSconfig denies `edit` OR sets
     * `readOnly`, so both settings mean "not writable" here as well. Both paths
     * ask the same {@see VaultFieldPermissionService}, which resolves
     * `vault.permissions` from the page-0 TSconfig regardless of the record's
     * page - so renderer and write path always see the same configuration.
     *
     * Without a backend user there is no TSconfig subject at all (CLI imports,
     * scheduler tasks): those callers keep their previous behaviour, the vault's
     * own ACL still governs the resulting store/rotate/delete.
     */
    private function isFieldWritable(string $table, string $fieldName): bool
    {
        $backendUser = $GLOBALS['BE_USER'] ?? null;
        if (!$backendUser instanceof BackendUserAuthentication) {
            return true;
        }

        return $this->fieldPermissionService->isAllowed($table, $fieldName, VaultFieldPermission::Edit)
            && !$this->fieldPermissionService->isReadOnly($table, $fieldName);
    }

    /**
     * Record a discarded vault field value in the DataHandler log.
     *
     * The entry is written with an error severity, so the backend surfaces it
     * as a flash message via `DataHandler::printLogErrorMessages()` - the editor
     * must not silently lose the value they typed.
     */
    private function logDeniedWrite(
        string $table,
        string|int $id,
        string $fieldName,
        ?DataHandler $dataHandler,
    ): void {
        if (!$dataHandler instanceof DataHandler) {
            return;
        }

        $uid = is_numeric($id) ? (int) $id : 0;

        /** @phpstan-ignore method.internal */
        $dataHandler->log(
            $table,
            $uid,
            $uid === 0 ? 1 : 2,
            null,
            1,
            'Vault field "' . $fieldName . '" is not editable for this user (TSconfig vault.permissions): the submitted value was discarded and the stored secret left unchanged.',
        );
    }

    /**
     * Log a failed lookup of the vault hooks on the DataHandler, with an error
     * severity so the editor sees it. Reporting itself must not stop the
     * remaining fields or commands.
     */
    private function logVaultLookupFailure(
        ?DataHandler $dataHandler,
        Throwable $error,
        string $table,
        int $uid,
        string $operation,
        string $outcome,
    ): void {
        try {
            $userMessage = $this->failureReporter->report($error, [
                'table'     => $table,
                'uid'       => $uid,
                'operation' => $operation,
            ]);

            /** @phpstan-ignore method.internal */
            $dataHandler?->log($table, $uid, 2, null, 1, 'Vault error: ' . $userMessage . ' ' . $outcome);
        } catch (Throwable) {
            // Reporting must not stop the remaining work.
        }
    }

    /**
     * Roll back a field value after a failed vault operation.
     *
     * For new secrets, clears the field (removes the dangling UUID).
     * For updates, keeps the existing identifier (the old secret still exists).
     */
    private function rollBackField(string $table, int $uid, string $fieldName, string $rollBackValue): void
    {
        if ($uid <= 0) {
            return;
        }

        try {
            $this->connectionPool
                ->getConnectionForTable($table)
                ->update($table, [$fieldName => $rollBackValue], ['uid' => $uid]);
        } catch (Exception) {
            // Best-effort rollback - if this also fails, the DataHandler log entry
            // from the caller already documents the problem
        }
    }

    /**
     * Get field names with vaultSecret renderType from TCA schema.
     *
     * Discovery is delegated to {@see VaultFieldResolver}; results are cached
     * per table for the lifetime of this hook instance.
     *
     * @return list<string>
     */
    private function getVaultFieldNames(string $table): array
    {
        return $this->vaultFieldCache[$table]
            ??= $this->vaultFieldResolver->getVaultFieldsForTable($table);
    }
}
