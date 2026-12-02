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
use Netresearch\NrVault\Exception\VaultException;
use Netresearch\NrVault\Hook\Dto\FlexFormPendingSecret;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Utility\IdentifierValidator;
use Netresearch\NrVault\Utility\TranslationSharedSecretResolver;
use RuntimeException;
use Throwable;
use TYPO3\CMS\Core\Configuration\FlexForm\FlexFormTools;
use TYPO3\CMS\Core\Database\Connection;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Information\Typo3Version;
use TYPO3\CMS\Core\Messaging\FlashMessage;
use TYPO3\CMS\Core\Messaging\FlashMessageService;
use TYPO3\CMS\Core\Schema\TcaSchema;
use TYPO3\CMS\Core\Schema\TcaSchemaFactory;
use TYPO3\CMS\Core\Type\ContextualFeedbackSeverity;
use TYPO3\CMS\Core\Utility\GeneralUtility;

use function array_key_exists;
use function array_keys;
use function in_array;
use function is_array;
use function is_int;
use function is_string;
use function sprintf;

/**
 * DataHandler hook for vault secrets in FlexForm fields.
 *
 * Processes FlexForm XML to detect and handle vault secret fields.
 * Works alongside the regular DataHandlerHook for standard TCA fields.
 *
 * Vault identifiers are UUIDs stored in the FlexForm XML.
 */
final class FlexFormVaultHook
{
    /**
     * The DataHandler commands that duplicate a record.
     *
     * Mirrors {@see DataHandlerHook::DUPLICATION_COMMANDS}: a FlexForm field is
     * duplicated by exactly the same commands, and its vault identifiers travel
     * inside the copied XML.
     */
    private const DUPLICATION_COMMANDS = ['copy', 'localize', 'copyToLanguage', 'inlineLocalizeSynchronize'];

    /** @var array<string, array<string|int, list<FlexFormPendingSecret>>> */
    private array $pendingFlexSecrets = [];

    /**
     * The DataHandler instances currently running a duplicating command, each
     * with the number of such commands in flight.
     *
     * @see DataHandlerHook::$duplicationCommands for why this is counted and
     *      why the command context — never the shape of the submitted value —
     *      is what the datamap pass keys on
     *
     * @var array<int, int> spl_object_id() of the DataHandler => commands in flight
     */
    private array $duplicationCommands = [];

    /**
     * Whether the datamap pass currently being processed writes a duplicated
     * record. Set for the duration of one `processDatamap_preProcessFieldArray()`
     * call instead of threaded through the FlexForm traversal.
     */
    private bool $inDuplicationPass = false;

    public function __construct(
        private readonly ConnectionPool $connectionPool,
        private readonly TcaSchemaFactory $tcaSchemaFactory,
        private readonly VaultServiceInterface $vaultService,
        private readonly FlexFormTools $flexFormTools,
        private readonly FlashMessageService $flashMessageService,
        private readonly VaultFailureReporter $failureReporter,
        private readonly TranslationSharedSecretResolver $translationSharedSecretResolver,
        private readonly RecordLinkFactoryInterface $recordLinkFactory,
    ) {}

    /**
     * Called before database operations.
     * Scans FlexForm fields for vault secrets.
     *
     * @param array<string, mixed> $fieldArray
     */
    public function processDatamap_preProcessFieldArray(// NOSONAR: TYPO3 DataHandler hook method name (fixed API contract)
        array &$fieldArray,
        string $table,
        string|int $id,
        ?DataHandler $dataHandler = null,
    ): void {
        if (!$this->tcaSchemaFactory->has($table)) {
            return;
        }

        $schema = $this->tcaSchemaFactory->get($table);

        $this->inDuplicationPass = $this->duplicationCommands !== []
            && is_string($id)
            && str_starts_with($id, 'NEW')
            && $dataHandler instanceof DataHandler
            && $dataHandler->dontProcessTransformations;

        try {
            $this->processFlexFields($fieldArray, $table, $id, $schema);
        } finally {
            $this->inDuplicationPass = false;
        }
    }

    /**
     * Called after database operations.
     * Stores vault secrets with the correct record UID for FlexForm fields.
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

        // Process pending FlexForm secrets
        $pendingForRecord = $this->pendingFlexSecrets[$table][$id] ?? [];

        foreach ($pendingForRecord as $secretData) {
            $this->storeFlexFormSecret($secretData, $table, $uid, $dataHandler);
        }

        // Clean up
        unset($this->pendingFlexSecrets[$table][$id]);
    }

    /**
     * Preflight and delete unshared vault references before Core hard-deletes a record.
     * Soft-delete/recycle keeps the secrets for record restoration.
     *
     * @param array<string, mixed> $recordToDelete
     */
    public function processCmdmap_deleteAction(
        // NOSONAR: TYPO3 DataHandler hook method name (fixed API contract)
        string $table,
        int $id,
        array $recordToDelete,
        bool &$recordWasDeleted,
        DataHandler $dataHandler,
    ): void {
        if (!$this->isHardDelete($table)) {
            return;
        }

        $flexFieldName    = '';
        $identifier       = null;
        $deletionsStarted = false;

        try {
            if (!$this->tcaSchemaFactory->has($table)) {
                return;
            }

            $selected = $this->selectDeletableFlexSecrets($table, $id, $recordToDelete, $flexFieldName, $identifier);

            foreach ($selected as $identifier => $flexFieldName) {
                // A delete may persist before a post-persistence event observer throws.
                $deletionsStarted = true;
                $this->vaultService->delete($identifier, 'Record deleted');
            }
        } catch (Throwable $error) {
            // Core must keep the record even if the reporter or editor log also fails.
            $recordWasDeleted = true;
            $this->reportFlexDeleteFailure(
                $error,
                $table,
                $id,
                $flexFieldName,
                $identifier,
                $deletionsStarted,
                $dataHandler,
            );
        }
    }

    /**
     * Preflight the FlexForm vault references of a record that is about to be
     * deleted, without deleting anything.
     *
     * For {@see DataHandlerHook}, which deletes the plain TCA vault secrets of
     * a record before core runs its delete and this hook's
     * {@see processCmdmap_deleteAction()}. Calling this first makes the
     * preflight record-wide: a FlexForm reference that would be refused, or
     * whose vault positions cannot be located, refuses the delete before the
     * first plain secret is gone. The selection is the one
     * processCmdmap_deleteAction() deletes from; a soft delete selects
     * nothing, because FlexForm secrets survive it.
     *
     * @param array<string, mixed> $record        The complete row; resolving the data structure needs its record-type columns
     * @param string               $flexFieldName Set to the FlexForm column being checked when the preflight fails
     * @param string|null          $identifier    Set to the reference being checked when the preflight fails
     *
     * @throws Throwable when a reference is refused or cannot be located
     */
    public function preflightRecordDeletion(
        string $table,
        int $id,
        array $record,
        string &$flexFieldName = '',
        ?string &$identifier = null,
    ): void {
        if (!$this->isHardDelete($table) || !$this->tcaSchemaFactory->has($table)) {
            return;
        }

        $this->selectDeletableFlexSecrets($table, $id, $record, $flexFieldName, $identifier);
    }

    /**
     * Called before a command is executed.
     *
     * Remembers that a duplicating command is running, which is the only signal
     * {@see processVaultSecretValue()} accepts for "this identifier was copied
     * here by DataHandler".
     *
     * `$pasteUpdate` is typed `mixed` because TYPO3 core reassigns its `false`
     * default to `$value['update']` (an array) on the localize / copy-to-
     * language path.
     */
    public function processCmdmap_preProcess(// NOSONAR: TYPO3 DataHandler hook method name (fixed API contract)
        string $command,
        string $table,
        string|int $id,
        mixed $value,
        DataHandler $dataHandler,
        mixed $pasteUpdate,
    ): void {
        if (in_array($command, self::DUPLICATION_COMMANDS, true)) {
            $handlerId                             = spl_object_id($dataHandler);
            $this->duplicationCommands[$handlerId] = ($this->duplicationCommands[$handlerId] ?? 0) + 1;
        }
    }

    /**
     * Called after a record was duplicated.
     * Gives every duplicated record its own clones of the source record's
     * FlexForm secrets.
     *
     * Like the TCA path, the command names one record while `copyMappingArray`
     * lists all of them — including inline children, which core duplicates
     * through `copyRecord_raw()` without running a single datamap hook, so
     * their XML still carries the source record's identifiers verbatim.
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
        if (!in_array($command, self::DUPLICATION_COMMANDS, true)) {
            return;
        }

        try {
            /** @phpstan-ignore property.internal */
            foreach ($dataHandler->copyMappingArray as $duplicatedTable => $idMap) {
                if (!is_string($duplicatedTable) || !is_array($idMap)) {
                    continue;
                }

                if (!$this->tcaSchemaFactory->has($duplicatedTable)) {
                    continue;
                }

                $schema         = $this->tcaSchemaFactory->get($duplicatedTable);
                $flexFieldNames = array_keys($this->getFlexFieldConfigurations($schema));
                if ($flexFieldNames === []) {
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

                    $this->cloneFlexSecretsIntoDuplicate(
                        $connection,
                        $duplicatedTable,
                        $schema,
                        $sourceUid,
                        $newUid,
                        $dataHandler,
                    );
                }
            }
        } finally {
            $handlerId = spl_object_id($dataHandler);
            $remaining = ($this->duplicationCommands[$handlerId] ?? 0) - 1;

            if ($remaining > 0) {
                $this->duplicationCommands[$handlerId] = $remaining;
            } else {
                unset($this->duplicationCommands[$handlerId]);
            }
        }
    }

    /**
     * The unique, existing, unshared vault references of a record's FlexForm
     * columns, each already through assertDeletable().
     *
     * $flexFieldName and $identifier track the column and reference being
     * processed, so a caller that catches the failure can report where it
     * happened.
     *
     * @param array<string, mixed> $record
     *
     * @return array<string, string> Identifier => first FlexForm column holding it
     */
    private function selectDeletableFlexSecrets(
        string $table,
        int $id,
        array $record,
        string &$flexFieldName,
        ?string &$identifier,
    ): array {
        $selected = $this->collectUnsharedFlexIdentifiers($table, $id, $record, $flexFieldName, $identifier);
        $this->dropAbsentFlexSecrets($selected, $flexFieldName, $identifier);

        foreach ($selected as $identifier => $flexFieldName) {
            $this->vaultService->assertDeletable($identifier);
        }

        return $selected;
    }

    /**
     * The vault references at configured positions of a record's FlexForm
     * columns, unique, without any identity that another live record shares.
     *
     * Sharing excludes the complete identity: once any column's occurrence is
     * shared, another occurrence in an unshared column cannot select it.
     *
     * @param array<string, mixed> $record
     *
     * @return array<string, string> Identifier => first FlexForm column holding it
     */
    private function collectUnsharedFlexIdentifiers(
        string $table,
        int $id,
        array $record,
        string &$flexFieldName,
        ?string &$identifier,
    ): array {
        $schema = $this->tcaSchemaFactory->get($table);
        /** @var array<string, string> $selected Identifier => first FlexForm column. */
        $selected = [];
        /** @var array<string, bool> $shared Identity-wide exclusions across FlexForm columns. */
        $shared = [];
        foreach ($this->getFlexFieldConfigurations($schema) as $flexFieldName => $fieldConfig) {
            $identifier = null;
            $xmlValue   = $record[$flexFieldName] ?? '';
            if (!is_string($xmlValue) || $xmlValue === '') {
                continue;
            }

            $candidates = $this->collectFlexVaultSecretIdentifiers(
                $xmlValue,
                $table,
                $flexFieldName,
                $fieldConfig,
                $record,
                $schema,
            );
            foreach ($candidates as $identifier) {
                if ($this->translationSharedSecretResolver->isIdentifierEmbeddedElsewhere(
                    $table,
                    $flexFieldName,
                    $identifier,
                    $id,
                )) {
                    $shared[$identifier] = true;
                    unset($selected[$identifier]);
                    continue;
                }

                if (!isset($shared[$identifier])) {
                    $selected[$identifier] ??= $flexFieldName;
                }
            }
        }

        return $selected;
    }

    /**
     * Drop the references whose secret is gone. A false `exists()` does not
     * establish absence: it reports availability, and disabled custody stays
     * administrable through `getMetadata()`. Only its SecretNotFoundException
     * excludes a reference; any other failure propagates.
     *
     * @param array<string, string> $selected Identifier => FlexForm column
     */
    private function dropAbsentFlexSecrets(array &$selected, string &$flexFieldName, ?string &$identifier): void
    {
        foreach ($selected as $identifier => $flexFieldName) {
            if ($this->vaultService->exists($identifier)) {
                continue;
            }

            try {
                // Disabled custody remains administrable without decrypting its value.
                $this->vaultService->getMetadata($identifier);
            } catch (SecretNotFoundException) {
                unset($selected[$identifier]);
            }
        }
    }

    /**
     * Process every FlexForm field of the submitted field array.
     *
     * @param array<string, mixed> $fieldArray
     */
    private function processFlexFields(
        array &$fieldArray,
        string $table,
        string|int $id,
        TcaSchema $schema,
    ): void {
        /** @var array<string, mixed>|null $recordRow */
        $recordRow = null;

        foreach ($schema->getFields() as $field) {
            $fieldConfig = $field->getConfiguration();

            // Check for FlexForm type fields
            $configType = $fieldConfig['type'] ?? '';
            if (!is_string($configType)) {
                continue;
            }

            if ($configType !== 'flex') {
                continue;
            }

            $fieldName = $field->getName();

            // Check if this FlexForm field is being saved
            if (!isset($fieldArray[$fieldName])) {
                continue;
            }

            if (!is_array($fieldArray[$fieldName])) {
                continue;
            }

            /** @var array<string, mixed> $flexData */
            $flexData = $fieldArray[$fieldName];
            // Resolved lazily: the record row is only needed once a FlexForm
            // field is actually part of the current save.
            $recordRow ??= $this->resolveRecordRow($table, $id, $fieldArray);
            // Process the FlexForm data array
            $this->processFlexFormData(
                $flexData,
                $table,
                $id,
                $fieldName,
                ['config' => $fieldConfig],
                $schema,
                $recordRow,
            );
            $fieldArray[$fieldName] = $flexData;
        }
    }

    /**
     * Clone the FlexForm secrets of a source record into the record duplicated
     * from it.
     *
     * The source XML, read through its data structure, is the map: every
     * element configured with renderType `vaultSecret` that holds the
     * identifier of an existing secret marks a position the duplicate must fill
     * with a clone. A UUID in any other element is ordinary content and stays
     * as it is, the same matcher the write and delete paths use. The
     * duplicate's own value at a vault position is either the source identifier
     * (core duplicated the XML verbatim) or empty (the datamap pass cleared
     * it) — any other value was produced by an ordinary write and is left
     * alone.
     */
    private function cloneFlexSecretsIntoDuplicate(
        Connection $connection,
        string $table,
        TcaSchema $schema,
        int $sourceUid,
        int $newUid,
        DataHandler $dataHandler,
    ): void {
        // Both rows in ONE query: issuing a second select() on the connection
        // that DataHandler just wrote through did not see the freshly inserted
        // copy, which silently skipped the clone.
        $rows = $this->readRows($table, [$sourceUid, $newUid]);

        $sourceRecord = $rows[$sourceUid] ?? null;
        $copiedRecord = $rows[$newUid] ?? null;

        if ($sourceRecord === null || $copiedRecord === null) {
            return;
        }

        $flexFieldConfigurations = $this->getFlexFieldConfigurations($schema);
        $flexFieldNames          = array_keys($flexFieldConfigurations);
        $sharedFlexFields        = $this->translationSharedFlexFields($table, $flexFieldNames);
        // Resolved once per duplicated record, and only when a shared column
        // exists at all: every other duplicate pays no query for it.
        $duplicateIsTranslation = $sharedFlexFields !== []
            && $this->translationSharedSecretResolver->isTranslation($table, $newUid);

        foreach ($flexFieldNames as $flexFieldName) {
            // The duplicate is a translation and this column is not
            // translatable: its XML holds the default-language record's
            // identifiers on purpose. Cloning would fork the shared secrets, so
            // that rotating the default record's credential would leave the
            // translation on the old one. A same-language copy is not a
            // translation, so it still gets its own clones.
            if ($duplicateIsTranslation && in_array($flexFieldName, $sharedFlexFields, true)) {
                continue;
            }

            $sourceXml = $sourceRecord[$flexFieldName] ?? '';
            $copyXml   = $copiedRecord[$flexFieldName] ?? '';
            if (!is_string($sourceXml) || !is_string($copyXml)) {
                continue;
            }

            if ($sourceXml === '' || $copyXml === '') {
                continue;
            }

            // xml2arrayProcess() rather than xml2array(): the latter memoizes
            // through the runtime cache, which a hook must not depend on.
            $sourceArray = GeneralUtility::xml2arrayProcess($sourceXml);
            $copyArray   = GeneralUtility::xml2arrayProcess($copyXml);
            if (!is_array($sourceArray) || !is_array($copyArray)) {
                continue;
            }

            // The cheap syntax scan first: a value without any identifier-shaped
            // string has no vault position and needs no data structure.
            if ($this->extractVaultIdentifiersFromXml($sourceXml) === []) {
                continue;
            }

            $dataStructure = $this->getFlexFormDataStructure(
                ['config' => $flexFieldConfigurations[$flexFieldName]],
                $table,
                $flexFieldName,
                $sourceRecord,
                $schema,
            );
            if ($dataStructure === null) {
                $this->reportUnlocatedCopyPositions($table, $flexFieldName, $newUid, $dataHandler);

                continue;
            }

            /** @var array<string, mixed> $sourceArray */
            $positions = $this->collectVaultSecretPositions($sourceArray, $dataStructure);
            if ($positions === []) {
                continue;
            }

            $this->cloneFlexField($connection, $table, $flexFieldName, $newUid, $positions, $copyArray, $copyXml, $dataHandler);
        }
    }

    /**
     * The FlexForm columns of a table that translations share with the
     * default-language record.
     *
     * @param list<string> $flexFieldNames
     *
     * @return list<string>
     */
    private function translationSharedFlexFields(string $table, array $flexFieldNames): array
    {
        $shared = [];

        foreach ($flexFieldNames as $flexFieldName) {
            if ($this->translationSharedSecretResolver->isSharedColumn($table, $flexFieldName)) {
                $shared[] = $flexFieldName;
            }
        }

        return $shared;
    }

    /**
     * Read the given records, indexed by uid.
     *
     * Whole rows, not just the FlexForm columns: resolving a FlexForm data
     * structure needs the record-type columns that select it.
     *
     * @param list<int> $uids
     *
     * @return array<int, array<string, mixed>>
     */
    private function readRows(string $table, array $uids): array
    {
        $queryBuilder = $this->connectionPool->getQueryBuilderForTable($table);
        $queryBuilder->getRestrictions()->removeAll();

        $rows = $queryBuilder
            ->select('*')
            ->from($table)
            ->where(
                $queryBuilder->expr()->in(
                    'uid',
                    $queryBuilder->createNamedParameter($uids, Connection::PARAM_INT_ARRAY),
                ),
            )
            ->executeQuery()
            ->fetchAllAssociative();

        $indexed = [];
        foreach ($rows as $row) {
            /** @var mixed $uid */
            $uid = $row['uid'] ?? null;
            if (!is_numeric($uid)) {
                continue;
            }

            $indexed[(int) $uid] = $row;
        }

        return $indexed;
    }

    /**
     * Clone one FlexForm column, including its final serialized link.
     *
     * A failed link can have persisted before throwing. Compensation therefore
     * clears every recognized position with an unconditional write, rather than
     * comparing with the stale copy XML. Clearing and clone cleanup remain
     * best-effort; the editor notice distinguishes cleared and uncertain state.
     *
     * @param list<array{path: list<string>, identifier: string}> $positions
     * @param array<array-key, mixed>                             $copyArray
     */
    private function cloneFlexField(
        Connection $connection,
        string $table,
        string $flexFieldName,
        int $newUid,
        array $positions,
        array $copyArray,
        string $copyXml,
        DataHandler $dataHandler,
    ): void {
        /** @var list<string> $clonedIdentifiers */
        $clonedIdentifiers = [];
        $sourceIdentifier  = $positions[0]['identifier'];

        try {
            foreach ($positions as $position) {
                $sourceIdentifier = $position['identifier'];
                $currentValue     = $this->valueAtPath($copyArray, $position['path']);
                if ($currentValue !== '' && $currentValue !== $sourceIdentifier) {
                    continue;
                }

                $secretValue = null;

                try {
                    $secretValue = $this->vaultService->retrieve($sourceIdentifier);
                    if ($secretValue === null) {
                        throw SecretNotFoundException::forIdentifier(
                            $sourceIdentifier,
                        );
                    }

                    $newIdentifier = IdentifierValidator::generateUuid();
                    $this->vaultService->store(
                        $newIdentifier,
                        $secretValue,
                        [
                            'metadata' => $this->recordLinkFactory->forFlexField(
                                SecretRecordLink::SOURCE_FLEXFORM_RECORD_COPY,
                                $table,
                                $flexFieldName,
                                $newUid,
                                ['copied_from' => $sourceIdentifier],
                            ),
                        ],
                    );
                    $clonedIdentifiers[] = $newIdentifier;
                    $this->setValueAtPath(
                        $copyArray,
                        $position['path'],
                        $newIdentifier,
                    );
                } finally {
                    if ($secretValue !== null && $secretValue !== '') {
                        sodium_memzero($secretValue);
                    }
                }
            }

            /** @phpstan-ignore method.internal */
            $newXml = $this->flexFormTools->flexArray2Xml($copyArray);
            if ($newXml !== $copyXml) {
                $connection->update(
                    $table,
                    [$flexFieldName => $newXml],
                    ['uid' => $newUid],
                );
            }
        } catch (Throwable $error) {
            $this->abandonFlexClones(
                $clonedIdentifiers,
                $table,
                $flexFieldName,
                $newUid,
            );
            foreach ($positions as $positionToClear) {
                $this->setValueAtPath($copyArray, $positionToClear['path'], '');
            }

            $blanked = false;

            try {
                /** @phpstan-ignore method.internal */
                $clearedXml = $this->flexFormTools->flexArray2Xml($copyArray);
                $connection->update(
                    $table,
                    [$flexFieldName => $clearedXml],
                    ['uid' => $newUid],
                );
                $blanked = true;
            } catch (Throwable $clearingError) {
                $this->failureReporter->report(
                    $clearingError,
                    [
                        'table'     => $table,
                        'flexField' => $flexFieldName,
                        'uid'       => $newUid,
                        'operation' => 'flexform_copy_clear',
                    ],
                );
            }

            $this->reportFlexCopyFailure(
                $error,
                $table,
                $flexFieldName,
                $newUid,
                $sourceIdentifier,
                $dataHandler,
                $blanked,
            );
        }
    }

    /**
     * Attempt deletion of the clones stored before a duplication failed.
     *
     * A failed clearing write can retain links even to already-deleted clones.
     * No whole-record rollback or always-unreferenced orphan is guaranteed.
     *
     * @param list<string> $clonedIdentifiers
     */
    private function abandonFlexClones(
        array $clonedIdentifiers,
        string $table,
        string $flexFieldName,
        int $newUid,
    ): void {
        foreach ($clonedIdentifiers as $clonedIdentifier) {
            try {
                $this->vaultService->delete(
                    $clonedIdentifier,
                    'Record copy rolled back',
                );
            } catch (Throwable $compensationError) {
                // Clearing has not completed yet. Its outcome determines
                // whether a surviving clone is unreferenced; report the
                // compensation failure and keep attempting cleanup.
                $this->failureReporter->report(
                    $compensationError,
                    [
                        'table'      => $table,
                        'flexField'  => $flexFieldName,
                        'uid'        => $newUid,
                        'identifier' => $clonedIdentifier,
                        'operation'  => 'flexform_copy_rollback',
                    ],
                );
            }
        }
    }

    /**
     * Tell the editor whether the failed copy column was cleared.
     */
    private function reportFlexCopyFailure(
        Throwable $error,
        string $table,
        string $flexFieldName,
        int $newUid,
        string $sourceIdentifier,
        DataHandler $dataHandler,
        bool $blanked,
    ): void {
        $userMessage = $this->failureReporter->report(
            $error,
            [
                'table'      => $table,
                'flexField'  => $flexFieldName,
                'uid'        => $newUid,
                'identifier' => $sourceIdentifier,
                'operation'  => 'flexform_copy',
            ],
        );

        /** @phpstan-ignore method.internal */
        $dataHandler->log(
            $table,
            $newUid,
            1,
            null,
            2,
            'Vault error during copy for FlexForm field "' . $flexFieldName . '": ' . $userMessage . ($blanked ? ' The copy failed; the vault positions of this FlexForm column were cleared and must be filled in again.' : ' Clearing the vault positions of this FlexForm column FAILED; the duplicate may still reference source or abandoned cloned secrets and needs manual review.'),
        );
    }

    /**
     * Tell the editor that a FlexForm column of a duplicate kept whatever
     * vault references core copied into it.
     *
     * Without its data structure the copy path cannot tell a vault position
     * from an ordinary element holding a UUID. Cloning or clearing every
     * identifier-shaped value would rewrite ordinary content, so nothing is
     * changed; the duplicate may still reference the source record's secrets.
     */
    private function reportUnlocatedCopyPositions(
        string $table,
        string $flexFieldName,
        int $newUid,
        DataHandler $dataHandler,
    ): void {
        $userMessage = $this->failureReporter->report(
            new RuntimeException(
                sprintf(
                    'The FlexForm data structure of %s.%s could not be resolved, so its vault secret positions cannot be located.',
                    $table,
                    $flexFieldName,
                ),
                1792483203,
            ),
            [
                'table'     => $table,
                'flexField' => $flexFieldName,
                'uid'       => $newUid,
                'operation' => 'flexform_copy',
            ],
        );

        /** @phpstan-ignore method.internal */
        $dataHandler->log(
            $table,
            $newUid,
            1,
            null,
            2,
            'Vault error during copy for FlexForm field "' . $flexFieldName . '": ' . $userMessage . ' Its vault positions could not be located, so no secret was cloned; the duplicate may still reference secrets of the source record and needs manual review.',
        );
    }

    /**
     * Every position of a parsed FlexForm value that its data structure
     * configures with renderType `vaultSecret` and that holds the identifier
     * of an existing secret, as the path of array keys leading to it.
     *
     * @param array<string, mixed> $flexData
     * @param array<string, mixed> $dataStructure
     *
     * @return list<array{path: list<string>, identifier: string}>
     */
    private function collectVaultSecretPositions(array $flexData, array $dataStructure): array
    {
        /** @var list<array{path: list<string>, identifier: string}> $positions */
        $positions = [];

        $this->walkVaultSecretElements(
            $flexData,
            $dataStructure,
            function (array &$fieldData, string $sheetName, string $fieldPath, array $keyPath) use (&$positions): void {
                $value = $fieldData['vDEF'] ?? null;
                if (!is_string($value) || !IdentifierValidator::looksLikeVaultIdentifier($value)) {
                    return;
                }

                if (!$this->vaultService->exists($value)) {
                    return;
                }

                $positions[] = ['path' => [...$keyPath, 'vDEF'], 'identifier' => $value];
            },
        );

        return $positions;
    }

    /**
     * The string value a path points at, or an empty string when the path does
     * not lead to one.
     *
     * @param array<array-key, mixed> $node
     * @param list<string>            $path
     */
    private function valueAtPath(array $node, array $path): string
    {
        $current = $node;

        foreach ($path as $key) {
            if (!is_array($current) || !array_key_exists($key, $current)) {
                return '';
            }

            $current = $current[$key];
        }

        return is_string($current) ? $current : '';
    }

    /**
     * Write a string value at a path, leaving the rest of the structure alone.
     *
     * @param array<array-key, mixed> $node
     * @param list<string>            $path
     */
    private function setValueAtPath(array &$node, array $path, string $value): void
    {
        $current = &$node;

        foreach ($path as $key) {
            if (!is_array($current)) {
                return;
            }

            if (!array_key_exists($key, $current)) {
                return;
            }

            $current = &$current[$key];
        }

        $current = $value;
    }

    /**
     * Process FlexForm data array to find vault fields.
     * Handles both flat FlexForm fields and section container elements.
     *
     * @param array<string, mixed> $data
     * @param array<string, mixed> $flexFieldConfig
     * @param array<string, mixed> $recordRow
     */
    private function processFlexFormData(
        array &$data,
        string $table,
        string|int $id,
        string $flexFieldName,
        array $flexFieldConfig,
        TcaSchema $schema,
        array $recordRow,
    ): void {
        $dataStructure = $this->getFlexFormDataStructure(
            $flexFieldConfig,
            $table,
            $flexFieldName,
            $recordRow,
            $schema,
        );
        if ($dataStructure === null) {
            $this->discardUnprocessedVaultPlaintext($data, $table, $id, $flexFieldName);

            return;
        }

        if (!is_array($data['data'] ?? null)) {
            return;
        }

        $this->walkVaultSecretElements(
            $data,
            $dataStructure,
            function (array &$fieldData, string $sheetName, string $fieldPath) use ($table, $id, $flexFieldName): void {
                $this->processVaultSecretValue(
                    $fieldData,
                    $table,
                    $id,
                    $flexFieldName,
                    $sheetName,
                    $fieldPath,
                );
            },
        );

        $this->discardUnprocessedVaultPlaintext($data, $table, $id, $flexFieldName);
    }

    /**
     * Visit every element of a FlexForm value that its data structure
     * configures with renderType `vaultSecret`, flat fields and section
     * container fields alike.
     *
     * The single matcher for "this position holds a vault secret": the write
     * path converts the visited values, the delete path collects them, and the
     * copy path collects their positions. The fourth visitor argument is the
     * path of array keys from `$data` to the visited element, which tells two
     * items of one section apart where `$fieldPath` names only the element.
     *
     * @param array<string, mixed>                                                                                         $data
     * @param array<string, mixed>                                                                                         $dataStructure
     * @param callable(array<mixed, mixed> &$fieldData, string $sheetName, string $fieldPath, list<string> $keyPath): void $visitor
     */
    private function walkVaultSecretElements(array &$data, array $dataStructure, callable $visitor): void
    {
        if (!is_array($data['data'] ?? null)) {
            return;
        }

        foreach ($data['data'] as $sheetName => &$sheetData) {
            if (!is_array($sheetData)) {
                continue;
            }

            /** @var array<string, mixed> $sheets */
            $sheets = $dataStructure['sheets'] ?? [];
            /** @var array{ROOT?: array{el?: array<string, mixed>}} $sheetConfig */
            $sheetConfig = is_array($sheets[$sheetName] ?? null) ? $sheets[$sheetName] : [];

            if (!is_array($sheetData['lDEF'] ?? null)) {
                continue;
            }

            $this->walkSheetFields($sheetData['lDEF'], $sheetConfig, (string) $sheetName, $visitor);
        }

        unset($sheetData);
    }

    /**
     * The per-sheet half of walkVaultSecretElements(): visit the vaultSecret
     * fields of one sheet's `lDEF` block, flat or inside a section container.
     * `$fields` is passed by reference so the visitor's changes reach `$data`.
     *
     * @param array<mixed, mixed>                                                                                          $fields
     * @param array{ROOT?: array{el?: array<string, mixed>}}                                                               $sheetConfig
     * @param callable(array<mixed, mixed> &$fieldData, string $sheetName, string $fieldPath, list<string> $keyPath): void $visitor
     */
    private function walkSheetFields(array &$fields, array $sheetConfig, string $sheetName, callable $visitor): void
    {
        foreach ($fields as $fieldPath => &$fieldData) {
            if (!is_array($fieldData)) {
                continue;
            }

            $fieldPathStr  = (string) $fieldPath;
            $elementConfig = $this->getFlexFormElementConfig($sheetConfig, $fieldPathStr);

            $configArray = $elementConfig['config'] ?? [];
            $renderType  = is_array($configArray) ? ($configArray['renderType'] ?? '') : '';
            $keyPath     = ['data', $sheetName, 'lDEF', $fieldPathStr];
            if (is_string($renderType) && $renderType === 'vaultSecret') {
                $visitor($fieldData, $sheetName, $fieldPathStr, $keyPath);

                continue;
            }

            // Check for section container with repeating elements
            $this->processSectionContainerFields(
                $fieldData,
                $sheetConfig,
                $sheetName,
                $fieldPathStr,
                $keyPath,
                $visitor,
            );
        }

        unset($fieldData);
    }

    /**
     * Process a single vault secret value from FlexForm data.
     *
     * @param array<mixed, mixed> $fieldData
     */
    private function processVaultSecretValue(
        array &$fieldData,
        string $table,
        string|int $id,
        string $flexFieldName,
        string $sheetName,
        string $fieldPath,
    ): void {
        $value = $fieldData['vDEF'] ?? '';

        // The nested pass of a record duplication: the value is the SOURCE
        // record's stored identifier, which only looks like a typed secret.
        // Clear it here and let processCmdmap_postProcess() clone the source
        // secret into the same position of the copied XML.
        if ($this->inDuplicationPass && !is_array($value)) {
            $fieldData['vDEF'] = '';

            return;
        }

        if (is_array($value)) {
            $rawSecretValue     = $value['value'] ?? $value[0] ?? '';
            $rawIdentifier      = $value['_vault_identifier'] ?? '';
            $rawChecksum        = $value['_vault_checksum'] ?? '';
            $secretValue        = is_string($rawSecretValue) || is_int($rawSecretValue) ? (string) $rawSecretValue : '';
            $existingIdentifier = is_string($rawIdentifier) ? $rawIdentifier : '';
            $originalChecksum   = is_string($rawChecksum) ? $rawChecksum : '';
        } else {
            $secretValue        = is_string($value) || is_int($value) ? (string) $value : '';
            $existingIdentifier = '';
            $originalChecksum   = '';
        }

        // A new plaintext value was entered: store it as a new secret or rotate
        // the existing one. See PendingSecretExtractor::extract() for the full
        // empty-value rationale — this mirrors it for FlexForm-embedded fields.
        if ($secretValue !== '') {
            $isNewSecret     = $existingIdentifier === '' || $originalChecksum === '';
            $vaultIdentifier = $isNewSecret ? IdentifierValidator::generateUuid() : $existingIdentifier;

            $this->pendingFlexSecrets[$table][$id][] = $isNewSecret
                ? FlexFormPendingSecret::createNew(
                    $flexFieldName,
                    $sheetName,
                    $fieldPath,
                    $secretValue,
                    $vaultIdentifier,
                )
                : FlexFormPendingSecret::createUpdate(
                    $flexFieldName,
                    $sheetName,
                    $fieldPath,
                    $secretValue,
                    $vaultIdentifier,
                    $originalChecksum,
                );

            $fieldData['vDEF'] = $vaultIdentifier;

            return;
        }

        // Empty value with the checksum still present: the field was left
        // untouched (the plaintext is never rendered into the form), so keep the
        // stored secret and collapse the submitted array back to its identifier
        // (issue #223 — a plain re-save must not wipe the key).
        if ($originalChecksum !== '') {
            $fieldData['vDEF'] = $existingIdentifier;

            return;
        }

        // Empty value and no checksum: the clear control blanked the checksum. An
        // identifier still present means the user explicitly cleared the field,
        // so delete the stored secret.
        if ($existingIdentifier !== '') {
            $this->pendingFlexSecrets[$table][$id][] = FlexFormPendingSecret::createUpdate(
                $flexFieldName,
                $sheetName,
                $fieldPath,
                '',
                $existingIdentifier,
                '',
            );

            $fieldData['vDEF'] = '';
        }
    }

    /**
     * Process section container fields to find vault secret fields in repeating elements.
     *
     * @param array<mixed, mixed>                                                                                          $fieldData
     * @param array<mixed, mixed>                                                                                          $sheetConfig
     * @param list<string>                                                                                                 $keyPath     Array keys from the FlexForm value to `$fieldData`
     * @param callable(array<mixed, mixed> &$fieldData, string $sheetName, string $fieldPath, list<string> $keyPath): void $visitor
     */
    private function processSectionContainerFields(
        array &$fieldData,
        array $sheetConfig,
        string $sheetName,
        string $fieldPath,
        array $keyPath,
        callable $visitor,
    ): void {
        if (!isset($fieldData['el']) || !is_array($fieldData['el'])) {
            return;
        }

        foreach ($fieldData['el'] as $sectionIndex => &$sectionItem) {
            if (!is_array($sectionItem)) {
                continue;
            }

            foreach ($sectionItem as $containerType => &$containerData) {
                if (!is_array($containerData)) {
                    continue;
                }

                if (!isset($containerData['el'])) {
                    continue;
                }

                if (!is_array($containerData['el'])) {
                    continue;
                }

                foreach ($containerData['el'] as $innerFieldName => &$innerFieldData) {
                    if (!is_array($innerFieldData)) {
                        continue;
                    }

                    /** @var array{ROOT?: array{el?: array<string, mixed>}} $typedSheetConfig */
                    $typedSheetConfig = $sheetConfig;
                    $elementConfig    = $this->getFlexFormElementConfig($typedSheetConfig, (string) $innerFieldName);
                    $innerConfigArray = $elementConfig['config'] ?? [];
                    $renderType       = is_array($innerConfigArray) ? ($innerConfigArray['renderType'] ?? '') : '';
                    if (!is_string($renderType)) {
                        continue;
                    }

                    if ($renderType !== 'vaultSecret') {
                        continue;
                    }

                    $visitor(
                        $innerFieldData,
                        $sheetName,
                        $fieldPath . '/' . $innerFieldName,
                        [...$keyPath, 'el', (string) $sectionIndex, (string) $containerType, 'el', (string) $innerFieldName],
                    );
                }

                unset($innerFieldData);
            }

            unset($containerData);
        }

        unset($sectionItem);
    }

    /**
     * Store a FlexForm vault secret.
     */
    private function storeFlexFormSecret(
        FlexFormPendingSecret $pending,
        string $table,
        int $uid,
        DataHandler $dataHandler,
    ): void {
        try {
            if ($pending->value === '') {
                // The identifier — not the checksum, which the clear control
                // blanks — is the reliable "a secret existed" signal (issue #223).
                if ($pending->identifier !== '') {
                    $this->vaultService->delete($pending->identifier, 'FlexForm field cleared');
                }
            } elseif ($pending->isNew) {
                $this->vaultService->store($pending->identifier, $pending->value, [
                    'metadata' => $this->recordLinkFactory->forFlexField(
                        SecretRecordLink::SOURCE_FLEXFORM_FIELD,
                        $table,
                        $pending->flexField,
                        $uid,
                        ['sheet' => $pending->sheet, 'fieldPath' => $pending->fieldPath],
                    ),
                ]);
            } else {
                $this->vaultService->rotate($pending->identifier, $pending->value, 'FlexForm field updated');
            }
        } catch (Throwable $e) {
            // One report for both channels: the flash message AND the
            // DataHandler log detail are replayed to the editor, so both must
            // carry the same correlation reference and neither the cause.
            $userMessage = $this->failureReporter->report($e, [
                'table'      => $table,
                'flexField'  => $pending->flexField,
                'fieldPath'  => $pending->fieldPath,
                'uid'        => $uid,
                'identifier' => $pending->identifier,
                'operation'  => 'flexform_field',
            ]);

            /** @phpstan-ignore method.internal */
            $dataHandler->log(
                $table,
                $uid,
                2,
                null,
                1,
                'Vault error for FlexForm field "' . $pending->fieldPath . '": ' . $userMessage,
            );

            $this->addFlashMessage(
                sprintf(
                    'Vault storage failed for FlexForm field "%s" on %s:%d: %s',
                    $pending->fieldPath,
                    $table,
                    $uid,
                    $userMessage,
                ),
                'Vault Error',
                ContextualFeedbackSeverity::ERROR,
            );
        }
    }

    /**
     * Add a flash message visible to the backend user.
     */
    private function addFlashMessage(
        string $message,
        string $title,
        ContextualFeedbackSeverity $severity,
    ): void {
        try {
            $flashMessage = new FlashMessage($message, $title, $severity, true);
            $this->flashMessageService
                ->getMessageQueueByIdentifier()
                ->addMessage($flashMessage);
        } catch (Exception) {
            // Flash message service may not be available in all contexts (e.g., CLI)
        }
    }

    /**
     * Get the FlexForm data structure.
     *
     * The table and field name identify the TCA column the data structure is
     * defined on, and the record row supplies the record type (CType /
     * list_type) that selects the concrete data structure. Passing empty
     * strings and the submitted FlexForm array instead makes the lookup fail on
     * every supported TYPO3 version, which used to silently disable the vault
     * handling below.
     *
     * @param array<string, mixed> $fieldConfig
     * @param array<string, mixed> $recordRow
     *
     * @return array<string, mixed>|null
     */
    private function getFlexFormDataStructure(
        array $fieldConfig,
        string $table,
        string $fieldName,
        array $recordRow,
        TcaSchema $schema,
    ): ?array {
        $schemaArguments = $this->dataStructureSchemaArguments($schema);

        try {
            $dataStructureIdentifier = $this->flexFormTools->getDataStructureIdentifier(
                $fieldConfig,
                $table,
                $fieldName,
                $recordRow,
                ...$schemaArguments,
            );

            /** @phpstan-ignore return.type */
            return $this->flexFormTools->parseDataStructureByIdentifier(
                $dataStructureIdentifier,
                ...$schemaArguments,
            );
        } catch (Exception) {
            return null;
        }
    }

    /**
     * Build the trailing schema argument for the FlexFormTools API.
     *
     * TYPO3 v14 requires a TcaSchema to resolve a data structure and throws
     * without it; the v13.4 signatures do not accept the argument at all. PHP
     * ignores surplus positional arguments, so it is only appended when the
     * running core knows about it.
     *
     * @return list<TcaSchema>
     */
    private function dataStructureSchemaArguments(TcaSchema $schema): array
    {
        return (new Typo3Version())->getMajorVersion() >= 14 ? [$schema] : [];
    }

    /**
     * Resolve the record row the FlexForm data structure lookup needs.
     *
     * The data structure of a FlexForm field is selected by the record type,
     * which is not necessarily part of the submitted field array on an update,
     * so the persisted row is loaded and the submitted values are layered on
     * top of it.
     *
     * @param array<string, mixed> $fieldArray
     *
     * @return array<string, mixed>
     */
    private function resolveRecordRow(string $table, string|int $id, array $fieldArray): array
    {
        $persistedRow = [];

        if (is_numeric($id) && (int) $id > 0) {
            try {
                $row = $this->connectionPool
                    ->getConnectionForTable($table)
                    ->select(['*'], $table, ['uid' => (int) $id])
                    ->fetchAssociative();

                if (is_array($row)) {
                    $persistedRow = $row;
                }
            } catch (Throwable) {
                // Without the persisted row the data structure lookup may fail;
                // the fail-closed handling then discards the plaintext.
            }
        }

        return array_merge($persistedRow, $fieldArray);
    }

    /**
     * Discard vault plaintext the data-structure driven pass did not convert
     * into a vault identifier.
     *
     * Without this, DataHandler serialises the submitted value verbatim into the
     * stored FlexForm XML — the secret would end up unencrypted in the record,
     * with no vault entry, no access control and no audit trail.
     *
     * @param array<string, mixed> $data
     */
    private function discardUnprocessedVaultPlaintext(
        array &$data,
        string $table,
        string|int $id,
        string $flexFieldName,
    ): void {
        if (!$this->stripVaultPlaintext($data)) {
            return;
        }

        $this->addFlashMessage(
            sprintf(
                'A vault secret submitted for FlexForm field "%s" on %s:%s was discarded because the'
                . ' field could not be resolved to a vault secret element. Storing it would have'
                . ' written the value unencrypted into the record.',
                $flexFieldName,
                $table,
                (string) $id,
            ),
            'Vault Error',
            ContextualFeedbackSeverity::ERROR,
        );
    }

    /**
     * Replace every submitted vault value that still carries plaintext with its
     * vault identifier, recursively. Values without plaintext are left as they
     * are.
     *
     * @template TKey of array-key
     *
     * @param array<TKey, mixed> $node
     *
     * @param-out array<TKey, mixed> $node
     *
     * @return bool True if at least one plaintext value was removed
     */
    private function stripVaultPlaintext(array &$node): bool
    {
        $stripped = false;

        foreach ($node as &$value) {
            if (!is_array($value)) {
                continue;
            }

            if ($this->carriesVaultPlaintext($value)) {
                /** @var mixed $rawIdentifier */
                $rawIdentifier = $value['_vault_identifier'] ?? '';
                $value         = is_string($rawIdentifier) && IdentifierValidator::looksLikeVaultIdentifier($rawIdentifier)
                    ? $rawIdentifier
                    : '';
                $stripped = true;

                continue;
            }

            if ($this->stripVaultPlaintext($value)) {
                $stripped = true;
            }
        }

        unset($value);

        return $stripped;
    }

    /**
     * Check whether a submitted value is a vault secret element submission that
     * still contains the plaintext.
     *
     * @param array<mixed, mixed> $value
     */
    private function carriesVaultPlaintext(array $value): bool
    {
        if (!array_key_exists('_vault_identifier', $value) && !array_key_exists('_vault_checksum', $value)) {
            return false;
        }

        /** @var mixed $rawSecretValue */
        $rawSecretValue = $value['value'] ?? $value[0] ?? '';

        return (is_string($rawSecretValue) || is_int($rawSecretValue)) && (string) $rawSecretValue !== '';
    }

    /**
     * Get FlexForm element configuration from sheet config.
     * Handles both flat fields and section container elements.
     *
     * @param array<mixed> $sheetConfig
     *
     * @return array<mixed>
     */
    private function getFlexFormElementConfig(array $sheetConfig, string $fieldPath): array
    {
        $root     = $sheetConfig['ROOT'] ?? [];
        $elements = is_array($root) ? ($root['el'] ?? []) : [];
        if (!is_array($elements)) {
            return [];
        }

        if (isset($elements[$fieldPath]) && is_array($elements[$fieldPath])) {
            return $elements[$fieldPath];
        }

        // Search in section container elements for repeating fields
        foreach ($elements as $element) {
            if (!is_array($element)) {
                continue;
            }

            /** @var mixed $elementConfig */
            $elementConfig = $element['config'] ?? [];
            $sectionFlag   = $element['section'] ?? (is_array($elementConfig) ? ($elementConfig['section'] ?? null) : null);
            if ($sectionFlag !== 1 && $sectionFlag !== '1') {
                continue;
            }

            $containerEl = $element['el'] ?? [];
            if (!is_array($containerEl)) {
                continue;
            }

            foreach ($containerEl as $container) {
                if (!is_array($container)) {
                    continue;
                }

                $innerEl = $container['el'] ?? [];
                if (!is_array($innerEl)) {
                    continue;
                }

                if (isset($innerEl[$fieldPath]) && is_array($innerEl[$fieldPath])) {
                    return $innerEl[$fieldPath];
                }
            }
        }

        return [];
    }

    /**
     * The vault identifiers a stored FlexForm value holds at positions its data
     * structure configures with renderType `vaultSecret`, unique, in document
     * order.
     *
     * A UUID in any other element is ordinary content and never a delete
     * candidate. The cheap syntax scan runs first, so a value without any
     * identifier-shaped string never needs its data structure. Once such a
     * string exists, a data structure or XML that cannot be resolved throws:
     * "could not locate the vault positions" must cancel the delete rather
     * than read as "this column has no vault positions".
     *
     * @param array<string, mixed> $fieldConfig
     * @param array<string, mixed> $recordRow
     *
     * @return list<string>
     */
    private function collectFlexVaultSecretIdentifiers(
        string $xml,
        string $table,
        string $flexFieldName,
        array $fieldConfig,
        array $recordRow,
        TcaSchema $schema,
    ): array {
        if ($this->extractVaultIdentifiersFromXml($xml) === []) {
            return [];
        }

        $dataStructure = $this->getFlexFormDataStructure(
            ['config' => $fieldConfig],
            $table,
            $flexFieldName,
            $recordRow,
            $schema,
        );
        if ($dataStructure === null) {
            throw new VaultException(
                sprintf(
                    'The FlexForm data structure of %s.%s could not be resolved, so its vault secret positions cannot be located.',
                    $table,
                    $flexFieldName,
                ),
                1792483201,
            );
        }

        // xml2arrayProcess() rather than xml2array(): the latter memoizes
        // through the runtime cache, which a hook must not depend on.
        $flexData = GeneralUtility::xml2arrayProcess($xml);
        if (!is_array($flexData)) {
            throw new VaultException(
                sprintf(
                    'The FlexForm value of %s.%s could not be parsed, so its vault secret positions cannot be located.',
                    $table,
                    $flexFieldName,
                ),
                1792483202,
            );
        }

        /** @var list<string> $identifiers */
        $identifiers = [];
        /** @var array<string, mixed> $flexData */
        $this->walkVaultSecretElements(
            $flexData,
            $dataStructure,
            static function (array &$fieldData) use (&$identifiers): void {
                $value = $fieldData['vDEF'] ?? null;
                if (!is_string($value) || !IdentifierValidator::looksLikeVaultIdentifier($value)) {
                    return;
                }

                if (!in_array($value, $identifiers, true)) {
                    $identifiers[] = $value;
                }
            },
        );

        return $identifiers;
    }

    /**
     * Extract unique UUID candidates using the existing syntax recognition.
     * Only a gate: it decides whether a stored value needs its data structure.
     *
     * @return list<string>
     */
    private function extractVaultIdentifiersFromXml(string $xml): array
    {
        $identifiers = [];

        // Match any UUID format (v1-v7), not just v7
        if (preg_match_all(
            '/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i',
            $xml,
            $matches,
        )) {
            foreach ($matches[0] as $match) {
                if (IdentifierValidator::looksLikeVaultIdentifier($match)) {
                    $identifiers[] = $match;
                }
            }
        }

        return array_values(array_unique($identifiers));
    }

    /**
     * The FlexForm columns of a schema with their TCA configuration.
     *
     * @return array<string, array<string, mixed>>
     */
    private function getFlexFieldConfigurations(TcaSchema $schema): array
    {
        $flexFields = [];

        foreach ($schema->getFields() as $field) {
            /** @var array<string, mixed> $fieldConfig */
            $fieldConfig = $field->getConfiguration();
            $configType  = $fieldConfig['type'] ?? '';
            if (is_string($configType) && $configType === 'flex') {
                $flexFields[$field->getName()] = $fieldConfig;
            }
        }

        return $flexFields;
    }

    /**
     * Check if the current delete operation is a hard delete (not soft-delete).
     */
    private function isHardDelete(string $table): bool
    {
        /** @var array<string, array{ctrl?: array{delete?: string}}> $tca */
        $tca         = $GLOBALS['TCA'] ?? [];
        $deleteField = $tca[$table]['ctrl']['delete'] ?? null;

        return !is_string($deleteField) || $deleteField === '';
    }

    private function reportFlexDeleteFailure(
        Throwable $error,
        string $table,
        int $id,
        string $flexFieldName,
        ?string $identifier,
        bool $deletionsStarted,
        DataHandler $dataHandler,
    ): void {
        $userMessage = $this->failureReporter->report(
            $error,
            [
                'table'      => $table,
                'flexField'  => $flexFieldName,
                'uid'        => $id,
                'identifier' => $identifier,
                'operation'  => 'flexform_delete',
            ],
        );
        if ($deletionsStarted) {
            $userMessage .= ' Secrets may already have been deleted and cannot be restored automatically.';
        }

        /** @phpstan-ignore method.internal */
        $dataHandler->log(
            $table,
            $id,
            3,
            null,
            1,
            'Vault error during delete for FlexForm field: ' . $userMessage,
        );
    }
}
