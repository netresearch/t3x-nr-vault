<?php

/*
 * Copyright (c) 2025-2026 Netresearch DTT GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Controller;

use Doctrine\DBAL\Exception as DbalException;
use Doctrine\DBAL\Schema\Column;
use Doctrine\DBAL\Schema\Table;
use Exception;
use Netresearch\NrVault\Domain\Dto\MigrationResult;
use Netresearch\NrVault\Domain\Dto\SecretRecordLink;
use Netresearch\NrVault\Exception\AccessDeniedException;
use Netresearch\NrVault\Exception\SecretNotFoundException;
use Netresearch\NrVault\Hook\RecordLinkFactoryInterface;
use Netresearch\NrVault\Security\VaultPermission;
use Netresearch\NrVault\Service\SecretDetectionService;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Utility\IdentifierValidator;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use TYPO3\CMS\Backend\Attribute\AsController;
use TYPO3\CMS\Backend\Routing\UriBuilder;
use TYPO3\CMS\Backend\Template\Components\ButtonBar;
use TYPO3\CMS\Backend\Template\ModuleTemplate;
use TYPO3\CMS\Backend\Template\ModuleTemplateFactory;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\Database\Query\Restriction\EndTimeRestriction;
use TYPO3\CMS\Core\Database\Query\Restriction\HiddenRestriction;
use TYPO3\CMS\Core\Database\Query\Restriction\StartTimeRestriction;
use TYPO3\CMS\Core\Http\RedirectResponse;
use TYPO3\CMS\Core\Imaging\IconFactory;
use TYPO3\CMS\Core\Imaging\IconSize;
use TYPO3\CMS\Core\Localization\LanguageService;
use TYPO3\CMS\Core\Messaging\FlashMessage;
use TYPO3\CMS\Core\Messaging\FlashMessageService;
use TYPO3\CMS\Core\Page\PageRenderer;
use TYPO3\CMS\Core\Type\ContextualFeedbackSeverity;

use function assert;
use function hash_equals;
use function implode;
use function in_array;
use function is_array;
use function is_bool;
use function is_int;
use function is_object;
use function is_string;
use function sprintf;
use function str_contains;

/**
 * Backend module controller for secret migration wizard.
 *
 * Provides a wizard interface for migrating plaintext secrets to the vault:
 * 1. Scan - Detect plaintext secrets in database and configuration
 * 2. Review - Review detected secrets and select which to migrate
 * 3. Configure - Set migration options (identifier pattern, ownership)
 * 4. Execute - Perform the migration
 * 5. Verify - Confirm migration success
 */
#[AsController]
final readonly class MigrationController
{
    private const MODULE_NAME = 'admin_vault_migration';

    private const ROW_MIGRATED = 'migrated';

    private const ROW_FAILED = 'failed';

    private const ROW_SKIPPED = 'skipped';

    private const ROW_IDENTIFIER_TAKEN = 'identifier_taken';

    private const UID_PLACEHOLDER = '{uid}';

    /**
     * Allowed actions for this controller.
     *
     * @var list<string>
     */
    private const ALLOWED_ACTIONS = ['index', 'scan', 'review', 'configure', 'execute', 'verify'];

    private const LL_PREFIX = 'LLL:EXT:nr_vault/Resources/Private/Language/locallang_mod.xlf:';

    private const LL_TABS_TAB = self::LL_PREFIX . 'mlang_tabs_tab';

    public function __construct(
        private ModuleTemplateFactory $moduleTemplateFactory,
        private SecretDetectionService $detectionService,
        private VaultServiceInterface $vaultService,
        private ConnectionPool $connectionPool,
        private UriBuilder $uriBuilder,
        private FlashMessageService $flashMessageService,
        private IconFactory $iconFactory,
        private PageRenderer $pageRenderer,
        private ModuleAccessGuard $accessGuard,
        private RecordLinkFactoryInterface $recordLinkFactory,
    ) {}

    /**
     * Main entry point - dispatches to action methods based on ?action= query param.
     *
     * The whole wizard sits behind `vault.configure`: its scan step produces a
     * map of exactly where plaintext credentials still sit in the database,
     * and its execute step moves values into the vault. One gate here covers
     * every dispatched step — the private actions are unreachable otherwise.
     */
    public function handleRequest(ServerRequestInterface $request): ResponseInterface
    {
        if (!$this->accessGuard->isGranted(VaultPermission::VaultConfigure)) {
            return $this->accessGuard->deniedResponse($request, VaultPermission::VaultConfigure);
        }

        $this->pageRenderer->addCssFile('EXT:nr_vault/Resources/Public/Css/backend.css');

        $queryParams = $request->getQueryParams();
        $action      = $queryParams['action'] ?? 'index';

        // Validate action
        if (!in_array($action, self::ALLOWED_ACTIONS, true)) {
            $action = 'index';
        }

        return match ($action) {
            'scan'      => $this->scanAction($request),
            'review'    => $this->reviewAction($request),
            'configure' => $this->configureAction($request),
            'execute'   => $this->executeAction($request),
            'verify'    => $this->verifyAction($request),
            default     => $this->indexAction($request),
        };
    }

    /**
     * Index action - shows intro page with "Start Scan" button.
     *
     * The scan is not run automatically to avoid slow page loads.
     */
    private function indexAction(ServerRequestInterface $request): ResponseInterface
    {
        $moduleTemplate = $this->moduleTemplateFactory->create($request);
        $moduleTemplate->makeDocHeaderModuleMenu();
        /** @phpstan-ignore function.alreadyNarrowedType (v14-only method, not available in v13) */
        if (method_exists($moduleTemplate->getDocHeaderComponent(), 'setShortcutContext')) {
            $moduleTemplate->getDocHeaderComponent()->setShortcutContext(
                routeIdentifier: self::MODULE_NAME,
                displayName: $this->getLanguageService()->sL(self::LL_TABS_TAB)
                    . ' - '
                    . $this->getLanguageService()->sL('LLL:EXT:nr_vault/Resources/Private/Language/locallang_mod.xlf:migration.title'),
            );
        }

        $moduleTemplate->setTitle(
            $this->getLanguageService()->sL(self::LL_TABS_TAB)
            . ' - '
            . $this->getLanguageService()->sL('LLL:EXT:nr_vault/Resources/Private/Language/locallang_mod.xlf:migration.title'),
        );

        return $moduleTemplate->renderResponse('Migration/Index');
    }

    /**
     * Step 1: Scan for plaintext secrets (explicitly triggered).
     */
    private function scanAction(ServerRequestInterface $request): ResponseInterface
    {
        $moduleTemplate = $this->moduleTemplateFactory->create($request);
        $moduleTemplate->makeDocHeaderModuleMenu();
        $this->addBackButton($moduleTemplate, 'index');

        $moduleTemplate->setTitle(
            $this->getLanguageService()->sL(self::LL_TABS_TAB)
            . ' - '
            . $this->getLanguageService()->sL('LLL:EXT:nr_vault/Resources/Private/Language/locallang_mod.xlf:migration.scan'),
        );

        // Perform the scan
        $secrets        = $this->detectionService->scan();
        $groupedSecrets = $this->detectionService->getDetectedSecretsBySeverity();
        $totalCount     = $this->detectionService->getDetectedSecretsCount();

        // Count by source
        $databaseCount = 0;
        $configCount   = 0;
        foreach ($secrets as $secret) {
            if ($secret->getSource() === 'database') {
                ++$databaseCount;
            } else {
                ++$configCount;
            }
        }

        $moduleTemplate->assignMultiple([
            'secrets'        => $secrets,
            'groupedSecrets' => $groupedSecrets,
            'totalCount'     => $totalCount,
            'databaseCount'  => $databaseCount,
            'configCount'    => $configCount,
        ]);

        return $moduleTemplate->renderResponse('Migration/Scan');
    }

    /**
     * Step 2: Review detected secrets and select which to migrate.
     */
    private function reviewAction(ServerRequestInterface $request): ResponseInterface
    {
        $moduleTemplate = $this->moduleTemplateFactory->create($request);
        $moduleTemplate->makeDocHeaderModuleMenu();
        $this->addBackButton($moduleTemplate, 'scan');

        $moduleTemplate->setTitle(
            $this->getLanguageService()->sL(self::LL_TABS_TAB)
            . ' - '
            . $this->getLanguageService()->sL('LLL:EXT:nr_vault/Resources/Private/Language/locallang_mod.xlf:migration.review'),
        );

        $queryParams    = $request->getQueryParams();
        $sourceFilter   = $queryParams['source'] ?? 'all';
        $severityFilter = $queryParams['severity'] ?? 'all';

        // Get previously scanned secrets
        $secrets = $this->detectionService->scan();

        // Filter secrets
        $filteredSecrets = [];
        foreach ($secrets as $key => $secret) {
            if ($sourceFilter !== 'all' && $secret->getSource() !== $sourceFilter) {
                continue;
            }

            if ($severityFilter !== 'all' && $secret->getSeverity()->value !== $severityFilter) {
                continue;
            }

            // Only database secrets can be migrated via wizard
            if ($secret->getSource() === 'database') {
                $filteredSecrets[$key] = $secret;
            }
        }

        $moduleTemplate->assignMultiple([
            'secrets'        => $filteredSecrets,
            'sourceFilter'   => $sourceFilter,
            'severityFilter' => $severityFilter,
        ]);

        return $moduleTemplate->renderResponse('Migration/Review');
    }

    /**
     * Step 3: Configure migration options.
     */
    private function configureAction(ServerRequestInterface $request): ResponseInterface
    {
        $moduleTemplate = $this->moduleTemplateFactory->create($request);
        $moduleTemplate->makeDocHeaderModuleMenu();
        $this->addBackButton($moduleTemplate, 'review');

        $moduleTemplate->setTitle(
            $this->getLanguageService()->sL(self::LL_TABS_TAB)
            . ' - '
            . $this->getLanguageService()->sL('LLL:EXT:nr_vault/Resources/Private/Language/locallang_mod.xlf:migration.configure'),
        );

        $parsedBody      = $request->getParsedBody();
        $parsedBodyArray = is_array($parsedBody) ? $parsedBody : [];
        $selectedSecrets = $parsedBodyArray['selected'] ?? [];

        $lang = $this->getLanguageService();

        if (!is_array($selectedSecrets) || $selectedSecrets === []) {
            $this->addFlashMessage(
                $lang->sL('LLL:EXT:nr_vault/Resources/Private/Language/locallang_mod.xlf:migration.noSecretsSelected'),
                $lang->sL('LLL:EXT:nr_vault/Resources/Private/Language/locallang_mod.xlf:migration.selectionRequired'),
                ContextualFeedbackSeverity::WARNING,
            );

            /** @phpstan-ignore new.internalClass, method.internalClass */
            return new RedirectResponse($this->buildUri('review'));
        }

        // Parse selected secrets (format: "table.column")
        $migrations = [];
        foreach ($selectedSecrets as $key) {
            $keyString = is_string($key) || is_numeric($key) ? (string) $key : '';
            if (preg_match('/^database:([^.]+)\.([^.]+)$/', $keyString, $matches)) {
                $table        = $matches[1];
                $column       = $matches[2];
                $migrations[] = [
                    'key'               => $key,
                    'table'             => $table,
                    'column'            => $column,
                    'identifierPattern' => "{$table}__{$column}__{uid}",
                ];
            }
        }

        $moduleTemplate->assignMultiple([
            'migrations' => $migrations,
        ]);

        return $moduleTemplate->renderResponse('Migration/Configure');
    }

    /**
     * Step 4: Execute the migration.
     */
    private function executeAction(ServerRequestInterface $request): ResponseInterface
    {
        $parsedBody          = $request->getParsedBody();
        $parsedBodyArray     = is_array($parsedBody) ? $parsedBody : [];
        $migrationsRaw       = $parsedBodyArray['migrations'] ?? [];
        $migrations          = is_array($migrationsRaw) ? $migrationsRaw : [];
        $clearOriginalsValue = $parsedBodyArray['clearOriginals'] ?? false;
        $clearOriginals      = (is_string($clearOriginalsValue) || is_int($clearOriginalsValue)) && (bool) $clearOriginalsValue;

        $guardResponse = $this->validateMigrationsRequest($migrations);
        if ($guardResponse instanceof ResponseInterface) {
            return $guardResponse;
        }

        $results       = [];
        $totalMigrated = 0;
        $totalFailed   = 0;

        foreach ($migrations as $migration) {
            $result = $this->processMigrationEntry($migration);
            if (!$result instanceof MigrationResult) {
                continue;
            }

            $results[] = $result->toArray();
            $totalMigrated += $result->migrated;
            $totalFailed += $result->failed;
        }

        $this->storeMigrationResults($results, $totalMigrated, $totalFailed, $clearOriginals);

        /** @phpstan-ignore new.internalClass, method.internalClass */
        return new RedirectResponse($this->buildUri('verify'));
    }

    /**
     * Validate that migrations were configured; returns a redirect response when invalid, null otherwise.
     *
     * @param array<mixed> $migrations
     */
    private function validateMigrationsRequest(array $migrations): ?ResponseInterface
    {
        if ($migrations !== []) {
            return null;
        }

        $lang = $this->getLanguageService();
        $this->addFlashMessage(
            $lang->sL('LLL:EXT:nr_vault/Resources/Private/Language/locallang_mod.xlf:migration.noMigrationsConfigured'),
            $lang->sL('LLL:EXT:nr_vault/Resources/Private/Language/locallang_mod.xlf:migration.configurationRequired'),
            ContextualFeedbackSeverity::ERROR,
        );

        /** @phpstan-ignore new.internalClass, method.internalClass */
        return new RedirectResponse($this->buildUri('scan'));
    }

    /**
     * Process a single migration entry; returns the migration result, or null when the entry is skipped.
     */
    private function processMigrationEntry(mixed $migration): ?MigrationResult
    {
        if (!is_array($migration)) {
            return null;
        }

        $tableVal             = $migration['table'] ?? '';
        $table                = is_string($tableVal) ? $tableVal : '';
        $columnVal            = $migration['column'] ?? '';
        $column               = is_string($columnVal) ? $columnVal : '';
        $identifierPatternVal = $migration['identifierPattern'] ?? '';
        $identifierPattern    = is_string($identifierPatternVal) ? $identifierPatternVal : '';
        if ($table === '') {
            return null;
        }

        if ($column === '') {
            return null;
        }

        if ($identifierPattern === '') {
            return null;
        }

        try {
            return $this->migrateColumn($table, $column, $identifierPattern);
        } catch (Exception $e) {
            return MigrationResult::error($table, $column, $e->getMessage());
        }
    }

    /**
     * Store migration results in the backend user session for the verify step.
     *
     * @param list<array<string, mixed>> $results
     */
    private function storeMigrationResults(
        array $results,
        int $totalMigrated,
        int $totalFailed,
        bool $clearOriginals,
    ): void {
        $beUser = $GLOBALS['BE_USER'] ?? null;
        if (is_object($beUser) && method_exists($beUser, 'setAndSaveSessionData')) {
            $beUser->setAndSaveSessionData('vault_migration_results', [
                'results'        => $results,
                'totalMigrated'  => $totalMigrated,
                'totalFailed'    => $totalFailed,
                'clearOriginals' => $clearOriginals,
            ]);
        }
    }

    /**
     * Step 5: Verify migration results.
     */
    private function verifyAction(ServerRequestInterface $request): ResponseInterface
    {
        $moduleTemplate = $this->moduleTemplateFactory->create($request);
        $moduleTemplate->makeDocHeaderModuleMenu();
        $this->addBackButton($moduleTemplate, 'index');

        $moduleTemplate->setTitle(
            $this->getLanguageService()->sL(self::LL_TABS_TAB)
            . ' - '
            . $this->getLanguageService()->sL('LLL:EXT:nr_vault/Resources/Private/Language/locallang_mod.xlf:migration.verify'),
        );

        // Get results from session
        $beUser      = $GLOBALS['BE_USER'] ?? null;
        $sessionData = [];
        if (is_object($beUser) && method_exists($beUser, 'getSessionData')) {
            $sessionDataRaw = $beUser->getSessionData('vault_migration_results');
            $sessionData    = is_array($sessionDataRaw) ? $sessionDataRaw : [];
        }

        $results           = is_array($sessionData['results'] ?? null) ? $sessionData['results'] : [];
        $totalMigratedVal  = $sessionData['totalMigrated'] ?? 0;
        $totalMigrated     = is_numeric($totalMigratedVal) ? (int) $totalMigratedVal : 0;
        $totalFailedVal    = $sessionData['totalFailed'] ?? 0;
        $totalFailed       = is_numeric($totalFailedVal) ? (int) $totalFailedVal : 0;
        $clearOriginalsVal = $sessionData['clearOriginals'] ?? false;
        $clearOriginals    = is_bool($clearOriginalsVal) ? $clearOriginalsVal : (bool) $clearOriginalsVal;

        // Clear session data
        if (is_object($beUser) && method_exists($beUser, 'setAndSaveSessionData')) {
            $beUser->setAndSaveSessionData('vault_migration_results', null);
        }

        $lang = $this->getLanguageService();

        if ($totalMigrated > 0) {
            $this->addFlashMessage(
                sprintf($lang->sL('LLL:EXT:nr_vault/Resources/Private/Language/locallang_mod.xlf:migration.success'), $totalMigrated),
                $lang->sL('LLL:EXT:nr_vault/Resources/Private/Language/locallang_mod.xlf:migration.complete'),
                ContextualFeedbackSeverity::OK,
            );
        }

        if ($totalFailed > 0) {
            $this->addFlashMessage(
                sprintf($lang->sL('LLL:EXT:nr_vault/Resources/Private/Language/locallang_mod.xlf:migration.failed'), $totalFailed),
                $lang->sL('LLL:EXT:nr_vault/Resources/Private/Language/locallang_mod.xlf:migration.errors'),
                ContextualFeedbackSeverity::WARNING,
            );
        }

        $moduleTemplate->assignMultiple([
            'results'        => $results,
            'totalMigrated'  => $totalMigrated,
            'totalFailed'    => $totalFailed,
            'clearOriginals' => $clearOriginals,
        ]);

        return $moduleTemplate->renderResponse('Migration/Verify');
    }

    /**
     * Migrate a single database column to the vault.
     */
    private function migrateColumn(
        string $table,
        string $column,
        string $identifierPattern,
    ): MigrationResult {
        $outcomes   = [self::ROW_MIGRATED => 0, self::ROW_SKIPPED => 0, self::ROW_FAILED => 0, self::ROW_IDENTIFIER_TAKEN => 0];
        $collisions = [];

        // Validate table and column names against database schema to prevent SQL injection
        $schemaError = $this->schemaError($table, $column);
        if ($schemaError !== null) {
            return MigrationResult::error($table, $column, $schemaError);
        }

        try {
            // Hidden and time-scheduled rows hold plaintext too (#595);
            // soft-deleted rows stay out, as in vault:migrate-field.
            $queryBuilder = $this->connectionPool->getQueryBuilderForTable($table);
            $restrictions = $queryBuilder->getRestrictions();
            $restrictions->removeByType(HiddenRestriction::class);
            $restrictions->removeByType(StartTimeRestriction::class);
            $restrictions->removeByType(EndTimeRestriction::class);
            $rows = $queryBuilder
                ->select('uid', $column)
                ->from($table)
                ->where(
                    $queryBuilder->expr()->isNotNull($column),
                    $queryBuilder->expr()->neq($column, $queryBuilder->createNamedParameter('')),
                )
                ->executeQuery()
                ->fetchAllAssociative();

            // Without {uid} every row resolves to the same identifier: each
            // store would overwrite the previous row's secret, and the record
            // link would name only the last row, so orphan cleanup could
            // delete a secret the other rows still hold.
            if (!str_contains($identifierPattern, self::UID_PLACEHOLDER) && $this->countRowsToMigrate($rows, $column, $identifierPattern) > 1) {
                return MigrationResult::error($table, $column, 'The identifier pattern must contain {uid} to migrate more than one row');
            }

            foreach ($rows as $row) {
                ['outcome' => $outcome, 'label' => $label] = $this->migrateRow($table, $column, $identifierPattern, $row);
                ++$outcomes[$outcome];

                if ($outcome === self::ROW_IDENTIFIER_TAKEN) {
                    $collisions[] = $label;
                }
            }
        } catch (DbalException $e) {
            return MigrationResult::error($table, $column, $e->getMessage());
        }

        return new MigrationResult(
            table: $table,
            column: $column,
            migrated: $outcomes[self::ROW_MIGRATED],
            failed: $outcomes[self::ROW_FAILED] + $outcomes[self::ROW_IDENTIFIER_TAKEN],
            skipped: $outcomes[self::ROW_SKIPPED],
            error: $collisions === [] ? null : 'Identifier already in use, row left unchanged: ' . implode(', ', $collisions),
        );
    }

    /**
     * Why the table or column cannot be migrated, or null when both exist in
     * the database schema.
     */
    private function schemaError(string $table, string $column): ?string
    {
        try {
            $schemaManager = $this->connectionPool
                ->getConnectionByName(ConnectionPool::DEFAULT_CONNECTION_NAME)
                ->createSchemaManager();
            $tableNames = array_map(
                static fn (Table $t): string => $t->getName(), /** @phpstan-ignore method.internalClass, method.deprecated (getObjectName() needs doctrine/dbal 4.3; TYPO3 13.4.0 allows 4.2) */
                $schemaManager->listTables(),
            );
            if (!in_array($table, $tableNames, true)) {
                return 'Invalid table name';
            }

            $columns = array_map(
                static fn (Column $col): string => $col->getName(), /** @phpstan-ignore method.internalClass, method.deprecated (getObjectName() needs doctrine/dbal 4.3; TYPO3 13.4.0 allows 4.2) */
                $schemaManager->listTableColumns($table),
            );

            return in_array($column, $columns, true) ? null : 'Invalid column name';
        } catch (DbalException) {
            return 'Schema validation failed';
        }
    }

    /**
     * Store one row's value under its identifier and write the identifier
     * into the column. A row that is migrated already is skipped: its value
     * is a vault identifier (UUID v7, `%vault(...)%`), or the identifier the
     * pattern gives this row, which an earlier run wrote. The pattern
     * identifier, `{table}__{column}__{uid}` by default, is no format
     * IdentifierValidator recognises, so without the second check a re-run
     * would take it for the row's plaintext (#594).
     *
     * @param array<string, mixed> $row
     *
     * @return array{outcome: self::ROW_*, label: string} the label names the identifier and uid
     */
    private function migrateRow(string $table, string $column, string $identifierPattern, array $row): array
    {
        $uidVal   = $row['uid'] ?? 0;
        $uid      = is_numeric($uidVal) ? (int) $uidVal : 0;
        $valueVal = $row[$column] ?? '';
        $value    = is_string($valueVal) ? $valueVal : '';

        $identifier = str_replace(self::UID_PLACEHOLDER, (string) $uid, $identifierPattern);
        $label      = sprintf('%s (uid %d)', $identifier, $uid);

        if (IdentifierValidator::looksLikeVaultIdentifier($value) || hash_equals($identifier, $value)) {
            return ['outcome' => self::ROW_SKIPPED, 'label' => $label];
        }

        try {
            // store() on an identifier that exists rotates that secret: its
            // value and record link would be replaced by this row's. Leave
            // the row and the secret alone.
            $outcome = self::ROW_IDENTIFIER_TAKEN;
            if (!$this->identifierIsTaken($identifier)) {
                $this->vaultService->store($identifier, $value, [
                    // A workspace version is linked through its live uid.
                    'metadata' => $this->recordLinkFactory->forField(SecretRecordLink::SOURCE_MIGRATION, $table, $column, $uid),
                ]);

                // The column now holds the vault identifier, not the original value.
                $updateBuilder = $this->connectionPool->getQueryBuilderForTable($table);
                $updateBuilder
                    ->update($table)
                    ->set($column, $identifier)
                    ->where($updateBuilder->expr()->eq('uid', $uid))
                    ->executeStatement();

                $outcome = self::ROW_MIGRATED;
            }
        } catch (Exception) {
            $outcome = self::ROW_FAILED;
        }

        return ['outcome' => $outcome, 'label' => $label];
    }

    /**
     * Does a secret, a disabled one included, already hold this identifier?
     * The lookup is the one store() classifies a write by. A secret the
     * migrating user may not read exists too.
     */
    private function identifierIsTaken(string $identifier): bool
    {
        try {
            $this->vaultService->getMetadata($identifier);

            return true;
        } catch (SecretNotFoundException) {
            return false;
        } catch (AccessDeniedException) {
            return true;
        }
    }

    /**
     * The rows migrateColumn() would store: those that are not migrated yet,
     * by the same test as migrateRow().
     *
     * @param list<array<string, mixed>> $rows
     */
    private function countRowsToMigrate(array $rows, string $column, string $identifierPattern): int
    {
        $count = 0;
        foreach ($rows as $row) {
            $uidVal = $row['uid'] ?? 0;
            $uid    = is_numeric($uidVal) ? (int) $uidVal : 0;
            $value  = $row[$column] ?? '';
            if (is_string($value)
                && !IdentifierValidator::looksLikeVaultIdentifier($value)
                && !hash_equals(str_replace(self::UID_PLACEHOLDER, (string) $uid, $identifierPattern), $value)) {
                ++$count;
            }
        }

        return $count;
    }

    /**
     * Build a URI for a migration action.
     *
     * Uses query param based routing like TYPO3 core modules (styleguide, reactions).
     */
    private function buildUri(string $action): string
    {
        return (string) $this->uriBuilder->buildUriFromRoute(
            self::MODULE_NAME,
            $action === 'scan' ? [] : ['action' => $action],
        );
    }

    /**
     * Add a flash message.
     */
    private function addFlashMessage(
        string $message,
        string $title,
        ContextualFeedbackSeverity $severity,
    ): void {
        $flashMessage = new FlashMessage($message, $title, $severity, true);
        $this->flashMessageService
            ->getMessageQueueByIdentifier()
            ->addMessage($flashMessage);
    }

    private function getLanguageService(): LanguageService
    {
        assert($GLOBALS['LANG'] instanceof LanguageService);

        return $GLOBALS['LANG'];
    }

    /**
     * Add a back button to the DocHeader.
     */
    private function addBackButton(
        ModuleTemplate $moduleTemplate,
        string $targetAction,
    ): void {
        $buttonBar  = $moduleTemplate->getDocHeaderComponent()->getButtonBar();
        $backButton = $buttonBar->makeLinkButton()
            ->setIcon($this->iconFactory->getIcon('actions-view-go-back', IconSize::SMALL))
            ->setTitle($this->getLanguageService()->sL('LLL:EXT:nr_vault/Resources/Private/Language/locallang_mod.xlf:action.back'))
            ->setHref($this->buildUri($targetAction));
        $buttonBar->addButton($backButton, ButtonBar::BUTTON_POSITION_LEFT, 1);
    }
}
