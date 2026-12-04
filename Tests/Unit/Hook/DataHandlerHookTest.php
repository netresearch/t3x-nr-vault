<?php

/*
 * Copyright (c) 2025-2026 Netresearch DTT GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Hook;

use Doctrine\DBAL\Result;
use Error;
use Netresearch\NrVault\Exception\SecretNotFoundException;
use Netresearch\NrVault\Exception\VaultException;
use Netresearch\NrVault\Hook\DataHandlerHook;
use Netresearch\NrVault\Hook\FlexFormVaultHook;
use Netresearch\NrVault\Hook\PendingSecretExtractor;
use Netresearch\NrVault\Hook\PendingSecretPersister;
use Netresearch\NrVault\Hook\RecordLinkFactory;
use Netresearch\NrVault\Hook\RecordLinkFactoryInterface;
use Netresearch\NrVault\Hook\VaultFailureReporter;
use Netresearch\NrVault\Service\VaultFieldPermissionService;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Tests\Unit\TestCase;
use Netresearch\NrVault\Utility\IdentifierValidator;
use Netresearch\NrVault\Utility\TranslationSharedSecretResolver;
use Netresearch\NrVault\Utility\VaultFieldResolver;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\MockObject\MockObject;
use Psr\Log\LoggerInterface;
use ReflectionClass;
use RuntimeException;
use stdClass;
use Stringable;
use Throwable;
use TYPO3\CMS\Core\Authentication\BackendUserAuthentication;
use TYPO3\CMS\Core\Configuration\FlexForm\FlexFormTools;
use TYPO3\CMS\Core\Database\Connection;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\Database\Query\QueryBuilder;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Information\Typo3Version;
use TYPO3\CMS\Core\Messaging\FlashMessageQueue;
use TYPO3\CMS\Core\Messaging\FlashMessageService;
use TYPO3\CMS\Core\Schema\TcaSchemaFactory;

use function array_keys;
use function array_slice;
use function array_values;
use function count;
use function sprintf;

#[CoversClass(DataHandlerHook::class)]
#[AllowMockObjectsWithoutExpectations]
final class DataHandlerHookTest extends TestCase
{
    private const UUID_PATTERN = '/^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i';

    private const EXISTING_UUID = '01937b6e-4b6c-7abc-8def-0123456789ab';

    private const SECOND_UUID = '01937b6e-4b6c-7abc-8def-0123456789ac';

    private const THIRD_UUID = '01937b6e-4b6c-7abc-8def-0123456789ad';

    /** A workspace version row of tx_test:7 that holds EXISTING_UUID. */
    private const VERSION_ROW = ['uid' => 7, 't3ver_wsid' => 1, 'api_key' => self::EXISTING_UUID];

    /** The live row tx_test:7. */
    private const LIVE_ROW = ['uid' => 7, 't3ver_wsid' => 0, 'api_key' => self::EXISTING_UUID];

    private const RETRIEVE_FAILED = 'Retrieve failed';

    private const TEST_TITLE = 'Test Title';

    private const STORAGE_FAILED = 'Storage failed';

    protected bool $resetSingletonInstances = true;

    protected TcaSchemaFactory&MockObject $tcaSchemaFactory;

    private DataHandlerHook $subject;

    private VaultServiceInterface&MockObject $vaultService;

    private DataHandler&MockObject $dataHandler;

    private ConnectionPool&MockObject $connectionPool;

    private FlashMessageService&MockObject $flashMessageService;

    private LoggerInterface&MockObject $failureLogger;

    /** @var array{BE_USER: mixed, TCA: mixed} */
    private array $savedGlobals;

    protected function setUp(): void
    {
        parent::setUp();

        $this->savedGlobals = [
            'BE_USER' => $GLOBALS['BE_USER'] ?? null,
            'TCA'     => $GLOBALS['TCA'] ?? null,
        ];

        $this->connectionPool      = $this->createMock(ConnectionPool::class);
        $this->tcaSchemaFactory    = $this->createMock(TcaSchemaFactory::class);
        $this->vaultService        = $this->createMock(VaultServiceInterface::class);
        $this->flashMessageService = $this->createMock(FlashMessageService::class);
        $this->dataHandler         = $this->createMock(DataHandler::class);

        // The hook's collaborators are pure extracted logic: hookWith() wires
        // them for real so the vault-service, flash-message and rollback
        // expectations exercise the actual decision pipeline rather than mock
        // theatre.
        $this->failureLogger = $this->createMock(LoggerInterface::class);

        $this->subject = $this->hookWith(new RecordLinkFactory($this->connectionPool, $this->tcaSchemaFactory));
    }

    protected function tearDown(): void
    {
        foreach ($this->savedGlobals as $name => $value) {
            if ($value === null) {
                unset($GLOBALS[$name]);
            } else {
                $GLOBALS[$name] = $value;
            }
        }

        parent::tearDown();
    }

    #[Test]
    public function preProcessFieldArrayIgnoresFieldsWithoutVaultRenderType(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'title' => ['type' => 'input'],
        ]);

        $fieldArray = ['title' => self::TEST_TITLE];

        $this->subject->processDatamap_preProcessFieldArray(
            $fieldArray,
            'tx_test',
            1,
        );

        self::assertSame(['title' => self::TEST_TITLE], $fieldArray);
    }

    #[Test]
    public function preProcessFieldArrayGeneratesUuidForNewSecret(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key' => ['type' => 'input', 'renderType' => 'vaultSecret'],
        ]);

        $fieldArray = [
            'api_key' => [
                'value'             => 'my-secret-key',
                '_vault_identifier' => '',
                '_vault_checksum'   => '',
            ],
        ];

        $this->subject->processDatamap_preProcessFieldArray(
            $fieldArray,
            'tx_test',
            1,
        );

        // Value should be replaced with a UUID
        self::assertMatchesRegularExpression(self::UUID_PATTERN, $fieldArray['api_key']);
    }

    #[Test]
    public function preProcessFieldArrayKeepsExistingUuidForUpdate(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key' => ['type' => 'input', 'renderType' => 'vaultSecret'],
        ]);

        $existingUuid = self::EXISTING_UUID;
        $fieldArray   = [
            'api_key' => [
                'value'             => 'updated-secret',
                '_vault_identifier' => $existingUuid,
                '_vault_checksum'   => 'existing-checksum',
            ],
        ];

        $this->subject->processDatamap_preProcessFieldArray(
            $fieldArray,
            'tx_test',
            42,
        );

        // Should keep existing UUID
        self::assertSame($existingUuid, $fieldArray['api_key']);
    }

    #[Test]
    public function preProcessFieldArrayHandlesStringValue(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key' => ['type' => 'input', 'renderType' => 'vaultSecret'],
        ]);

        $fieldArray = ['api_key' => 'direct-string-value'];

        $this->subject->processDatamap_preProcessFieldArray(
            $fieldArray,
            'tx_test',
            1,
        );

        // Should generate UUID for string value
        self::assertMatchesRegularExpression(self::UUID_PATTERN, $fieldArray['api_key']);
    }

    #[Test]
    public function preProcessFieldArrayRemovesEmptyValueWithNoChecksum(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key' => ['type' => 'input', 'renderType' => 'vaultSecret'],
        ]);

        $fieldArray = [
            'api_key' => [
                'value'             => '',
                '_vault_identifier' => '',
                '_vault_checksum'   => '',
            ],
        ];

        $this->subject->processDatamap_preProcessFieldArray(
            $fieldArray,
            'tx_test',
            1,
        );

        // Empty values with no checksum should be removed entirely
        self::assertArrayNotHasKey('api_key', $fieldArray);
    }

    #[Test]
    public function afterDatabaseOperationsStoresNewSecret(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key' => ['type' => 'input', 'renderType' => 'vaultSecret'],
        ]);

        // Setup pending secrets via preProcess
        $fieldArray = [
            'api_key' => [
                'value'             => 'new-secret',
                '_vault_identifier' => '',
                '_vault_checksum'   => '',
            ],
        ];

        $this->subject->processDatamap_preProcessFieldArray(
            $fieldArray,
            'tx_test',
            'NEW123',
        );

        // Mock substitution of NEW id
        $this->dataHandler->substNEWwithIDs = ['NEW123' => 42];

        $this->vaultService
            ->expects(self::once())
            ->method('store')
            ->with(
                self::matchesRegularExpression(self::UUID_PATTERN),
                'new-secret',
                // The record link goes under `metadata`, the only key the
                // service stores (#565).
                [
                    'metadata' => [
                        'source' => 'tca_field',
                        'table'  => 'tx_test',
                        'field'  => 'api_key',
                        'uid'    => 42,
                    ],
                ],
            );

        $this->subject->processDatamap_afterDatabaseOperations(
            'new',
            'tx_test',
            'NEW123',
            $fieldArray,
            $this->dataHandler,
        );
    }

    /**
     * Only a new secret needs a record link. A rotate or clear must not run
     * the live-uid lookup, a query that could fail the save (#565).
     */
    #[Test]
    public function aRotateBuildsNoRecordLink(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key' => ['type' => 'input', 'renderType' => 'vaultSecret'],
        ]);
        $recordLinkFactory = $this->createMock(RecordLinkFactoryInterface::class);
        $recordLinkFactory->expects(self::never())->method('forField');
        $subject = $this->hookWith($recordLinkFactory);

        $fieldArray = [
            'api_key' => [
                'value'             => 'updated-secret',
                '_vault_identifier' => self::EXISTING_UUID,
                '_vault_checksum'   => 'existing-checksum',
            ],
        ];
        $subject->processDatamap_preProcessFieldArray($fieldArray, 'tx_test', 42);
        $this->vaultService->expects(self::once())->method('rotate');

        $subject->processDatamap_afterDatabaseOperations('update', 'tx_test', 42, $fieldArray, $this->dataHandler);
    }

    /**
     * A record link that cannot be built is a vault error of that field, with
     * the rollback and the log entry every other store failure gets; it does
     * not escape the hook and abort the save.
     */
    #[Test]
    public function aRecordLinkThatCannotBeBuiltIsAVaultErrorOfTheField(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key' => ['type' => 'input', 'renderType' => 'vaultSecret'],
        ]);
        $recordLinkFactory = $this->createMock(RecordLinkFactoryInterface::class);
        $recordLinkFactory->method('forField')->willThrowException(new RuntimeException('lookup failed', 1795100001));
        $subject = $this->hookWith($recordLinkFactory);

        $fieldArray = [
            'api_key' => [
                'value'             => 'new-secret',
                '_vault_identifier' => '',
                '_vault_checksum'   => '',
            ],
        ];
        $subject->processDatamap_preProcessFieldArray($fieldArray, 'tx_test', 'NEW123');
        $this->dataHandler->substNEWwithIDs = ['NEW123' => 42];
        $this->vaultService->expects(self::never())->method('store');
        $this->dataHandler->expects(self::once())->method('log')
            ->with('tx_test', 42, 1, null, 1, self::stringContains('Vault error for field "api_key"'));

        $subject->processDatamap_afterDatabaseOperations('new', 'tx_test', 'NEW123', $fieldArray, $this->dataHandler);
    }

    #[Test]
    public function afterDatabaseOperationsRotatesExistingSecret(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key' => ['type' => 'input', 'renderType' => 'vaultSecret'],
        ]);

        $existingUuid = self::EXISTING_UUID;
        $fieldArray   = [
            'api_key' => [
                'value'             => 'updated-secret',
                '_vault_identifier' => $existingUuid,
                '_vault_checksum'   => 'existing-checksum',
            ],
        ];

        $this->subject->processDatamap_preProcessFieldArray(
            $fieldArray,
            'tx_test',
            42,
        );

        $this->vaultService
            ->expects(self::once())
            ->method('rotate')
            ->with(
                $existingUuid,
                'updated-secret',
                'TCA field updated',
            );

        $this->subject->processDatamap_afterDatabaseOperations(
            'update',
            'tx_test',
            42,
            $fieldArray,
            $this->dataHandler,
        );
    }

    #[Test]
    public function afterDatabaseOperationsDeletesSecretWhenExplicitlyCleared(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key' => ['type' => 'input', 'renderType' => 'vaultSecret'],
        ]);

        $existingUuid = self::EXISTING_UUID;
        // The clear control blanks the checksum while keeping the identifier —
        // that is what distinguishes an explicit clear from an untouched re-save.
        $fieldArray = [
            'api_key' => [
                'value'             => '',
                '_vault_identifier' => $existingUuid,
                '_vault_checksum'   => '',
            ],
        ];

        $this->subject->processDatamap_preProcessFieldArray(
            $fieldArray,
            'tx_test',
            42,
        );

        $this->vaultService
            ->expects(self::once())
            ->method('delete')
            ->with(
                $existingUuid,
                'TCA field cleared',
            );

        $this->subject->processDatamap_afterDatabaseOperations(
            'update',
            'tx_test',
            42,
            $fieldArray,
            $this->dataHandler,
        );
    }

    /**
     * Regression for issue #223: re-saving a record without retyping the masked
     * secret submits an empty value but the checksum is still present. The stored
     * secret must be kept, not wiped from the record or the vault.
     */
    #[Test]
    public function afterDatabaseOperationsKeepsSecretWhenFieldLeftUntouched(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key' => ['type' => 'input', 'renderType' => 'vaultSecret'],
        ]);

        $existingUuid = self::EXISTING_UUID;
        $fieldArray   = [
            'api_key' => [
                'value'             => '',
                '_vault_identifier' => $existingUuid,
                '_vault_checksum'   => 'existing-checksum',
            ],
        ];

        $this->subject->processDatamap_preProcessFieldArray(
            $fieldArray,
            'tx_test',
            42,
        );

        // The untouched field is dropped from the datamap, so the database keeps
        // its existing identifier untouched.
        self::assertArrayNotHasKey('api_key', $fieldArray, 'Untouched secret field must be left unchanged');

        $this->vaultService
            ->expects(self::never())
            ->method('delete');

        $this->subject->processDatamap_afterDatabaseOperations(
            'update',
            'tx_test',
            42,
            $fieldArray,
            $this->dataHandler,
        );
    }

    #[Test]
    public function afterDatabaseOperationsLogsVaultException(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key' => ['type' => 'input', 'renderType' => 'vaultSecret'],
        ]);

        // Mock connection for rollback
        $connection = $this->createMock(Connection::class);
        $this->connectionPool->method('getConnectionForTable')->willReturn($connection);

        // Mock flash message queue
        $flashMessageQueue = $this->createMock(FlashMessageQueue::class);
        $this->flashMessageService->method('getMessageQueueByIdentifier')->willReturn($flashMessageQueue);

        $fieldArray = ['api_key' => 'test-secret'];

        $this->subject->processDatamap_preProcessFieldArray(
            $fieldArray,
            'tx_test',
            42,
        );

        $this->vaultService
            ->method('store')
            ->willThrowException(new VaultException(self::STORAGE_FAILED));

        $this->dataHandler
            ->expects(self::once())
            ->method('log')
            ->with(
                'tx_test',
                42,
                2,
                null,
                1,
                self::stringContains('api_key'),
            );

        $this->subject->processDatamap_afterDatabaseOperations(
            'update',
            'tx_test',
            42,
            $fieldArray,
            $this->dataHandler,
        );
    }

    /**
     * A submitted `_vault_identifier` reaches
     * `SecretNotFoundException::forIdentifier()` verbatim on the rotate path —
     * `PendingSecretExtractor` runs no `IdentifierValidator` there. Neither the
     * PSR-3 message nor any context value may therefore carry the newlines that
     * would let an editor append fully-formed records to the vault log,
     * including one quoting the reference the editor was told to report.
     */
    #[Test]
    public function craftedIdentifierCannotForgeALineInTheEmittedLogRecord(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key' => ['type' => 'input', 'renderType' => 'vaultSecret'],
        ]);

        $connection = $this->createMock(Connection::class);
        $this->connectionPool->method('getConnectionForTable')->willReturn($connection);

        $flashMessageQueue = $this->createMock(FlashMessageQueue::class);
        $this->flashMessageService->method('getMessageQueueByIdentifier')->willReturn($flashMessageQueue);

        $crafted = self::EXISTING_UUID
            . "\nMon, 01 Jan 2035 00:00:00 +0000 [ALERT] request=\"0\" component=\"forged\": owned\r\n\x07";

        $fieldArray = [
            'api_key' => [
                'value'             => 'updated-secret',
                '_vault_identifier' => $crafted,
                '_vault_checksum'   => 'existing-checksum',
            ],
        ];

        $this->subject->processDatamap_preProcessFieldArray(
            $fieldArray,
            'tx_test',
            42,
        );

        $this->vaultService
            ->method('rotate')
            ->willThrowException(SecretNotFoundException::forIdentifier($crafted));

        /** @var list<array{string, array<string, mixed>}> $records */
        $records = [];
        $this->failureLogger
            ->method('error')
            ->willReturnCallback(
                static function (string|Stringable $message, array $context = []) use (&$records): void {
                    $records[] = [(string) $message, $context];
                },
            );

        $this->subject->processDatamap_afterDatabaseOperations(
            'update',
            'tx_test',
            42,
            $fieldArray,
            $this->dataHandler,
        );

        self::assertCount(1, $records);

        [$message, $context] = $records[0];

        // Render the record the way TYPO3's FileWriter does before fwrite($message . LF).
        $encodedContext = json_encode($context, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        self::assertIsString($encodedContext, 'The context must survive json_encode()');

        $renderedRecord = sprintf(
            '%s [%s] request="%s" component="%s": %s - %s',
            'Mon, 01 Jan 2035 00:00:00 +0000',
            'ERROR',
            'requestid',
            'Netresearch.NrVault',
            $message,
            $encodedContext,
        );

        self::assertSame(
            0,
            substr_count($renderedRecord, "\n") + substr_count($renderedRecord, "\r"),
            'A crafted identifier must not be able to append a line to the log',
        );
        self::assertSame('Vault operation failed', $message);
    }

    #[Test]
    public function afterDatabaseOperationsRollsBackFieldOnNewSecretFailure(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key' => ['type' => 'input', 'renderType' => 'vaultSecret'],
        ]);

        // Mock connection for rollback - new secret should clear field (empty string)
        $connection = $this->createMock(Connection::class);
        $connection
            ->expects(self::once())
            ->method('update')
            ->with('tx_test', ['api_key' => ''], ['uid' => 42]);
        $this->connectionPool->method('getConnectionForTable')->willReturn($connection);

        // Mock flash message queue
        $flashMessageQueue = $this->createMock(FlashMessageQueue::class);
        $this->flashMessageService->method('getMessageQueueByIdentifier')->willReturn($flashMessageQueue);

        $fieldArray = ['api_key' => 'new-secret'];

        $this->subject->processDatamap_preProcessFieldArray(
            $fieldArray,
            'tx_test',
            42,
        );

        $this->vaultService
            ->method('store')
            ->willThrowException(new VaultException(self::STORAGE_FAILED));

        $this->subject->processDatamap_afterDatabaseOperations(
            'update',
            'tx_test',
            42,
            $fieldArray,
            $this->dataHandler,
        );
    }

    #[Test]
    public function afterDatabaseOperationsRollsBackFieldPreservingIdentifierOnUpdateFailure(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key' => ['type' => 'input', 'renderType' => 'vaultSecret'],
        ]);

        $existingUuid = self::EXISTING_UUID;

        // Mock connection for rollback - update failure should keep existing identifier
        $connection = $this->createMock(Connection::class);
        $connection
            ->expects(self::once())
            ->method('update')
            ->with('tx_test', ['api_key' => $existingUuid], ['uid' => 42]);
        $this->connectionPool->method('getConnectionForTable')->willReturn($connection);

        // Mock flash message queue
        $flashMessageQueue = $this->createMock(FlashMessageQueue::class);
        $this->flashMessageService->method('getMessageQueueByIdentifier')->willReturn($flashMessageQueue);

        $fieldArray = [
            'api_key' => [
                'value'             => 'updated-secret',
                '_vault_identifier' => $existingUuid,
                '_vault_checksum'   => 'existing-checksum',
            ],
        ];

        $this->subject->processDatamap_preProcessFieldArray(
            $fieldArray,
            'tx_test',
            42,
        );

        $this->vaultService
            ->method('rotate')
            ->willThrowException(new VaultException('Rotate failed'));

        $this->subject->processDatamap_afterDatabaseOperations(
            'update',
            'tx_test',
            42,
            $fieldArray,
            $this->dataHandler,
        );
    }

    #[Test]
    public function afterDatabaseOperationsAddsFlashMessageOnVaultFailure(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key' => ['type' => 'input', 'renderType' => 'vaultSecret'],
        ]);

        // Mock connection for rollback
        $connection = $this->createMock(Connection::class);
        $this->connectionPool->method('getConnectionForTable')->willReturn($connection);

        // Flash message queue should receive the error message
        $flashMessageQueue = $this->createMock(FlashMessageQueue::class);
        $flashMessageQueue
            ->expects(self::once())
            ->method('addMessage');
        $this->flashMessageService->method('getMessageQueueByIdentifier')->willReturn($flashMessageQueue);

        $fieldArray = ['api_key' => 'new-secret'];

        $this->subject->processDatamap_preProcessFieldArray(
            $fieldArray,
            'tx_test',
            42,
        );

        $this->vaultService
            ->method('store')
            ->willThrowException(new VaultException(self::STORAGE_FAILED));

        $this->subject->processDatamap_afterDatabaseOperations(
            'update',
            'tx_test',
            42,
            $fieldArray,
            $this->dataHandler,
        );
    }

    #[Test]
    public function afterDatabaseOperationsRollbackSkippedWhenUidIsZero(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key' => ['type' => 'input', 'renderType' => 'vaultSecret'],
        ]);

        // Connection should NOT be called for rollback when uid is 0
        $this->connectionPool->expects(self::never())->method('getConnectionForTable');

        // Mock flash message queue
        $flashMessageQueue = $this->createMock(FlashMessageQueue::class);
        $this->flashMessageService->method('getMessageQueueByIdentifier')->willReturn($flashMessageQueue);

        $fieldArray = ['api_key' => 'new-secret'];

        $this->subject->processDatamap_preProcessFieldArray(
            $fieldArray,
            'tx_test',
            'NEW123',
        );

        // Don't set substNEWwithIDs - uid will remain non-numeric string -> cast to 0
        $this->dataHandler->substNEWwithIDs = [];

        $this->vaultService
            ->method('store')
            ->willThrowException(new VaultException(self::STORAGE_FAILED));

        $this->subject->processDatamap_afterDatabaseOperations(
            'new',
            'tx_test',
            'NEW123',
            $fieldArray,
            $this->dataHandler,
        );
    }

    #[Test]
    public function cmdmapPreProcessIgnoresNonDeleteCommands(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key' => ['type' => 'input', 'renderType' => 'vaultSecret'],
        ]);

        $this->vaultService
            ->expects(self::never())
            ->method('delete');

        $this->subject->processCmdmap_preProcess(
            'copy',
            'tx_test',
            42,
            null,
            $this->dataHandler,
            false,
        );
    }

    /**
     * A field the TCA marks `l10n_mode = exclude` is not translatable, so a
     * translation must reference the SAME secret as its default-language
     * record. Whatever reaches the hook for such a field on a translation — the
     * data-map processor copies the default record's value in on every update —
     * the stored identifier of the default record is the only correct outcome,
     * and it is read from the database, never from the submitted value.
     */
    #[Test]
    public function aTranslationKeepsTheDefaultRecordsIdentifierForAnExcludedField(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key' => ['type' => 'input', 'renderType' => 'vaultSecret', 'l10n_mode' => 'exclude'],
        ]);
        $GLOBALS['TCA']['tx_test']['ctrl']['transOrigPointerField'] = 'l10n_parent';

        $result = $this->createMock(Result::class);
        $result->method('fetchOne')->willReturn(self::EXISTING_UUID);

        $queryBuilder = $this->createMock(QueryBuilder::class);
        $queryBuilder->method('select')->willReturnSelf();
        $queryBuilder->method('from')->willReturnSelf();
        $queryBuilder->method('where')->willReturnSelf();
        $queryBuilder->method('executeQuery')->willReturn($result);

        $this->connectionPool->method('getQueryBuilderForTable')->willReturn($queryBuilder);

        $this->vaultService->expects(self::never())->method('store');
        $this->vaultService->expects(self::never())->method('rotate');

        // A foreign identifier submitted for a translation must not survive.
        $fieldArray = ['l10n_parent' => 7, 'api_key' => self::SECOND_UUID];
        $this->subject->processDatamap_preProcessFieldArray($fieldArray, 'tx_test', 12, $this->dataHandler);

        self::assertSame(self::EXISTING_UUID, $fieldArray['api_key']);

        unset($GLOBALS['TCA']['tx_test']);
    }

    /**
     * Deleting a translation must not delete the secret it shares with its
     * default-language record.
     */
    #[Test]
    public function aSecretAnotherRecordStillReferencesIsNotDeletedWithThisRecord(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key' => ['type' => 'input', 'renderType' => 'vaultSecret', 'l10n_mode' => 'exclude'],
        ]);

        $connection = $this->createMock(Connection::class);
        $record     = $this->createMock(Result::class);
        $record->method('fetchAssociative')->willReturn(['api_key' => self::EXISTING_UUID]);
        $connection->method('select')->willReturn($record);
        $this->connectionPool->method('getConnectionForTable')->willReturn($connection);

        $countResult = $this->createMock(Result::class);
        $countResult->method('fetchOne')->willReturn(1);

        $queryBuilder = $this->createMock(QueryBuilder::class);
        $queryBuilder->method('count')->willReturnSelf();
        $queryBuilder->method('from')->willReturnSelf();
        $queryBuilder->method('where')->willReturnSelf();
        $queryBuilder->method('andWhere')->willReturnSelf();
        $queryBuilder->method('executeQuery')->willReturn($countResult);

        $this->connectionPool->method('getQueryBuilderForTable')->willReturn($queryBuilder);

        $this->vaultService->expects(self::never())->method('assertDeletable');
        $this->vaultService->expects(self::never())->method('delete');

        $this->subject->processCmdmap_preProcess('delete', 'tx_test', 42, null, $this->dataHandler, false);
    }

    /**
     * In a workspace core deletes no live row of a workspace-aware table: it
     * creates a delete placeholder, so the live record keeps its secrets
     * (#590).
     */
    #[Test]
    public function aDeleteOfALiveRecordInAWorkspaceKeepsTheSecrets(): void
    {
        $this->mockWorkspaceDeleteOf(['uid' => 42, 't3ver_wsid' => 0, 't3ver_oid' => 0, 't3ver_state' => 0, 'api_key' => self::EXISTING_UUID]);
        $this->vaultService->expects(self::never())->method('assertDeletable');
        $this->vaultService->expects(self::never())->method('delete');

        $this->subject->processCmdmap_preProcess('delete', 'tx_test', 42, null, $this->dataHandler, false);
    }

    /**
     * A modified version of the user's workspace stands in for its live
     * record: TYPO3 14.3.11 and later delete the live record, which turns the
     * version into a delete placeholder, so the secrets stay. TYPO3 13.4 and
     * 14.3 before 14.3.11 discard the version, so its secrets go behind the
     * preflight.
     */
    #[Test]
    public function aDeleteOfAModifiedVersionFollowsCoresPath(): void
    {
        $this->mockWorkspaceDeleteOf(['uid' => 43, 't3ver_wsid' => 1, 't3ver_oid' => 42, 't3ver_state' => 0, 'api_key' => self::EXISTING_UUID]);
        $expected = version_compare((new Typo3Version())->getVersion(), '14.3.11', '>=') ? self::never() : self::once();
        $this->vaultService->expects($expected)->method('assertDeletable');

        $this->subject->processCmdmap_preProcess('delete', 'tx_test', 43, null, $this->dataHandler, false);
    }

    /**
     * A modified version of another workspace is discarded (or refused) by
     * core on every version, so the preflight runs.
     */
    #[Test]
    public function aDeleteOfAVersionOfAnotherWorkspaceRunsThePreflight(): void
    {
        $this->mockWorkspaceDeleteOf(['uid' => 43, 't3ver_wsid' => 2, 't3ver_oid' => 42, 't3ver_state' => 0, 'api_key' => self::EXISTING_UUID]);
        $this->vaultService->expects(self::once())->method('assertDeletable')->with(self::EXISTING_UUID);

        $this->subject->processCmdmap_preProcess('delete', 'tx_test', 43, null, $this->dataHandler, false);
    }

    /**
     * A record that exists only in the workspace is discarded by the delete;
     * its secret goes with it behind the same preflight as a live delete, so
     * a refused secret delete still keeps the record.
     */
    #[Test]
    public function aDeleteOfAWorkspaceOnlyRecordRunsThePreflight(): void
    {
        $this->mockWorkspaceDeleteOf(['uid' => 44, 't3ver_wsid' => 1, 't3ver_oid' => 0, 't3ver_state' => 1, 'api_key' => self::EXISTING_UUID]);
        $this->vaultService->expects(self::once())->method('assertDeletable')->with(self::EXISTING_UUID);
        $this->vaultService->expects(self::once())->method('delete')->with(self::EXISTING_UUID, 'Record deleted');

        $this->subject->processCmdmap_preProcess('delete', 'tx_test', 44, null, $this->dataHandler, false);
    }

    /**
     * A discarded version's secret is deleted once no row holds it any more,
     * the version row included (#565).
     */
    #[Test]
    public function aDiscardedVersionsSecretNoRowHoldsIsDeleted(): void
    {
        $this->mockDiscard(holders: 0);
        $this->vaultService->expects(self::once())->method('delete')->with(self::EXISTING_UUID, 'Workspace version discarded');

        $this->discardInCommand(self::VERSION_ROW);
    }

    /**
     * The live record, or the version itself after a refused discard, still
     * holds the identifier: the secret stays.
     */
    #[Test]
    public function aDiscardedVersionsSecretARowStillHoldsIsKept(): void
    {
        $this->mockDiscard(holders: 1);
        $this->vaultService->expects(self::never())->method('delete');

        $this->discardInCommand(self::VERSION_ROW);
    }

    /**
     * A holder count that is not a number proves nothing: the secret stays.
     */
    #[Test]
    public function aDiscardedVersionsSecretIsKeptWhenTheHolderCountIsUnreadable(): void
    {
        $this->mockDiscard(holders: false);
        $this->vaultService->expects(self::never())->method('delete');

        $this->discardInCommand(self::VERSION_ROW);
    }

    /**
     * Core passes the live row when asked to discard by a live uid and then
     * discards the version in the workspace of the DataHandler's own user,
     * not of $GLOBALS['BE_USER']: the hook looks the version up the same way.
     */
    #[Test]
    public function aDiscardByLiveUidLooksUpTheVersionInTheDataHandlersWorkspace(): void
    {
        $this->mockDiscard(holders: 0, version: ['uid' => 8, 't3ver_wsid' => 1, 'api_key' => self::SECOND_UUID]);
        $GLOBALS['BE_USER'] = $this->backendUserIn(0);
        $this->vaultService->expects(self::once())->method('delete')->with(self::SECOND_UUID, self::anything());

        $this->discardInCommand(self::LIVE_ROW, workspace: 1);
    }

    #[Test]
    public function aDiscardOfALiveRowWithoutAWorkspaceVersionCollectsNothing(): void
    {
        $this->mockDiscard(holders: 0);
        $this->vaultService->expects(self::never())->method('delete');

        $this->discardInCommand(self::LIVE_ROW, workspace: 1);
    }

    #[Test]
    public function aDiscardOfALiveRowInTheLiveWorkspaceCollectsNothing(): void
    {
        $this->mockDiscard(holders: 0, version: ['uid' => 8, 't3ver_wsid' => 1, 'api_key' => self::SECOND_UUID]);
        $GLOBALS['BE_USER'] = $this->backendUserIn(1);
        $this->vaultService->expects(self::never())->method('delete');

        $this->discardInCommand(self::LIVE_ROW, workspace: 0);
    }

    /**
     * Core calls the discard hook before it checks that the table supports
     * workspaces. A table without `versioningWS` has no t3ver_* columns, so
     * the hook must not query them.
     */
    #[Test]
    public function aDiscardOnATableWithoutWorkspaceSupportQueriesNothing(): void
    {
        $this->mockDiscard(holders: 0);
        unset($GLOBALS['TCA']['tx_test']['ctrl']['versioningWS']);
        $GLOBALS['BE_USER'] = $this->backendUserIn(1);
        $this->connectionPool->expects(self::never())->method('getQueryBuilderForTable');
        $this->vaultService->expects(self::never())->method('delete');

        $this->discardInCommand(self::LIVE_ROW, workspace: 1);
    }

    /**
     * A discard outside a DataHandler command (a direct deleteAction() call)
     * is not collected, so a later command does not delete its secret.
     */
    #[Test]
    public function aDiscardOutsideACommandIsNotSettledByALaterCommand(): void
    {
        $this->mockDiscard(holders: 0);
        $this->vaultService->expects(self::never())->method('delete');

        $this->subject->processCmdmap_discardAction('tx_test', 7, self::VERSION_ROW);
        $this->subject->processCmdmap_preProcess('version', 'tx_test', 9, ['action' => 'clearWSID'], $this->dataHandler, false);
        $this->subject->processCmdmap_postProcess('version', 'tx_test', 9, ['action' => 'clearWSID'], $this->dataHandler, false);
    }

    /**
     * A nested DataHandler that finishes its own command must not settle the
     * outer command's discard before core is done with it.
     */
    #[Test]
    public function aNestedDataHandlerDoesNotSettleTheOuterDiscard(): void
    {
        $this->mockDiscard(holders: 0);
        $deletes = new class {
            public int $count = 0;
        };
        $this->vaultService->method('delete')->willReturnCallback(static function () use ($deletes): void {
            ++$deletes->count;
        });
        $this->dataHandler->BE_USER = $this->backendUserIn(1);
        $nested                     = $this->createMock(DataHandler::class);
        $nested->BE_USER            = $this->backendUserIn(1);

        $this->subject->processCmdmap_preProcess('version', 'tx_test', 7, ['action' => 'clearWSID'], $this->dataHandler, false);
        $this->subject->processCmdmap_discardAction('tx_test', 7, self::VERSION_ROW);
        $this->subject->processCmdmap_preProcess('move', 'tx_test', 3, 1, $nested, false);
        $this->subject->processCmdmap_postProcess('move', 'tx_test', 3, 1, $nested, false);

        self::assertSame(0, $deletes->count, 'The nested command must leave the outer discard alone');

        $this->subject->processCmdmap_postProcess('version', 'tx_test', 7, ['action' => 'clearWSID'], $this->dataHandler, false);

        self::assertSame(1, $deletes->count, 'The outer command settles its own discard');
    }

    /**
     * A delete that fails is reported and logged on the DataHandler.
     */
    #[Test]
    public function aFailedDeleteOfADiscardedVersionsSecretIsReported(): void
    {
        $this->mockDiscard(holders: 0);
        $this->vaultService->method('delete')->willThrowException(new RuntimeException('vault down', 1795000301));
        $this->failureLogger->expects(self::once())->method('error');
        $this->dataHandler->expects(self::once())->method('log')
            ->with('tx_test', 7, 3, null, 1, self::stringContains('Vault secret of field "api_key" could not be deleted'));

        $this->discardInCommand(self::VERSION_ROW);
    }

    /**
     * A holder lookup that fails proves nothing: the secret is kept, and the
     * log says it was kept, not that a delete failed.
     */
    #[Test]
    public function aFailedHolderLookupKeepsTheSecretAndSaysSo(): void
    {
        $this->mockDiscard(holders: 0);
        $queryBuilder = $this->createMock(QueryBuilder::class);
        $queryBuilder->method('count')->willReturnSelf();
        $queryBuilder->method('from')->willReturnSelf();
        $queryBuilder->method('where')->willReturnSelf();
        $queryBuilder->method('executeQuery')->willThrowException(new RuntimeException('connection lost', 1795100401));
        $connectionPool = $this->createMock(ConnectionPool::class);
        $connectionPool->method('getQueryBuilderForTable')->willReturn($queryBuilder);
        $this->connectionPool = $connectionPool;
        $this->subject        = $this->hookWith(new RecordLinkFactory($this->connectionPool, $this->tcaSchemaFactory));

        $this->vaultService->expects(self::never())->method('delete');
        $this->dataHandler->expects(self::once())->method('log')
            ->with('tx_test', 7, 3, null, 1, self::stringContains('Vault secret of field "api_key" kept, its holders could not be checked'));

        $this->discardInCommand(self::VERSION_ROW);
    }

    /**
     * A command that threw never reached processCmdmap_postProcess(), and
     * core calls no hook to say so. When the same DataHandler starts its next
     * command map, the left-over candidate must not be settled by that map's
     * first command.
     */
    #[Test]
    public function aCommandThatThrewLeavesNoCandidateForTheNextCommandMap(): void
    {
        $this->mockDiscard(holders: 0);
        $this->dataHandler->BE_USER = $this->backendUserIn(1);
        $this->vaultService->expects(self::never())->method('delete');

        $this->subject->processCmdmap_beforeStart($this->dataHandler);
        $this->subject->processCmdmap_preProcess('version', 'tx_test', 7, ['action' => 'clearWSID'], $this->dataHandler, false);
        $this->subject->processCmdmap_discardAction('tx_test', 7, self::VERSION_ROW);
        // The command throws here: no postProcess, no afterFinish.

        $this->subject->processCmdmap_beforeStart($this->dataHandler);
        $this->subject->processCmdmap_preProcess('version', 'tx_test', 9, ['action' => 'clearWSID'], $this->dataHandler, false);
        $this->subject->processCmdmap_postProcess('version', 'tx_test', 9, ['action' => 'clearWSID'], $this->dataHandler, false);
    }

    /**
     * A discard outside any command map, after a command that threw, must
     * not be collected for the DataHandler that threw: its next command would
     * settle it.
     */
    #[Test]
    public function aDiscardOutsideACommandAfterOneThrewIsNotCollected(): void
    {
        $this->mockDiscard(holders: 0);
        $this->dataHandler->BE_USER = $this->backendUserIn(1);
        $this->vaultService->expects(self::never())->method('delete');

        $this->subject->processCmdmap_beforeStart($this->dataHandler);
        $this->subject->processCmdmap_preProcess('version', 'tx_test', 7, ['action' => 'clearWSID'], $this->dataHandler, false);
        // The command throws here: no postProcess, no afterFinish.

        $this->subject->processCmdmap_beforeStart($this->dataHandler);
        $this->subject->processCmdmap_discardAction('tx_test', 7, self::VERSION_ROW);
        $this->subject->processCmdmap_preProcess('version', 'tx_test', 9, ['action' => 'clearWSID'], $this->dataHandler, false);
        $this->subject->processCmdmap_postProcess('version', 'tx_test', 9, ['action' => 'clearWSID'], $this->dataHandler, false);
    }

    /**
     * A copy that threw before postProcess leaves its duplication context
     * armed. The DataHandler's next command map must not treat an ordinary
     * write as a duplication pass, which would discard the submitted value.
     */
    #[Test]
    public function aCopyThatThrewLeavesNoDuplicationContextForTheNextCommandMap(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key' => ['type' => 'input', 'renderType' => 'vaultSecret'],
        ]);
        $this->dataHandler->dontProcessTransformations = true;

        $this->subject->processCmdmap_beforeStart($this->dataHandler);
        $this->subject->processCmdmap_preProcess('copy', 'tx_test', 42, null, $this->dataHandler, false);
        // The copy throws here: no postProcess, no afterFinish.

        $this->subject->processCmdmap_beforeStart($this->dataHandler);

        $fieldArray = ['api_key' => 'a-submitted-secret'];
        $this->subject->processDatamap_preProcessFieldArray($fieldArray, 'tx_test', 'NEW1', $this->dataHandler);

        self::assertIsString($fieldArray['api_key']);
        self::assertMatchesRegularExpression(self::UUID_PATTERN, $fieldArray['api_key'], 'The value becomes a new secret, not a discarded duplicate');
    }

    /**
     * Logging a failure that throws (the DataHandler log here; the reporter
     * guards its own logger) must not stop the settle step: the next
     * candidate is still deleted.
     */
    #[Test]
    public function aFailingFailureLogDoesNotStopTheRemainingCandidates(): void
    {
        $this->mockDiscard(holders: 0);
        $this->dataHandler->BE_USER = $this->backendUserIn(1);
        $this->dataHandler->method('log')->willThrowException(new RuntimeException('log down', 1795100501));
        $deleted              = new stdClass();
        $deleted->identifiers = [];
        $this->vaultService->method('delete')->willReturnCallback(
            static function (string $identifier) use ($deleted): void {
                if ($identifier === self::EXISTING_UUID) {
                    throw new VaultException('vault down', 1795100502);
                }

                $deleted->identifiers[] = $identifier;
            },
        );

        $this->subject->processCmdmap_preProcess('version', 'tx_test', 7, ['action' => 'clearWSID'], $this->dataHandler, false);
        $this->subject->processCmdmap_discardAction('tx_test', 7, self::VERSION_ROW);
        $this->subject->processCmdmap_discardAction('tx_test', 8, ['uid' => 8, 't3ver_wsid' => 1, 'api_key' => self::SECOND_UUID]);
        $this->subject->processCmdmap_postProcess('version', 'tx_test', 7, ['action' => 'clearWSID'], $this->dataHandler, false);

        self::assertSame([self::SECOND_UUID], $deleted->identifiers);
    }

    /**
     * A secret that is already gone is not an error.
     */
    #[Test]
    public function aDiscardedVersionsSecretThatIsAlreadyGoneIsNoError(): void
    {
        $this->mockDiscard(holders: 0);
        $this->vaultService->method('delete')->willThrowException(SecretNotFoundException::forIdentifier(self::EXISTING_UUID));
        $this->failureLogger->expects(self::never())->method('error');
        $this->dataHandler->expects(self::never())->method('log');

        $this->discardInCommand(self::VERSION_ROW);
    }

    #[Test]
    public function duplicationPassClearsTheDuplicatedIdentifierInsteadOfStoringIt(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key' => ['type' => 'input', 'renderType' => 'vaultSecret'],
        ]);

        $this->dataHandler->dontProcessTransformations = true;
        $this->subject->processCmdmap_preProcess('copy', 'tx_test', 42, null, $this->dataHandler, false);

        $this->vaultService->expects(self::never())->method('store');

        $fieldArray = ['api_key' => self::EXISTING_UUID];
        $this->subject->processDatamap_preProcessFieldArray($fieldArray, 'tx_test', 'NEW1', $this->dataHandler);

        self::assertSame(['api_key' => ''], $fieldArray);
    }

    /**
     * Without a duplicating command, an identifier-shaped value is just a value
     * somebody submitted: it must become a NEW secret, never a reference to the
     * existing one — that would hand the submitter another record's secret.
     */
    #[Test]
    public function anOrdinaryWriteNeverAdoptsASubmittedVaultIdentifier(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key' => ['type' => 'input', 'renderType' => 'vaultSecret'],
        ]);

        $this->dataHandler->dontProcessTransformations = true;

        $fieldArray = ['api_key' => self::EXISTING_UUID];
        $this->subject->processDatamap_preProcessFieldArray($fieldArray, 'tx_test', 'NEW1', $this->dataHandler);

        self::assertNotSame(self::EXISTING_UUID, $fieldArray['api_key']);
        self::assertIsString($fieldArray['api_key']);
        self::assertMatchesRegularExpression(self::UUID_PATTERN, $fieldArray['api_key']);
    }

    #[Test]
    public function theDuplicationContextEndsWithTheCommand(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key' => ['type' => 'input', 'renderType' => 'vaultSecret'],
        ]);

        $this->dataHandler->dontProcessTransformations = true;
        $this->subject->processCmdmap_preProcess('copy', 'tx_test', 42, null, $this->dataHandler, false);
        $this->subject->processCmdmap_postProcess('copy', 'tx_test', 42, null, $this->dataHandler, false);

        $fieldArray = ['api_key' => self::EXISTING_UUID];
        $this->subject->processDatamap_preProcessFieldArray($fieldArray, 'tx_test', 'NEW1', $this->dataHandler);

        self::assertNotSame('', $fieldArray['api_key']);
    }

    #[Test]
    public function cmdmapPostProcessIgnoresNonCopyCommands(): void
    {
        $this->vaultService
            ->expects(self::never())
            ->method('retrieve');

        $this->subject->processCmdmap_postProcess(
            'delete',
            'tx_test',
            42,
            null,
            $this->dataHandler,
            false,
        );
    }

    #[Test]
    public function cmdmapPreProcessAcceptsArrayPasteUpdate(): void
    {
        // Regression for #207: on the localize / copy-to-language path TYPO3 core
        // reassigns $pasteUpdate from its `false` default to `$value['update']` (an
        // array) before invoking the hook. A `bool`-typed parameter threw a
        // TypeError at the signature, before the command guard could run.
        $this->vaultService
            ->expects(self::never())
            ->method('delete');

        $this->subject->processCmdmap_preProcess(
            'localize',
            'tt_content',
            42,
            null,
            $this->dataHandler,
            ['colPos' => 0, 'sys_language_uid' => 1],
        );
    }

    #[Test]
    public function cmdmapPostProcessAcceptsArrayPasteUpdate(): void
    {
        // Regression for #207: the copy path receives the same array $pasteUpdate.
        $this->dataHandler->copyMappingArray = [];

        $this->vaultService
            ->expects(self::never())
            ->method('retrieve');

        $this->subject->processCmdmap_postProcess(
            'copy',
            'tt_content',
            42,
            null,
            $this->dataHandler,
            ['colPos' => 0, 'sys_language_uid' => 1],
        );
    }

    #[Test]
    public function cmdmapPostProcessSkipsWhenNoNewIdFound(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key' => ['type' => 'input', 'renderType' => 'vaultSecret'],
        ]);

        $this->dataHandler->copyMappingArray = [];

        $this->vaultService
            ->expects(self::never())
            ->method('retrieve');

        $this->subject->processCmdmap_postProcess(
            'copy',
            'tx_test',
            42,
            null,
            $this->dataHandler,
            false,
        );
    }

    #[Test]
    public function multipleVaultFieldsAreProcessed(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key'    => ['type' => 'input', 'renderType' => 'vaultSecret'],
            'api_secret' => ['type' => 'input', 'renderType' => 'vaultSecret'],
            'title'      => ['type' => 'input'],
        ]);

        $fieldArray = [
            'api_key'    => 'key-value',
            'api_secret' => 'secret-value',
            'title'      => self::TEST_TITLE,
        ];

        $this->subject->processDatamap_preProcessFieldArray(
            $fieldArray,
            'tx_test',
            42,
        );

        // Both vault fields should be replaced with UUIDs
        self::assertMatchesRegularExpression(self::UUID_PATTERN, $fieldArray['api_key']);
        self::assertMatchesRegularExpression(self::UUID_PATTERN, $fieldArray['api_secret']);
        // UUIDs should be different for each field
        self::assertNotSame($fieldArray['api_key'], $fieldArray['api_secret']);
        // Non-vault field unchanged
        self::assertSame(self::TEST_TITLE, $fieldArray['title']);
    }

    #[Test]
    public function preProcessFieldArrayIgnoresTablesWithoutSchema(): void
    {
        $this->tcaSchemaFactory->expects(self::atLeastOnce())->method('has')->with('unknown_table')->willReturn(false);

        $fieldArray = ['field' => 'value'];

        $this->subject->processDatamap_preProcessFieldArray(
            $fieldArray,
            'unknown_table',
            1,
        );

        self::assertSame(['field' => 'value'], $fieldArray);
    }

    #[Test]
    public function preProcessFieldArrayHandlesArrayWithValueIndexZero(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key' => ['type' => 'input', 'renderType' => 'vaultSecret'],
        ]);

        // Format with index 0 instead of 'value' key
        $fieldArray = [
            'api_key' => [
                0                   => 'my-secret-key',
                '_vault_identifier' => '',
                '_vault_checksum'   => '',
            ],
        ];

        $this->subject->processDatamap_preProcessFieldArray(
            $fieldArray,
            'tx_test',
            1,
        );

        self::assertMatchesRegularExpression(self::UUID_PATTERN, $fieldArray['api_key']);
    }

    #[Test]
    public function preProcessFieldArrayHandlesIntegerValue(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key' => ['type' => 'input', 'renderType' => 'vaultSecret'],
        ]);

        $fieldArray = ['api_key' => 12345];

        $this->subject->processDatamap_preProcessFieldArray(
            $fieldArray,
            'tx_test',
            1,
        );

        self::assertMatchesRegularExpression(self::UUID_PATTERN, $fieldArray['api_key']);
    }

    #[Test]
    public function preProcessFieldArraySetsEmptyStringWhenClearing(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key' => ['type' => 'input', 'renderType' => 'vaultSecret'],
        ]);

        $existingUuid = self::EXISTING_UUID;
        // Explicit clear: the clear control blanks the checksum.
        $fieldArray = [
            'api_key' => [
                'value'             => '',
                '_vault_identifier' => $existingUuid,
                '_vault_checksum'   => '',
            ],
        ];

        $this->subject->processDatamap_preProcessFieldArray(
            $fieldArray,
            'tx_test',
            42,
        );

        // Should be empty string when explicitly cleared
        self::assertSame('', $fieldArray['api_key']);
    }

    #[Test]
    public function cmdmapPreProcessIgnoresTablesWithoutVaultFields(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'title' => ['type' => 'input'],
        ]);

        $this->connectionPool->expects(self::never())->method('getConnectionForTable');

        $this->subject->processCmdmap_preProcess(
            'delete',
            'tx_test',
            42,
            null,
            $this->dataHandler,
            false,
        );
    }

    #[Test]
    public function cmdmapPostProcessIgnoresTablesWithoutVaultFields(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'title' => ['type' => 'input'],
        ]);

        $this->dataHandler->copyMappingArray = ['tx_test' => [42 => 100]];

        $this->connectionPool->expects(self::never())->method('getConnectionForTable');

        $this->subject->processCmdmap_postProcess(
            'copy',
            'tx_test',
            42,
            null,
            $this->dataHandler,
            false,
        );
    }

    #[Test]
    public function generateUuidReturnsValidUuidV7Format(): void
    {
        $uuid1 = IdentifierValidator::generateUuid();
        $uuid2 = IdentifierValidator::generateUuid();

        // Both should be valid UUID v7 format
        self::assertMatchesRegularExpression(self::UUID_PATTERN, $uuid1);
        self::assertMatchesRegularExpression(self::UUID_PATTERN, $uuid2);

        // Should be different
        self::assertNotSame($uuid1, $uuid2);
    }

    #[Test]
    public function generateUuidIsTimeOrdered(): void
    {
        $uuids = [];
        for ($i = 0; $i < 5; ++$i) {
            $uuids[] = IdentifierValidator::generateUuid();
            usleep(1000); // 1ms delay
        }

        // UUIDs should be in ascending order (time-ordered)
        $sorted = $uuids;
        sort($sorted);
        self::assertSame($sorted, $uuids, 'UUIDs should be time-ordered');
    }

    #[Test]
    public function preProcessFieldArrayHandlesNonStringNonIntValue(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key' => ['type' => 'input', 'renderType' => 'vaultSecret'],
        ]);

        // Non-string, non-int value should be treated as empty
        $fieldArray = [
            'api_key' => [
                'value'             => ['nested' => 'array'],
                '_vault_identifier' => '',
                '_vault_checksum'   => '',
            ],
        ];

        $this->subject->processDatamap_preProcessFieldArray(
            $fieldArray,
            'tx_test',
            1,
        );

        // Empty value with no checksum should be removed
        self::assertArrayNotHasKey('api_key', $fieldArray);
    }

    #[Test]
    public function afterDatabaseOperationsHandlesStatusUpdate(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key' => ['type' => 'input', 'renderType' => 'vaultSecret'],
        ]);

        // Setup pending secrets via preProcess with existing UUID
        $existingUuid = self::EXISTING_UUID;
        $fieldArray   = [
            'api_key' => [
                'value'             => 'updated-secret',
                '_vault_identifier' => $existingUuid,
                '_vault_checksum'   => 'existing-checksum',
            ],
        ];

        $this->subject->processDatamap_preProcessFieldArray(
            $fieldArray,
            'tx_test',
            42,
        );

        // Rotate should be called (not store)
        $this->vaultService
            ->expects(self::once())
            ->method('rotate')
            ->with($existingUuid, 'updated-secret', 'TCA field updated');

        $this->subject->processDatamap_afterDatabaseOperations(
            'update',
            'tx_test',
            42,
            $fieldArray,
            $this->dataHandler,
        );
    }

    #[Test]
    public function afterDatabaseOperationsCleansPendingSecrets(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key' => ['type' => 'input', 'renderType' => 'vaultSecret'],
        ]);

        $fieldArray = ['api_key' => 'test-secret'];

        $this->subject->processDatamap_preProcessFieldArray(
            $fieldArray,
            'tx_test',
            42,
        );

        $this->subject->processDatamap_afterDatabaseOperations(
            'update',
            'tx_test',
            42,
            $fieldArray,
            $this->dataHandler,
        );

        // Calling again should not trigger vault operations (pending cleaned up)
        $this->vaultService
            ->expects(self::never())
            ->method('store');

        $this->subject->processDatamap_afterDatabaseOperations(
            'update',
            'tx_test',
            42,
            $fieldArray,
            $this->dataHandler,
        );
    }

    #[Test]
    public function getVaultFieldNamesReturnsEmptyForNonExistentTable(): void
    {
        $this->tcaSchemaFactory->expects(self::atLeastOnce())->method('has')->with('nonexistent')->willReturn(false);

        $reflection = new ReflectionClass($this->subject);
        $method     = $reflection->getMethod('getVaultFieldNames');

        $result = $method->invoke($this->subject, 'nonexistent');

        self::assertSame([], $result);
    }

    #[Test]
    public function getVaultFieldNamesReturnsOnlyVaultSecretFields(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key'  => ['type' => 'input', 'renderType' => 'vaultSecret'],
            'title'    => ['type' => 'input'],
            'password' => ['type' => 'password', 'renderType' => 'passwordGenerator'],
            'secret'   => ['type' => 'input', 'renderType' => 'vaultSecret'],
        ]);

        $reflection = new ReflectionClass($this->subject);
        $method     = $reflection->getMethod('getVaultFieldNames');

        $result = $method->invoke($this->subject, 'tx_test');

        self::assertCount(2, $result);
        self::assertContains('api_key', $result);
        self::assertContains('secret', $result);
        self::assertNotContains('title', $result);
        self::assertNotContains('password', $result);
    }

    #[Test]
    public function cmdmapPreProcessDeletesVaultSecretSuccessfully(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key' => ['type' => 'input', 'renderType' => 'vaultSecret'],
        ]);

        $existingUuid = self::EXISTING_UUID;

        // Mock database connection
        $connection = $this->createMock(Connection::class);
        $result     = $this->createMock(Result::class);
        $result->method('fetchAssociative')->willReturn(['api_key' => $existingUuid]);
        $connection->method('select')->willReturn($result);

        $this->connectionPool
            ->expects(self::atLeastOnce())
            ->method('getConnectionForTable')
            ->with('tx_test')
            ->willReturn($connection);

        $this->vaultService
            ->expects(self::once())
            ->method('delete')
            ->with($existingUuid, 'Record deleted');

        $this->subject->processCmdmap_preProcess(
            'delete',
            'tx_test',
            42,
            null,
            $this->dataHandler,
            false,
        );
    }

    #[Test]
    public function cmdmapPreProcessLogsVaultExceptionOnDelete(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key' => ['type' => 'input', 'renderType' => 'vaultSecret'],
        ]);

        $existingUuid = self::EXISTING_UUID;

        // Mock database connection
        $connection = $this->createMock(Connection::class);
        $result     = $this->createMock(Result::class);
        $result->method('fetchAssociative')->willReturn(['api_key' => $existingUuid]);
        $connection->method('select')->willReturn($result);

        $this->connectionPool
            ->expects(self::atLeastOnce())
            ->method('getConnectionForTable')
            ->with('tx_test')
            ->willReturn($connection);

        $this->vaultService
            ->method('delete')
            ->willThrowException(new VaultException('Delete failed'));

        $this->dataHandler
            ->expects(self::once())
            ->method('log')
            ->with(
                'tx_test',
                42,
                3,
                null,
                1,
                self::stringContains('api_key'),
            );

        $this->subject->processCmdmap_preProcess(
            'delete',
            'tx_test',
            42,
            null,
            $this->dataHandler,
            false,
        );
    }

    #[Test]
    public function cmdmapPreProcessSkipsDeleteWhenRecordNotFound(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key' => ['type' => 'input', 'renderType' => 'vaultSecret'],
        ]);

        // Mock database connection - record not found
        $connection = $this->createMock(Connection::class);
        $result     = $this->createMock(Result::class);
        $result->method('fetchAssociative')->willReturn(false);
        $connection->method('select')->willReturn($result);

        $this->connectionPool
            ->expects(self::atLeastOnce())
            ->method('getConnectionForTable')
            ->with('tx_test')
            ->willReturn($connection);

        $this->vaultService
            ->expects(self::never())
            ->method('delete');

        $this->subject->processCmdmap_preProcess(
            'delete',
            'tx_test',
            42,
            null,
            $this->dataHandler,
            false,
        );
    }

    #[Test]
    public function cmdmapPreProcessSkipsDeleteWhenVaultIdentifierEmpty(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key' => ['type' => 'input', 'renderType' => 'vaultSecret'],
        ]);

        // Mock database connection - vault field is empty
        $connection = $this->createMock(Connection::class);
        $result     = $this->createMock(Result::class);
        $result->method('fetchAssociative')->willReturn(['api_key' => '']);
        $connection->method('select')->willReturn($result);

        $this->connectionPool
            ->expects(self::atLeastOnce())
            ->method('getConnectionForTable')
            ->with('tx_test')
            ->willReturn($connection);

        $this->vaultService
            ->expects(self::never())
            ->method('delete');

        $this->subject->processCmdmap_preProcess(
            'delete',
            'tx_test',
            42,
            null,
            $this->dataHandler,
            false,
        );
    }

    #[Test]
    public function cmdmapPostProcessCopiesVaultSecretSuccessfully(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key' => ['type' => 'input', 'renderType' => 'vaultSecret'],
        ]);

        $sourceUuid = self::EXISTING_UUID;

        // Mock copy mapping
        $this->dataHandler->copyMappingArray = ['tx_test' => [42 => 100]];

        // Mock database connection
        $connection = $this->createMock(Connection::class);
        $result     = $this->createMock(Result::class);
        $result->method('fetchAssociative')->willReturn(['api_key' => $sourceUuid]);
        $connection->method('select')->willReturn($result);

        $this->connectionPool
            ->expects(self::atLeastOnce())
            ->method('getConnectionForTable')
            ->with('tx_test')
            ->willReturn($connection);

        // Retrieve source secret
        $this->vaultService
            ->expects(self::atLeastOnce())
            ->method('retrieve')
            ->with($sourceUuid)
            ->willReturn('the-secret-value');

        // Store new secret with new UUID
        $this->vaultService
            ->expects(self::once())
            ->method('store')
            ->with(
                self::matchesRegularExpression(self::UUID_PATTERN),
                'the-secret-value',
                self::callback(static fn (array $options): bool => array_keys($options) === ['metadata']
                    && $options['metadata']['table'] === 'tx_test'
                    && $options['metadata']['field'] === 'api_key'
                    && $options['metadata']['uid'] === 100
                    && $options['metadata']['source'] === 'record_copy'
                    && isset($options['metadata']['copied_from'])),
            );

        // Update the copied record
        $connection
            ->expects(self::once())
            ->method('update')
            ->with(
                'tx_test',
                self::callback(static fn (array $updates): bool => isset($updates['api_key'])
                    && preg_match(self::UUID_PATTERN, $updates['api_key']) === 1),
                ['uid' => 100],
            );

        $this->subject->processCmdmap_postProcess(
            'copy',
            'tx_test',
            42,
            null,
            $this->dataHandler,
            false,
        );
    }

    #[Test]
    public function cmdmapPostProcessSkipsCopyWhenSourceRecordNotFound(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key' => ['type' => 'input', 'renderType' => 'vaultSecret'],
        ]);

        $this->dataHandler->copyMappingArray = ['tx_test' => [42 => 100]];

        // Mock database connection - source record not found
        $connection = $this->createMock(Connection::class);
        $result     = $this->createMock(Result::class);
        $result->method('fetchAssociative')->willReturn(false);
        $connection->method('select')->willReturn($result);

        $this->connectionPool
            ->method('getConnectionForTable')
            ->willReturn($connection);

        $this->vaultService
            ->expects(self::never())
            ->method('retrieve');

        $this->subject->processCmdmap_postProcess(
            'copy',
            'tx_test',
            42,
            null,
            $this->dataHandler,
            false,
        );
    }

    #[Test]
    public function cmdmapPostProcessBlanksCopiedFieldWhenSourceSecretIsMissing(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key' => ['type' => 'input', 'renderType' => 'vaultSecret'],
        ]);

        $sourceUuid = self::EXISTING_UUID;

        $this->dataHandler->copyMappingArray = ['tx_test' => [42 => 100]];

        // Mock database connection
        $connection = $this->createMock(Connection::class);
        $result     = $this->createMock(Result::class);
        $result->method('fetchAssociative')->willReturn(['api_key' => $sourceUuid]);
        $connection->method('select')->willReturn($result);

        $this->connectionPool
            ->method('getConnectionForTable')
            ->willReturn($connection);

        // Retrieve returns null (secret not found in vault)
        $this->vaultService
            ->expects(self::atLeastOnce())
            ->method('retrieve')
            ->with($sourceUuid)
            ->willReturn(null);

        $this->vaultService
            ->expects(self::never())
            ->method('store');

        // Leaving the DataHandler-duplicated source UUID in the copy would make
        // both records share one secret: the field must be cleared instead.
        $connection
            ->expects(self::once())
            ->method('update')
            ->with('tx_test', ['api_key' => ''], ['uid' => 100]);

        $this->dataHandler
            ->expects(self::once())
            ->method('log')
            ->with('tx_test', 100, 1, null, 2, self::stringContains('api_key'));

        $this->subject->processCmdmap_postProcess(
            'copy',
            'tx_test',
            42,
            null,
            $this->dataHandler,
            false,
        );
    }

    #[Test]
    public function cmdmapPreProcessSkipsNonStringVaultIdentifier(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key' => ['type' => 'input', 'renderType' => 'vaultSecret'],
        ]);

        // Mock database connection - vault field is an integer (non-string)
        $connection = $this->createMock(Connection::class);
        $result     = $this->createMock(Result::class);
        $result->method('fetchAssociative')->willReturn(['api_key' => 12345]);
        $connection->method('select')->willReturn($result);

        $this->connectionPool
            ->expects(self::atLeastOnce())
            ->method('getConnectionForTable')
            ->with('tx_test')
            ->willReturn($connection);

        $this->vaultService
            ->expects(self::never())
            ->method('delete');

        $this->subject->processCmdmap_preProcess(
            'delete',
            'tx_test',
            42,
            null,
            $this->dataHandler,
            false,
        );
    }

    #[Test]
    public function cmdmapPostProcessSkipsNonStringSourceIdentifier(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key' => ['type' => 'input', 'renderType' => 'vaultSecret'],
        ]);

        $this->dataHandler->copyMappingArray = ['tx_test' => [42 => 100]];

        // Mock database connection - vault field is an integer (non-string)
        $connection = $this->createMock(Connection::class);
        $result     = $this->createMock(Result::class);
        $result->method('fetchAssociative')->willReturn(['api_key' => 12345]);
        $connection->method('select')->willReturn($result);

        $this->connectionPool
            ->method('getConnectionForTable')
            ->willReturn($connection);

        $this->vaultService
            ->expects(self::never())
            ->method('retrieve');

        // No update should happen
        $connection
            ->expects(self::never())
            ->method('update');

        $this->subject->processCmdmap_postProcess(
            'copy',
            'tx_test',
            42,
            null,
            $this->dataHandler,
            false,
        );
    }

    #[Test]
    public function cmdmapPostProcessSkipsEmptySourceIdentifier(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key' => ['type' => 'input', 'renderType' => 'vaultSecret'],
        ]);

        $this->dataHandler->copyMappingArray = ['tx_test' => [42 => 100]];

        // Mock database connection - vault field is empty string
        $connection = $this->createMock(Connection::class);
        $result     = $this->createMock(Result::class);
        $result->method('fetchAssociative')->willReturn(['api_key' => '']);
        $connection->method('select')->willReturn($result);

        $this->connectionPool
            ->method('getConnectionForTable')
            ->willReturn($connection);

        $this->vaultService
            ->expects(self::never())
            ->method('retrieve');

        $connection
            ->expects(self::never())
            ->method('update');

        $this->subject->processCmdmap_postProcess(
            'copy',
            'tx_test',
            42,
            null,
            $this->dataHandler,
            false,
        );
    }

    #[Test]
    public function rollBackFieldHandlesExceptionGracefully(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key' => ['type' => 'input', 'renderType' => 'vaultSecret'],
        ]);

        // Mock connection that throws on rollback update
        $connection = $this->createMock(Connection::class);
        $connection
            ->method('update')
            ->willThrowException(new RuntimeException('DB connection lost'));
        $this->connectionPool->method('getConnectionForTable')->willReturn($connection);

        // Mock flash message queue
        $flashMessageQueue = $this->createMock(FlashMessageQueue::class);
        $this->flashMessageService->method('getMessageQueueByIdentifier')->willReturn($flashMessageQueue);

        $fieldArray = ['api_key' => 'new-secret'];

        $this->subject->processDatamap_preProcessFieldArray(
            $fieldArray,
            'tx_test',
            42,
        );

        $this->vaultService
            ->method('store')
            ->willThrowException(new VaultException(self::STORAGE_FAILED));

        // Should not throw - rollback failure is silently caught
        $this->subject->processDatamap_afterDatabaseOperations(
            'update',
            'tx_test',
            42,
            $fieldArray,
            $this->dataHandler,
        );

        // If we get here, the exception was properly caught
        self::assertTrue(true);
    }

    #[Test]
    public function addFlashMessageHandlesExceptionGracefully(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key' => ['type' => 'input', 'renderType' => 'vaultSecret'],
        ]);

        // Mock connection for rollback
        $connection = $this->createMock(Connection::class);
        $this->connectionPool->method('getConnectionForTable')->willReturn($connection);

        // Flash message service throws exception
        $this->flashMessageService
            ->method('getMessageQueueByIdentifier')
            ->willThrowException(new RuntimeException('Flash service unavailable'));

        $fieldArray = ['api_key' => 'new-secret'];

        $this->subject->processDatamap_preProcessFieldArray(
            $fieldArray,
            'tx_test',
            42,
        );

        $this->vaultService
            ->method('store')
            ->willThrowException(new VaultException(self::STORAGE_FAILED));

        // Should not throw - flash message failure is silently caught
        $this->subject->processDatamap_afterDatabaseOperations(
            'update',
            'tx_test',
            42,
            $fieldArray,
            $this->dataHandler,
        );

        // If we get here, the exception was properly caught
        self::assertTrue(true);
    }

    #[Test]
    public function preProcessFieldArraySkipsVaultFieldNotInFieldArray(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key' => ['type' => 'input', 'renderType' => 'vaultSecret'],
            'title'   => ['type' => 'input'],
        ]);

        // Only 'title' is in fieldArray, 'api_key' vault field is not
        $fieldArray = ['title' => self::TEST_TITLE];

        $this->subject->processDatamap_preProcessFieldArray(
            $fieldArray,
            'tx_test',
            1,
        );

        // Field array should remain unchanged - vault field was not present
        self::assertSame(['title' => self::TEST_TITLE], $fieldArray);
        self::assertArrayNotHasKey('api_key', $fieldArray);
    }

    #[Test]
    public function cmdmapPostProcessLogsVaultExceptionOnCopy(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key' => ['type' => 'input', 'renderType' => 'vaultSecret'],
        ]);

        $sourceUuid = self::EXISTING_UUID;

        $this->dataHandler->copyMappingArray = ['tx_test' => [42 => 100]];

        // Mock database connection
        $connection = $this->createMock(Connection::class);
        $result     = $this->createMock(Result::class);
        $result->method('fetchAssociative')->willReturn(['api_key' => $sourceUuid]);
        $connection->method('select')->willReturn($result);

        $this->connectionPool
            ->method('getConnectionForTable')
            ->willReturn($connection);

        $this->vaultService
            ->method('retrieve')
            ->willThrowException(new VaultException('Retrieve failed'));

        $connection
            ->expects(self::once())
            ->method('update')
            ->with('tx_test', ['api_key' => ''], ['uid' => 100]);

        $this->dataHandler
            ->expects(self::once())
            ->method('log')
            ->with(
                'tx_test',
                100,
                1,
                null,
                2,
                self::stringContains('api_key'),
            );

        $this->subject->processCmdmap_postProcess(
            'copy',
            'tx_test',
            42,
            null,
            $this->dataHandler,
            false,
        );
    }

    #[Test]
    public function cmdmapPostProcessBlanksEveryVaultFieldWhenTheFirstFieldFails(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key'    => ['type' => 'input', 'renderType' => 'vaultSecret'],
            'api_secret' => ['type' => 'input', 'renderType' => 'vaultSecret'],
        ]);

        $this->dataHandler->copyMappingArray = ['tx_test' => [42 => 100]];

        $connection = $this->createMock(Connection::class);
        $result     = $this->createMock(Result::class);
        $result->method('fetchAssociative')->willReturn([
            'api_key'    => self::EXISTING_UUID,
            'api_secret' => self::SECOND_UUID,
        ]);
        $connection->method('select')->willReturn($result);

        $this->connectionPool
            ->method('getConnectionForTable')
            ->willReturn($connection);

        $this->vaultService
            ->method('retrieve')
            ->willThrowException(new VaultException(self::RETRIEVE_FAILED));

        // Nothing was cloned, so there is nothing to compensate...
        $this->vaultService
            ->expects(self::never())
            ->method('store');
        $this->vaultService
            ->expects(self::never())
            ->method('delete');

        // ...but BOTH fields still carry the source UUIDs DataHandler copied,
        // including the one this method never reached.
        $connection
            ->expects(self::once())
            ->method('update')
            ->with('tx_test', ['api_key' => '', 'api_secret' => ''], ['uid' => 100]);

        $this->subject->processCmdmap_postProcess(
            'copy',
            'tx_test',
            42,
            null,
            $this->dataHandler,
            false,
        );
    }

    #[Test]
    public function cmdmapPostProcessDeletesAlreadyClonedSecretWhenALaterFieldFails(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key'    => ['type' => 'input', 'renderType' => 'vaultSecret'],
            'api_secret' => ['type' => 'input', 'renderType' => 'vaultSecret'],
        ]);

        $this->dataHandler->copyMappingArray = ['tx_test' => [42 => 100]];

        $connection = $this->createMock(Connection::class);
        $result     = $this->createMock(Result::class);
        $result->method('fetchAssociative')->willReturn([
            'api_key'    => self::EXISTING_UUID,
            'api_secret' => self::SECOND_UUID,
        ]);
        $connection->method('select')->willReturn($result);

        $this->connectionPool
            ->method('getConnectionForTable')
            ->willReturn($connection);

        // First field clones fine, second one cannot be read.
        $this->vaultService
            ->method('retrieve')
            ->willReturnCallback(static function (string $identifier): string {
                if ($identifier === self::EXISTING_UUID) {
                    return 'the-secret-value';
                }

                throw new VaultException(self::RETRIEVE_FAILED, 5457412304);
            });

        $clonedIdentifier = null;
        $this->vaultService
            ->expects(self::once())
            ->method('store')
            ->willReturnCallback(
                static function (string $identifier) use (&$clonedIdentifier): void {
                    $clonedIdentifier = $identifier;
                },
            );

        $this->vaultService
            ->expects(self::once())
            ->method('delete')
            ->willReturnCallback(
                static function (string $identifier, string $reason) use (&$clonedIdentifier): void {
                    self::assertSame($clonedIdentifier, $identifier, 'Only the clone of THIS copy may be deleted.');
                    self::assertStringContainsString('copy', $reason);
                },
            );

        $connection
            ->expects(self::once())
            ->method('update')
            ->with('tx_test', ['api_key' => '', 'api_secret' => ''], ['uid' => 100]);

        $this->subject->processCmdmap_postProcess(
            'copy',
            'tx_test',
            42,
            null,
            $this->dataHandler,
            false,
        );

        self::assertNotNull($clonedIdentifier, 'The first field must have been cloned before the failure.');
    }

    #[Test]
    public function cmdmapPostProcessBlanksFieldsEvenWhenTheRollbackDeleteFails(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key'    => ['type' => 'input', 'renderType' => 'vaultSecret'],
            'api_secret' => ['type' => 'input', 'renderType' => 'vaultSecret'],
        ]);

        $this->dataHandler->copyMappingArray = ['tx_test' => [42 => 100]];

        $connection = $this->createMock(Connection::class);
        $result     = $this->createMock(Result::class);
        $result->method('fetchAssociative')->willReturn([
            'api_key'    => self::EXISTING_UUID,
            'api_secret' => self::SECOND_UUID,
        ]);
        $connection->method('select')->willReturn($result);

        $this->connectionPool
            ->method('getConnectionForTable')
            ->willReturn($connection);

        $this->vaultService
            ->method('retrieve')
            ->willReturnCallback(static function (string $identifier): string {
                if ($identifier === self::EXISTING_UUID) {
                    return 'the-secret-value';
                }

                throw new VaultException(self::RETRIEVE_FAILED, 4012154927);
            });

        $this->vaultService
            ->method('delete')
            ->willThrowException(new VaultException('Rollback delete failed'));

        // An orphaned clone is inert; a copy still pointing at the source's
        // secret is not — so the blanking must happen regardless.
        $connection
            ->expects(self::once())
            ->method('update')
            ->with('tx_test', ['api_key' => '', 'api_secret' => ''], ['uid' => 100]);

        $this->dataHandler
            ->expects(self::once())
            ->method('log')
            ->with('tx_test', 100, 1, null, 2, self::stringContains('api_secret'));

        $this->subject->processCmdmap_postProcess(
            'copy',
            'tx_test',
            42,
            null,
            $this->dataHandler,
            false,
        );
    }

    #[Test]
    public function cmdmapPreProcessDeletesNoSecretWhenAnyFieldIsNotDeletable(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key'    => ['type' => 'input', 'renderType' => 'vaultSecret'],
            'api_secret' => ['type' => 'input', 'renderType' => 'vaultSecret'],
        ]);

        $connection = $this->createMock(Connection::class);
        $result     = $this->createMock(Result::class);
        $result->method('fetchAssociative')->willReturn([
            'api_key'    => self::EXISTING_UUID,
            'api_secret' => self::SECOND_UUID,
        ]);
        $connection->method('select')->willReturn($result);

        $this->connectionPool
            ->method('getConnectionForTable')
            ->willReturn($connection);

        // The FIRST field is deletable, the second is not: without a preflight
        // the first secret would already be gone — irrecoverably — by the time
        // the denial surfaces.
        $this->vaultService
            ->method('assertDeletable')
            ->willReturnCallback(static function (string $identifier): void {
                if ($identifier === self::SECOND_UUID) {
                    throw new VaultException('Delete permission denied', 9660657200);
                }
            });

        $this->vaultService
            ->expects(self::never())
            ->method('delete');

        $this->dataHandler
            ->expects(self::once())
            ->method('log')
            ->with('tx_test', 42, 3, null, 1, self::stringContains('api_secret'));

        $this->subject->processCmdmap_preProcess(
            'delete',
            'tx_test',
            42,
            null,
            $this->dataHandler,
            false,
        );

        $commandIsProcessed = false;
        $this->subject->processCmdmap(
            'delete',
            'tx_test',
            42,
            null,
            $commandIsProcessed,
            $this->dataHandler,
            false,
        );

        self::assertTrue($commandIsProcessed, 'The record delete must be cancelled.');
    }

    #[Test]
    public function cmdmapPreProcessTreatsAnAlreadyMissingSecretAsDeleted(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key'    => ['type' => 'input', 'renderType' => 'vaultSecret'],
            'api_secret' => ['type' => 'input', 'renderType' => 'vaultSecret'],
        ]);

        $connection = $this->createMock(Connection::class);
        $result     = $this->createMock(Result::class);
        $result->method('fetchAssociative')->willReturn([
            'api_key'    => self::EXISTING_UUID,
            'api_secret' => self::SECOND_UUID,
        ]);
        $connection->method('select')->willReturn($result);

        $this->connectionPool
            ->method('getConnectionForTable')
            ->willReturn($connection);

        $deleted = [];
        $this->vaultService
            ->method('delete')
            ->willReturnCallback(static function (string $identifier) use (&$deleted): void {
                if ($identifier === self::EXISTING_UUID) {
                    throw SecretNotFoundException::forIdentifier($identifier);
                }

                $deleted[] = $identifier;
            });

        $this->dataHandler
            ->expects(self::never())
            ->method('log');

        $this->subject->processCmdmap_preProcess(
            'delete',
            'tx_test',
            42,
            null,
            $this->dataHandler,
            false,
        );

        // A dangling reference must not stop the loop, and must not make the
        // record undeletable forever.
        self::assertSame([self::SECOND_UUID], $deleted);

        $commandIsProcessed = false;
        $this->subject->processCmdmap(
            'delete',
            'tx_test',
            42,
            null,
            $commandIsProcessed,
            $this->dataHandler,
            false,
        );

        self::assertFalse($commandIsProcessed, 'A missing secret must not cancel the record delete.');
    }

    #[Test]
    public function cmdmapPreProcessStopsDeletingAfterAMidSequenceFailure(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key'    => ['type' => 'input', 'renderType' => 'vaultSecret'],
            'api_secret' => ['type' => 'input', 'renderType' => 'vaultSecret'],
            'api_token'  => ['type' => 'input', 'renderType' => 'vaultSecret'],
        ]);

        $connection = $this->createMock(Connection::class);
        $result     = $this->createMock(Result::class);
        $result->method('fetchAssociative')->willReturn([
            'api_key'    => self::EXISTING_UUID,
            'api_secret' => self::SECOND_UUID,
            'api_token'  => self::THIRD_UUID,
        ]);
        $connection->method('select')->willReturn($result);

        $this->connectionPool
            ->method('getConnectionForTable')
            ->willReturn($connection);

        $deleted = [];
        $this->vaultService
            ->method('delete')
            ->willReturnCallback(static function (string $identifier) use (&$deleted): void {
                if ($identifier === self::SECOND_UUID) {
                    throw new VaultException('Audit write failed', 9781844315);
                }

                $deleted[] = $identifier;
            });

        $this->dataHandler
            ->expects(self::once())
            ->method('log')
            ->with('tx_test', 42, 3, null, 1, self::stringContains('api_secret'));

        $this->subject->processCmdmap_preProcess(
            'delete',
            'tx_test',
            42,
            null,
            $this->dataHandler,
            false,
        );

        // The record survives either way, so deleting the third secret would
        // only enlarge the unrecoverable damage.
        self::assertSame([self::EXISTING_UUID], $deleted);

        $commandIsProcessed = false;
        $this->subject->processCmdmap(
            'delete',
            'tx_test',
            42,
            null,
            $commandIsProcessed,
            $this->dataHandler,
            false,
        );

        self::assertTrue($commandIsProcessed, 'The record delete must be cancelled.');
    }

    /**
     * @param class-string<Throwable>      $writeFailureClass
     * @param class-string<Throwable>|null $blankFailureClass
     * @param class-string<Throwable>|null $deleteFailureClass
     */
    #[Test]
    #[DataProvider('cloneReferenceWriteFailures')]
    public function failedCloneReferenceWriteCompensatesEveryCreatedClone(
        string $writeFailureClass,
        ?string $blankFailureClass,
        ?string $deleteFailureClass,
    ): void {
        $this->mockTcaSchemaForTable(
            'tx_test',
            [
                'api_key'    => ['type' => 'input', 'renderType' => 'vaultSecret'],
                'api_secret' => ['type' => 'input', 'renderType' => 'vaultSecret'],
            ],
        );
        $sourceFields = ['api_key' => self::EXISTING_UUID, 'api_secret' => self::SECOND_UUID];
        $copiedFields = $sourceFields;
        /** @phpstan-ignore property.internal */
        $this->dataHandler->copyMappingArray = ['tx_test' => [42 => 100]];
        $writeFailure                        = new $writeFailureClass('synthetic copy reference write unavailable');
        $blankFailure                        = $blankFailureClass === null ? null : new $blankFailureClass('synthetic blanking unavailable');
        $deleteFailure                       = $deleteFailureClass === null ? null : new $deleteFailureClass('synthetic clone cleanup unavailable');
        $writes                              = [];
        $connection                          = $this->cloneReferenceConnection($sourceFields, $writes, $copiedFields, $writeFailure, $blankFailure);
        $this->connectionPool
            ->method('getConnectionForTable')
            ->willReturn($connection);
        $this->vaultService
            ->method('retrieve')
            ->willReturn('synthetic plaintext');
        $created = [];
        $this->vaultService
            ->method('store')
            ->willReturnCallback(
                static function (
                    string $identifier,
                    string $value,
                    array $options,
                ) use (&$created): void {
                    $created[] = [$identifier, $value, $options];
                },
            );
        $deleted = [];
        $this->vaultService
            ->method('delete')
            ->willReturnCallback(
                static function (
                    string $identifier,
                    string $reason,
                ) use (&$deleted, $deleteFailure): void {
                    $deleted[] = [$identifier, $reason];
                    if (count($deleted) === 1 && $deleteFailure !== null) {
                        throw $deleteFailure;
                    }
                },
            );
        $messages = [];
        $this->dataHandler
            ->method('log')
            ->willReturnCallback(
                static function (
                    string $table,
                    int $uid,
                    mixed $action,
                    mixed $unused,
                    mixed $severity,
                    string $detail,
                ) use (&$messages): void {
                    $messages[] = [$table, $uid, $action, $severity, $detail];
                },
            );
        $caught = null;

        try {
            $this->subject->processCmdmap_postProcess(
                'copy',
                'tx_test',
                42,
                null,
                $this->dataHandler,
                false,
            );
        } catch (Throwable $failure) {
            $caught = $failure;
        }

        self::assertNull(
            $caught,
            'A failed clone reference write must reach copy compensation.',
        );
        self::assertCount(2, $created);
        $cloneIds = array_column($created, 0);
        self::assertCount(2, array_unique($cloneIds));
        foreach ($cloneIds as $cloneId) {
            self::assertMatchesRegularExpression(self::UUID_PATTERN, $cloneId);
            self::assertNotContains($cloneId, $sourceFields);
        }

        self::assertSame(
            [
                [$cloneIds[0], 'Record copy rolled back'],
                [$cloneIds[1], 'Record copy rolled back'],
            ],
            $deleted,
        );
        self::assertSame(
            $blankFailure === null ? ['api_key' => '', 'api_secret' => ''] : $sourceFields,
            $copiedFields,
        );
        self::assertCount(2, $writes);
        self::assertSame(
            [
                'tx_test',
                ['api_key' => $cloneIds[0], 'api_secret' => $cloneIds[1]],
                ['uid' => 100],
            ],
            $writes[0],
        );
        self::assertSame(
            ['tx_test', ['api_key' => '', 'api_secret' => ''], ['uid' => 100]],
            $writes[1],
        );
        self::assertCount(1, $messages);
        self::assertSame(
            ['tx_test', 100, 1, 2],
            array_slice($messages[0], 0, 4),
        );
        self::assertStringContainsString(
            $blankFailure === null ? 'all vault fields' : 'needs manual review',
            $messages[0][4],
        );
        self::assertStringNotContainsString(
            $writeFailure->getMessage(),
            $messages[0][4],
        );
        self::assertStringNotContainsString(
            'synthetic plaintext',
            $messages[0][4],
        );
    }

    /**
     * @return iterable<string, array{class-string<Throwable>, class-string<Throwable>|null, class-string<Throwable>|null}>
     */
    public static function cloneReferenceWriteFailures(): iterable
    {
        yield 'exception/update, successful compensation' => [RuntimeException::class, null, null];
        yield 'error/update, successful compensation' => [Error::class, null, null];
        yield 'exception/update, exception/blank' => [RuntimeException::class, RuntimeException::class, null];
        yield 'error/update, error/blank' => [Error::class, Error::class, null];
        yield 'exception/update, error/blank' => [RuntimeException::class, Error::class, null];
        yield 'error/update, exception/blank' => [Error::class, RuntimeException::class, null];
        yield 'exception/update, exception/cleanup' => [RuntimeException::class, null, RuntimeException::class];
        yield 'exception/update, error/cleanup' => [RuntimeException::class, null, Error::class];
    }

    /**
     * A write in a workspace whose live-record lookup fails cannot tell
     * whether it changes an existing secret: the field is left out and the
     * editor is told (#589).
     */
    #[Test]
    public function aWorkspaceWriteIsLeftOutWhenTheLiveLookupFails(): void
    {
        $this->mockVersionedTable();
        $this->dataHandler->BE_USER = $this->backendUserIn(1);
        $this->connectionPool->method('getConnectionForTable')->willThrowException(new RuntimeException('db down', 1795200001));
        $this->dataHandler->expects(self::once())->method('log')->with(
            'tx_test',
            7,
            2,
            null,
            1,
            self::stringContains('was not saved and the stored secret was left unchanged'),
        );
        $this->vaultService->expects(self::never())->method('rotate');
        $this->vaultService->expects(self::never())->method('store');

        $fieldArray = ['api_key' => ['value' => 'rotated', '_vault_identifier' => self::EXISTING_UUID, '_vault_checksum' => 'checksum']];
        $this->subject->processDatamap_preProcessFieldArray($fieldArray, 'tx_test', 7, $this->dataHandler);
        $this->subject->processDatamap_afterDatabaseOperations('update', 'tx_test', 7, $fieldArray, $this->dataHandler);

        self::assertArrayNotHasKey('api_key', $fieldArray, 'The field must not be written');
    }

    /**
     * A version of a live record that holds a secret: a change of that
     * secret in the workspace is refused with an error.
     */
    #[Test]
    public function aWorkspaceChangeOfAnExistingSecretIsRefused(): void
    {
        $this->mockVersionedTable();
        $this->dataHandler->BE_USER = $this->backendUserIn(1);
        $this->mockRows(['t3ver_wsid' => 1, 't3ver_oid' => 5, 'api_key' => self::EXISTING_UUID], ['api_key' => self::EXISTING_UUID]);
        $this->dataHandler->expects(self::once())->method('log')->with(
            'tx_test',
            7,
            2,
            null,
            1,
            self::stringContains('can only be changed in the live workspace'),
        );
        $this->vaultService->expects(self::never())->method('rotate');

        $fieldArray = ['title' => 'Changed', 'api_key' => ['value' => 'rotated', '_vault_identifier' => self::EXISTING_UUID, '_vault_checksum' => 'checksum']];
        $this->subject->processDatamap_preProcessFieldArray($fieldArray, 'tx_test', 7, $this->dataHandler);
        $this->subject->processDatamap_afterDatabaseOperations('update', 'tx_test', 7, $fieldArray, $this->dataHandler);

        self::assertSame(['title' => 'Changed'], $fieldArray, 'Only the vault field is left out');
    }

    /**
     * A version whose live record holds no secret: a new secret is stored
     * for the version.
     */
    #[Test]
    public function aNewSecretInAWorkspaceIsStoredForTheVersion(): void
    {
        $this->mockVersionedTable();
        $this->dataHandler->BE_USER = $this->backendUserIn(1);
        $this->mockRows(['t3ver_wsid' => 1, 't3ver_oid' => 5, 'api_key' => ''], ['api_key' => '']);
        $this->dataHandler->expects(self::never())->method('log');

        $fieldArray = ['api_key' => 'new-secret'];
        $this->subject->processDatamap_preProcessFieldArray($fieldArray, 'tx_test', 7, $this->dataHandler);

        self::assertIsString($fieldArray['api_key']);
        self::assertMatchesRegularExpression(self::UUID_PATTERN, $fieldArray['api_key']);
    }

    /**
     * A record that exists only in the workspace has no live secret.
     */
    #[Test]
    public function aWorkspaceOnlyRecordMayChangeItsSecret(): void
    {
        $this->mockVersionedTable();
        $this->dataHandler->BE_USER = $this->backendUserIn(1);
        $this->mockRows(['t3ver_wsid' => 1, 't3ver_oid' => 0, 'api_key' => self::EXISTING_UUID]);
        $this->dataHandler->expects(self::never())->method('log');

        $fieldArray = ['api_key' => ['value' => 'rotated', '_vault_identifier' => self::EXISTING_UUID, '_vault_checksum' => 'checksum']];
        $this->subject->processDatamap_preProcessFieldArray($fieldArray, 'tx_test', 7, $this->dataHandler);

        self::assertSame(self::EXISTING_UUID, $fieldArray['api_key']);
    }

    /**
     * In the live workspace a write rotates the submitted identifier and
     * reads no live record.
     */
    #[Test]
    public function aLiveWorkspaceWriteReadsNoLiveRecord(): void
    {
        $this->mockVersionedTable();
        $this->dataHandler->BE_USER = $this->backendUserIn(0);
        $this->connectionPool->expects(self::never())->method('getConnectionForTable');

        $fieldArray = ['api_key' => ['value' => 'rotated', '_vault_identifier' => self::EXISTING_UUID, '_vault_checksum' => 'checksum']];
        $this->subject->processDatamap_preProcessFieldArray($fieldArray, 'tx_test', 7, $this->dataHandler);

        self::assertSame(self::EXISTING_UUID, $fieldArray['api_key']);
    }

    /**
     * Only a publish (`swap` or `publish`) replaces the live record's values;
     * other `version` actions read no live record.
     */
    #[Test]
    public function aVersionCommandThatDoesNotPublishReadsNoLiveRecord(): void
    {
        $this->mockVersionedTable();
        $this->dataHandler->BE_USER = $this->backendUserIn(1);
        $this->connectionPool->expects(self::never())->method('getConnectionForTable');

        $this->subject->processCmdmap_preProcess('version', 'tx_test', 7, ['action' => 'new'], $this->dataHandler, false);
        $this->subject->processCmdmap_postProcess('version', 'tx_test', 7, ['action' => 'new'], $this->dataHandler, false);
    }

    /**
     * A publish whose vault fields cannot be compared with the live record
     * is reported as an error.
     */
    #[Test]
    public function aPublishWhoseLookupFailsIsReported(): void
    {
        $this->mockVersionedTable();
        $this->dataHandler->BE_USER = $this->backendUserIn(1);
        $this->connectionPool->method('getConnectionForTable')->willThrowException(new RuntimeException('db down', 1795200002));
        $this->dataHandler->expects(self::once())->method('log')->with('tx_test', 7, 2, null, 1, self::stringContains('could not be compared with the live record before publishing'));

        $command = ['action' => 'publish', 'swapWith' => 8];
        $this->subject->processCmdmap_preProcess('version', 'tx_test', 7, $command, $this->dataHandler, false);
    }

    /**
     * A version that holds something other than the live secret gets the
     * live identifier before core publishes it. When core did not publish
     * it (the version row is still there), it gets back what it held, and
     * nothing is deleted.
     */
    #[Test]
    public function aVersionCoreDidNotPublishGetsBackWhatItHeld(): void
    {
        $this->mockVersionedTable();
        $this->dataHandler->BE_USER = $this->backendUserIn(1);
        $connection                 = $this->mockRows(['api_key' => self::EXISTING_UUID], ['t3ver_oid' => 7, 'api_key' => self::SECOND_UUID]);
        $connection->method('count')->willReturn(1);
        $updates = [];
        $connection->expects(self::exactly(2))->method('update')->willReturnCallback(
            static function (string $table, array $data, array $criteria) use (&$updates): int {
                $updates[] = [$table, $data, $criteria];

                return 1;
            },
        );
        $this->vaultService->expects(self::never())->method('rotate');
        $this->vaultService->expects(self::never())->method('delete');

        $command = ['action' => 'swap', 'swapWith' => 8];
        $this->subject->processCmdmap_preProcess('version', 'tx_test', 7, $command, $this->dataHandler, false);
        $this->subject->processCmdmap_postProcess('version', 'tx_test', 7, $command, $this->dataHandler, false);

        self::assertSame([
            ['tx_test', ['api_key' => self::EXISTING_UUID], ['uid' => 8]],
            ['tx_test', ['api_key' => self::SECOND_UUID], ['uid' => 8]],
        ], $updates, 'The version gets the live identifier, then back what it held');
    }

    /**
     * After the publish the secret the version held, which the live record
     * did not take, is deleted once no row holds it.
     */
    #[Test]
    public function aSecretThePublishDidNotHandOverIsDeleted(): void
    {
        $this->mockDiscard(holders: 0);
        $this->dataHandler->BE_USER = $this->backendUserIn(1);
        $connection                 = $this->mockRows(['api_key' => self::EXISTING_UUID], ['t3ver_oid' => 7, 'api_key' => self::SECOND_UUID]);
        $connection->method('count')->willReturn(0);
        $connection->expects(self::once())->method('update')->with('tx_test', ['api_key' => self::EXISTING_UUID], ['uid' => 8]);
        $this->vaultService->expects(self::once())->method('delete')->with(self::SECOND_UUID, 'Workspace version published over a live secret');

        $command = ['action' => 'publish', 'swapWith' => 8];
        $this->subject->processCmdmap_preProcess('version', 'tx_test', 7, $command, $this->dataHandler, false);
        $this->subject->processCmdmap_postProcess('version', 'tx_test', 7, $command, $this->dataHandler, false);
    }

    /**
     * A version that shares the live identifier needs nothing.
     */
    #[Test]
    public function aVersionSharingTheLiveSecretIsPublishedUnchanged(): void
    {
        $this->mockVersionedTable();
        $this->dataHandler->BE_USER = $this->backendUserIn(1);
        $connection                 = $this->mockRows(['api_key' => self::EXISTING_UUID], ['t3ver_oid' => 7, 'api_key' => self::EXISTING_UUID]);
        $connection->expects(self::never())->method('update');
        $this->vaultService->expects(self::never())->method('delete');

        $command = ['action' => 'publish', 'swapWith' => 8];
        $this->subject->processCmdmap_preProcess('version', 'tx_test', 7, $command, $this->dataHandler, false);
        $this->subject->processCmdmap_postProcess('version', 'tx_test', 7, $command, $this->dataHandler, false);
    }

    /**
     * Fails the first update (the clone reference write); later updates
     * (the blanking) fail with $blankFailure or apply to $copiedFields.
     *
     * @param array<string, string>                           $sourceFields
     * @param list<array{string, array<mixed>, array<mixed>}> $writes
     * @param array<string, mixed>                            $copiedFields
     */
    private function cloneReferenceConnection(
        array $sourceFields,
        array &$writes,
        array &$copiedFields,
        Throwable $writeFailure,
        ?Throwable $blankFailure,
    ): Connection {
        $result = self::createStub(Result::class);
        $result->method('fetchAssociative')->willReturn($sourceFields);
        $connection = self::createStub(Connection::class);
        $connection->method('select')->willReturn($result);
        $connection
            ->method('update')
            ->willReturnCallback(
                static function (
                    string $table,
                    array $values,
                    array $where,
                ) use (&$writes, &$copiedFields, $writeFailure, $blankFailure): int {
                    $writes[] = [$table, $values, $where];
                    if (count($writes) === 1) {
                        throw $writeFailure;
                    }

                    if ($blankFailure instanceof Throwable) {
                        throw $blankFailure;
                    }

                    $copiedFields = array_replace($copiedFields, $values);

                    return 1;
                },
            );

        return $connection;
    }

    /**
     * A workspace-aware tx_test with a vault field.
     */
    private function mockVersionedTable(): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key' => ['type' => 'input', 'renderType' => 'vaultSecret'],
        ]);
        $GLOBALS['TCA']['tx_test']['ctrl']['versioningWS'] = true;
    }

    /**
     * A connection whose selects return the given rows in turn.
     *
     * @param array<string, mixed> ...$rows
     */
    private function mockRows(array ...$rows): Connection&MockObject
    {
        $result = $this->createMock(Result::class);
        $result->method('fetchAssociative')->willReturnOnConsecutiveCalls(...array_values($rows));
        $connection = $this->createMock(Connection::class);
        $connection->method('select')->willReturn($result);
        $this->connectionPool->method('getConnectionForTable')->willReturn($connection);

        return $connection;
    }

    private function hookWith(RecordLinkFactoryInterface $recordLinkFactory): DataHandlerHook
    {
        $vaultFieldResolver = new VaultFieldResolver(
            $this->vaultService,
            $this->tcaSchemaFactory,
            $this->createMock(LoggerInterface::class),
        );

        return new DataHandlerHook(
            $this->connectionPool,
            $this->vaultService,
            $vaultFieldResolver,
            new TranslationSharedSecretResolver($this->connectionPool, $vaultFieldResolver),
            new PendingSecretExtractor(),
            new PendingSecretPersister($this->vaultService, $this->flashMessageService),
            new VaultFailureReporter($this->failureLogger),
            new VaultFieldPermissionService(),
            new FlexFormVaultHook(
                $this->connectionPool,
                $this->tcaSchemaFactory,
                $this->vaultService,
                $this->createMock(FlexFormTools::class),
                $this->flashMessageService,
                new VaultFailureReporter($this->failureLogger),
                new TranslationSharedSecretResolver($this->connectionPool, $vaultFieldResolver),
                $recordLinkFactory,
            ),
            $recordLinkFactory,
        );
    }

    /**
     * A workspace-aware tx_test with a vault field, the holder count a lookup
     * of the identifier returns, and the workspace version a live-uid lookup
     * returns.
     *
     * @param array<string, mixed>|null $version
     */
    private function mockDiscard(int|false $holders, ?array $version = null): void
    {
        $this->mockTcaSchemaForTable('tx_test', [
            'api_key' => ['type' => 'input', 'renderType' => 'vaultSecret'],
        ]);
        $GLOBALS['TCA']['tx_test']['ctrl']['versioningWS'] = true;

        $result = $this->createMock(Result::class);
        $result->method('fetchOne')->willReturn($holders);
        $result->method('fetchAssociative')->willReturn($version ?? false);

        $queryBuilder = $this->createMock(QueryBuilder::class);
        $queryBuilder->method('count')->willReturnSelf();
        $queryBuilder->method('select')->willReturnSelf();
        $queryBuilder->method('from')->willReturnSelf();
        $queryBuilder->method('where')->willReturnSelf();
        $queryBuilder->method('andWhere')->willReturnSelf();
        $queryBuilder->method('executeQuery')->willReturn($result);

        $this->connectionPool->method('getQueryBuilderForTable')->willReturn($queryBuilder);
    }

    /**
     * Discard tx_test:7 inside a 'version' command of the DataHandler, whose
     * user works in $workspace.
     *
     * @param array<string, mixed> $record
     */
    private function discardInCommand(array $record, int $workspace = 1): void
    {
        $this->dataHandler->BE_USER = $this->backendUserIn($workspace);
        $command                    = ['action' => 'clearWSID'];

        $this->subject->processCmdmap_preProcess('version', 'tx_test', 7, $command, $this->dataHandler, false);
        $this->subject->processCmdmap_discardAction('tx_test', 7, $record);
        $this->subject->processCmdmap_postProcess('version', 'tx_test', 7, $command, $this->dataHandler, false);
    }

    /**
     * A workspace-aware tx_test whose delete preProcess reads $row, with no
     * other row holding its identifier, in workspace 1.
     *
     * @param array<string, mixed> $row
     */
    private function mockWorkspaceDeleteOf(array $row): void
    {
        $this->mockDiscard(holders: 0);
        $this->dataHandler->BE_USER = $this->backendUserIn(1);

        $result = $this->createMock(Result::class);
        $result->method('fetchAssociative')->willReturn($row);
        $connection = $this->createMock(Connection::class);
        $connection->method('select')->willReturn($result);
        $this->connectionPool->method('getConnectionForTable')->willReturn($connection);
    }

    private function backendUserIn(int $workspace): BackendUserAuthentication&MockObject
    {
        $backendUser            = $this->createMock(BackendUserAuthentication::class);
        $backendUser->workspace = $workspace;

        return $backendUser;
    }
}
