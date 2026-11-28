<?php

/*
 * Copyright (c) 2025-2026 Netresearch DTT GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Hook;

use Doctrine\DBAL\Result;
use InvalidArgumentException;
use Netresearch\NrVault\Exception\SecretNotFoundException;
use Netresearch\NrVault\Exception\VaultException;
use Netresearch\NrVault\Hook\FlexFormVaultHook;
use Netresearch\NrVault\Hook\RecordLinkFactory;
use Netresearch\NrVault\Hook\VaultFailureReporter;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Tests\Unit\TestCase;
use Netresearch\NrVault\Utility\TranslationSharedSecretResolver;
use Netresearch\NrVault\Utility\VaultFieldResolver;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\MockObject\MockObject;
use Psr\Log\LoggerInterface;
use RuntimeException;
use Throwable;
use TYPO3\CMS\Core\Configuration\FlexForm\FlexFormTools;
use TYPO3\CMS\Core\Database\Connection;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\Database\Query\QueryBuilder;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Messaging\FlashMessageService;
use TYPO3\CMS\Core\Schema\Field\FieldCollection;
use TYPO3\CMS\Core\Schema\Field\FieldTypeInterface;
use TYPO3\CMS\Core\Schema\TcaSchema;
use TYPO3\CMS\Core\Schema\TcaSchemaFactory;

use function array_keys;
use function is_string;
use function sprintf;

#[CoversClass(FlexFormVaultHook::class)]
#[AllowMockObjectsWithoutExpectations]
final class FlexFormVaultHookTest extends TestCase
{
    private const UUID_PATTERN = '/^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i';

    private const VAULT_UUID = '01937b6e-4b6c-7abc-8def-0123456789ab';

    private const EXISTING_UUID = '01234567-89ab-7cde-8f01-23456789abcd';

    private const RECORD_DELETED = 'Record deleted';

    /**
     * The correlation reference {@see VaultFailureReporter} puts into the
     * user-facing message: 8 random bytes, hex-encoded.
     */
    private const REFERENCE_PATTERN = '/\b[0-9a-f]{16}\b/';

    protected TcaSchemaFactory&MockObject $tcaSchemaFactory;

    private ConnectionPool&MockObject $connectionPool;

    private VaultServiceInterface&MockObject $vaultService;

    private FlexFormTools&MockObject $flexFormTools;

    private DataHandler&MockObject $dataHandler;

    private FlexFormVaultHook $subject;

    protected function setUp(): void
    {
        parent::setUp();

        $this->connectionPool   = $this->createMock(ConnectionPool::class);
        $this->tcaSchemaFactory = $this->createMock(TcaSchemaFactory::class);
        $this->vaultService     = $this->createMock(VaultServiceInterface::class);
        $this->flexFormTools    = $this->createMock(FlexFormTools::class);
        $this->dataHandler      = $this->createMock(DataHandler::class);
        $flashMessageService    = $this->createStub(FlashMessageService::class);

        $this->subject = new FlexFormVaultHook(
            $this->connectionPool,
            $this->tcaSchemaFactory,
            $this->vaultService,
            $this->flexFormTools,
            $flashMessageService,
            new VaultFailureReporter(self::createStub(LoggerInterface::class)),
            new TranslationSharedSecretResolver(
                $this->connectionPool,
                new VaultFieldResolver(
                    $this->vaultService,
                    $this->tcaSchemaFactory,
                    self::createStub(LoggerInterface::class),
                ),
            ),
            new RecordLinkFactory($this->connectionPool, $this->tcaSchemaFactory),
        );
    }

    // ---- processDatamap_preProcessFieldArray tests ----

    #[Test]
    public function processDatamapPreProcessFieldArraySkipsUnknownTable(): void
    {
        $this->tcaSchemaFactory
            ->expects(self::atLeastOnce())
            ->method('has')
            ->with('unknown_table')
            ->willReturn(false);

        $fieldArray         = ['field' => 'value'];
        $originalFieldArray = $fieldArray;

        $this->subject->processDatamap_preProcessFieldArray(
            $fieldArray,
            'unknown_table',
            'NEW123',
        );

        self::assertSame($originalFieldArray, $fieldArray);
    }

    #[Test]
    public function processDatamapPreProcessFieldArraySkipsNonFlexFields(): void
    {
        $field = $this->createMock(FieldTypeInterface::class);
        $field->method('getName')->willReturn('title');
        $field->method('getConfiguration')->willReturn(['type' => 'input']);

        $schema = $this->createMock(TcaSchema::class);
        $schema->method('getFields')->willReturn($this->createFieldCollection(['title' => $field]));

        $this->tcaSchemaFactory->method('has')->willReturn(true);
        $this->tcaSchemaFactory->method('get')->willReturn($schema);

        $fieldArray         = ['title' => 'Test'];
        $originalFieldArray = $fieldArray;

        $this->subject->processDatamap_preProcessFieldArray(
            $fieldArray,
            'tt_content',
            1,
        );

        self::assertSame($originalFieldArray, $fieldArray);
    }

    #[Test]
    public function processDatamapPreProcessFieldArraySkipsFlexFieldNotInFieldArray(): void
    {
        $field = $this->createMock(FieldTypeInterface::class);
        $field->method('getName')->willReturn('pi_flexform');
        $field->method('getConfiguration')->willReturn(['type' => 'flex']);

        $schema = $this->createMock(TcaSchema::class);
        $schema->method('getFields')->willReturn($this->createFieldCollection(['pi_flexform' => $field]));

        $this->tcaSchemaFactory->method('has')->willReturn(true);
        $this->tcaSchemaFactory->method('get')->willReturn($schema);

        $fieldArray = ['title' => 'Test'];

        $this->subject->processDatamap_preProcessFieldArray(
            $fieldArray,
            'tt_content',
            1,
        );

        self::assertSame(['title' => 'Test'], $fieldArray);
    }

    #[Test]
    public function processDatamapPreProcessFieldArraySkipsNonArrayFlexData(): void
    {
        $field = $this->createMock(FieldTypeInterface::class);
        $field->method('getName')->willReturn('pi_flexform');
        $field->method('getConfiguration')->willReturn(['type' => 'flex']);

        $schema = $this->createMock(TcaSchema::class);
        $schema->method('getFields')->willReturn($this->createFieldCollection(['pi_flexform' => $field]));

        $this->tcaSchemaFactory->method('has')->willReturn(true);
        $this->tcaSchemaFactory->method('get')->willReturn($schema);

        $fieldArray = [
            'title'       => 'Test',
            'pi_flexform' => 'not-an-array',
        ];

        $this->subject->processDatamap_preProcessFieldArray(
            $fieldArray,
            'tt_content',
            1,
        );

        self::assertSame('not-an-array', $fieldArray['pi_flexform']);
    }

    #[Test]
    public function processDatamapAfterDatabaseOperationsProcessesPendingSecrets(): void
    {
        $this->dataHandler->substNEWwithIDs = [];

        $this->subject->processDatamap_afterDatabaseOperations(
            'update',
            'tt_content',
            1,
            [],
            $this->dataHandler,
        );

        self::assertTrue(true);
    }

    #[Test]
    public function processDatamapAfterDatabaseOperationsResolvesNewRecordUid(): void
    {
        $this->dataHandler->substNEWwithIDs = ['NEW123' => 456];

        $this->subject->processDatamap_afterDatabaseOperations(
            'new',
            'tt_content',
            'NEW123',
            [],
            $this->dataHandler,
        );

        self::assertTrue(true);
    }

    #[Test]
    public function processDatamapPreProcessFieldArrayHandlesFlexFormWithNoDataStructure(): void
    {
        $field = $this->createMock(FieldTypeInterface::class);
        $field->method('getName')->willReturn('pi_flexform');
        $field->method('getConfiguration')->willReturn(['type' => 'flex']);

        $schema = $this->createMock(TcaSchema::class);
        $schema->method('getFields')->willReturn($this->createFieldCollection(['pi_flexform' => $field]));

        $this->tcaSchemaFactory->method('has')->willReturn(true);
        $this->tcaSchemaFactory->method('get')->willReturn($schema);

        $this->flexFormTools
            ->method('getDataStructureIdentifier')
            ->willThrowException(new InvalidArgumentException('No data structure'));

        $fieldArray = [
            'pi_flexform' => [
                'data' => [
                    'sDEF' => [
                        'lDEF' => [
                            'field' => ['vDEF' => 'value'],
                        ],
                    ],
                ],
            ],
        ];

        $this->subject->processDatamap_preProcessFieldArray(
            $fieldArray,
            'tt_content',
            1,
        );

        self::assertSame('value', $fieldArray['pi_flexform']['data']['sDEF']['lDEF']['field']['vDEF']);
    }

    /**
     * The data structure of a FlexForm field is selected by the table, the field
     * name and the record type. Looking it up with empty names and the submitted
     * FlexForm array as the record row fails on every supported TYPO3 version,
     * which silently disabled the vault handling entirely.
     */
    #[Test]
    public function processDatamapPreProcessFieldArrayLooksUpDataStructureForTheActualField(): void
    {
        $this->mockFlexFieldSchema('tt_content', ['pi_flexform']);

        $connection = $this->createMock(Connection::class);
        $result     = $this->createMock(Result::class);
        $result->method('fetchAssociative')->willReturn(['uid' => 42, 'CType' => 'my_plugin']);
        $connection->method('select')->willReturn($result);
        $this->connectionPool->method('getConnectionForTable')->willReturn($connection);

        $this->flexFormTools
            ->expects(self::once())
            ->method('getDataStructureIdentifier')
            ->with(
                ['config' => ['type' => 'flex']],
                'tt_content',
                'pi_flexform',
                self::callback(
                    static fn (array $row): bool => ($row['CType'] ?? null) === 'my_plugin'
                        && !isset($row['data']),
                ),
            )
            ->willReturn('test-ds');

        $this->flexFormTools->method('parseDataStructureByIdentifier')->willReturn(['sheets' => []]);

        $fieldArray = [
            'pi_flexform' => [
                'data' => [
                    'sDEF' => [
                        'lDEF' => [
                            'field' => ['vDEF' => 'value'],
                        ],
                    ],
                ],
            ],
        ];

        $this->subject->processDatamap_preProcessFieldArray($fieldArray, 'tt_content', 42);
    }

    /**
     * A submitted vault value whose field the data structure does not describe as
     * a vaultSecret element must not be handed to DataHandler: it would be
     * serialised into the FlexForm XML as cleartext.
     */
    #[Test]
    public function processDatamapPreProcessFieldArrayDiscardsVaultPlaintextForUnknownField(): void
    {
        $this->mockFlexFieldSchema('tt_content', ['pi_flexform']);

        $this->flexFormTools->method('getDataStructureIdentifier')->willReturn('test-ds');
        $this->flexFormTools
            ->method('parseDataStructureByIdentifier')
            ->willReturn([
                'sheets' => [
                    'sDEF' => [
                        'ROOT' => [
                            'el' => [
                                'someOtherField' => [
                                    'config' => ['type' => 'input'],
                                ],
                            ],
                        ],
                    ],
                ],
            ]);

        $this->vaultService->expects(self::never())->method('store');

        $fieldArray = [
            'pi_flexform' => [
                'data' => [
                    'sDEF' => [
                        'lDEF' => [
                            'apiKey' => [
                                'vDEF' => [
                                    'value'             => 'smuggled-plaintext',
                                    '_vault_identifier' => '',
                                ],
                            ],
                        ],
                    ],
                ],
            ],
        ];

        $this->subject->processDatamap_preProcessFieldArray($fieldArray, 'tt_content', 'NEW1');

        self::assertSame('', $this->flexValueOf($fieldArray));
        self::assertStringNotContainsString(
            'smuggled-plaintext',
            (string) json_encode($fieldArray),
        );
    }

    /**
     * Counterpart to the test above: an untouched empty vault field carries no
     * plaintext, so it must be left exactly as submitted.
     */
    #[Test]
    public function processDatamapPreProcessFieldArrayKeepsEmptyVaultSubmissionUntouched(): void
    {
        $this->mockFlexFieldSchema('tt_content', ['pi_flexform']);

        $this->flexFormTools
            ->method('getDataStructureIdentifier')
            ->willThrowException(new InvalidArgumentException('No data structure'));

        $submitted = [
            'pi_flexform' => [
                'data' => [
                    'sDEF' => [
                        'lDEF' => [
                            'apiKey' => [
                                'vDEF' => [
                                    'value'             => '',
                                    '_vault_identifier' => '',
                                ],
                            ],
                        ],
                    ],
                ],
            ],
        ];
        $fieldArray = $submitted;

        $this->subject->processDatamap_preProcessFieldArray($fieldArray, 'tt_content', 'NEW1');

        self::assertSame($submitted, $fieldArray);
    }

    #[Test]
    public function processDatamapPreProcessFieldArrayHandlesNonVaultRenderType(): void
    {
        $this->mockFlexFieldSchema('tt_content', ['pi_flexform']);

        $this->flexFormTools
            ->method('getDataStructureIdentifier')
            ->willReturn('test-ds');

        $this->flexFormTools
            ->method('parseDataStructureByIdentifier')
            ->willReturn([
                'sheets' => [
                    'sDEF' => [
                        'ROOT' => [
                            'el' => [
                                'myField' => [
                                    'config' => [
                                        'type'       => 'input',
                                        'renderType' => 'inputDateTime',
                                    ],
                                ],
                            ],
                        ],
                    ],
                ],
            ]);

        $fieldArray = [
            'pi_flexform' => [
                'data' => [
                    'sDEF' => [
                        'lDEF' => [
                            'myField' => ['vDEF' => '2024-01-01'],
                        ],
                    ],
                ],
            ],
        ];

        $this->subject->processDatamap_preProcessFieldArray(
            $fieldArray,
            'tt_content',
            1,
        );

        self::assertSame('2024-01-01', $fieldArray['pi_flexform']['data']['sDEF']['lDEF']['myField']['vDEF']);
    }

    #[Test]
    public function processDatamapPreProcessFieldArrayProcessesVaultSecretField(): void
    {
        $this->mockFlexFieldSchema('tt_content', ['pi_flexform']);

        $this->flexFormTools
            ->method('getDataStructureIdentifier')
            ->willReturn('test-ds');

        $this->flexFormTools
            ->method('parseDataStructureByIdentifier')
            ->willReturn([
                'sheets' => [
                    'sDEF' => [
                        'ROOT' => [
                            'el' => [
                                'settings.apiKey' => [
                                    'config' => [
                                        'type'       => 'input',
                                        'renderType' => 'vaultSecret',
                                    ],
                                ],
                            ],
                        ],
                    ],
                ],
            ]);

        $fieldArray = [
            'pi_flexform' => [
                'data' => [
                    'sDEF' => [
                        'lDEF' => [
                            'settings.apiKey' => [
                                'vDEF' => [
                                    'value'             => 'my-secret-api-key',
                                    '_vault_identifier' => '',
                                    '_vault_checksum'   => '',
                                ],
                            ],
                        ],
                    ],
                ],
            ],
        ];

        $this->subject->processDatamap_preProcessFieldArray(
            $fieldArray,
            'tt_content',
            1,
        );

        $vDEF = $fieldArray['pi_flexform']['data']['sDEF']['lDEF']['settings.apiKey']['vDEF'];

        self::assertMatchesRegularExpression(self::UUID_PATTERN, $vDEF);
    }

    #[Test]
    public function processDatamapPreProcessFieldArrayHandlesExistingVaultIdentifier(): void
    {
        $this->mockFlexFieldSchema('tt_content', ['pi_flexform']);

        $this->flexFormTools
            ->method('getDataStructureIdentifier')
            ->willReturn('test-ds');

        $this->flexFormTools
            ->method('parseDataStructureByIdentifier')
            ->willReturn([
                'sheets' => [
                    'sDEF' => [
                        'ROOT' => [
                            'el' => [
                                'settings.password' => [
                                    'config' => [
                                        'type'       => 'input',
                                        'renderType' => 'vaultSecret',
                                    ],
                                ],
                            ],
                        ],
                    ],
                ],
            ]);

        $existingUuid = self::EXISTING_UUID;
        $fieldArray   = [
            'pi_flexform' => [
                'data' => [
                    'sDEF' => [
                        'lDEF' => [
                            'settings.password' => [
                                'vDEF' => [
                                    'value'             => 'new-password',
                                    '_vault_identifier' => $existingUuid,
                                    '_vault_checksum'   => 'abc123',
                                ],
                            ],
                        ],
                    ],
                ],
            ],
        ];

        $this->subject->processDatamap_preProcessFieldArray(
            $fieldArray,
            'tt_content',
            1,
        );

        $vDEF = $fieldArray['pi_flexform']['data']['sDEF']['lDEF']['settings.password']['vDEF'];
        self::assertSame($existingUuid, $vDEF);
    }

    #[Test]
    public function processDatamapPreProcessFieldArrayHandlesEmptySecretValue(): void
    {
        $this->mockFlexFieldSchema('tt_content', ['pi_flexform']);

        $this->flexFormTools->method('getDataStructureIdentifier')->willReturn('test-ds');
        $this->flexFormTools->method('parseDataStructureByIdentifier')->willReturn([
            'sheets' => ['sDEF' => ['ROOT' => ['el' => ['settings.token' => ['config' => ['type' => 'input', 'renderType' => 'vaultSecret']]]]]],
        ]);

        $fieldArray = [
            'pi_flexform' => [
                'data' => ['sDEF' => ['lDEF' => ['settings.token' => ['vDEF' => ['value' => '', '_vault_identifier' => '', '_vault_checksum' => '']]]]],
            ],
        ];

        $this->subject->processDatamap_preProcessFieldArray($fieldArray, 'tt_content', 1);

        self::assertIsArray($fieldArray['pi_flexform']['data']['sDEF']['lDEF']['settings.token']['vDEF']);
    }

    #[Test]
    public function processDatamapPreProcessFieldArrayHandlesStringVDEFValue(): void
    {
        $this->mockFlexFieldSchema('tt_content', ['pi_flexform']);

        $this->flexFormTools->method('getDataStructureIdentifier')->willReturn('test-ds');
        $this->flexFormTools->method('parseDataStructureByIdentifier')->willReturn([
            'sheets' => ['sDEF' => ['ROOT' => ['el' => ['settings.secret' => ['config' => ['type' => 'input', 'renderType' => 'vaultSecret']]]]]],
        ]);

        $fieldArray = [
            'pi_flexform' => [
                'data' => ['sDEF' => ['lDEF' => ['settings.secret' => ['vDEF' => 'plain-string-secret']]]],
            ],
        ];

        $this->subject->processDatamap_preProcessFieldArray($fieldArray, 'tt_content', 1);

        $vDEF = $fieldArray['pi_flexform']['data']['sDEF']['lDEF']['settings.secret']['vDEF'];
        self::assertMatchesRegularExpression(self::UUID_PATTERN, $vDEF);
    }

    // ---- Section container support tests ----

    #[Test]
    public function processDatamapPreProcessFieldArrayHandlesSectionContainerVaultFields(): void
    {
        $this->mockFlexFieldSchema('tt_content', ['pi_flexform']);

        $this->flexFormTools->method('getDataStructureIdentifier')->willReturn('test-ds');
        $this->flexFormTools->method('parseDataStructureByIdentifier')->willReturn([
            'sheets' => [
                'sDEF' => [
                    'ROOT' => [
                        'el' => [
                            'credentials' => [
                                'section' => 1,
                                'el'      => [
                                    'credential' => [
                                        'el' => [
                                            'apiKey' => [
                                                'config' => ['type' => 'input', 'renderType' => 'vaultSecret'],
                                            ],
                                            'label' => [
                                                'config' => ['type' => 'input'],
                                            ],
                                        ],
                                    ],
                                ],
                            ],
                        ],
                    ],
                ],
            ],
        ]);

        $fieldArray = [
            'pi_flexform' => [
                'data' => [
                    'sDEF' => [
                        'lDEF' => [
                            'credentials' => [
                                'el' => [
                                    [
                                        'credential' => [
                                            'el' => [
                                                'apiKey' => [
                                                    'vDEF' => ['value' => 'secret-key-1', '_vault_identifier' => '', '_vault_checksum' => ''],
                                                ],
                                                'label' => ['vDEF' => 'My API Key'],
                                            ],
                                        ],
                                    ],
                                ],
                            ],
                        ],
                    ],
                ],
            ],
        ];

        $this->subject->processDatamap_preProcessFieldArray($fieldArray, 'tt_content', 1);

        $vDEF = $fieldArray['pi_flexform']['data']['sDEF']['lDEF']['credentials']['el'][0]['credential']['el']['apiKey']['vDEF'];
        self::assertMatchesRegularExpression(self::UUID_PATTERN, $vDEF);

        $labelVDEF = $fieldArray['pi_flexform']['data']['sDEF']['lDEF']['credentials']['el'][0]['credential']['el']['label']['vDEF'];
        self::assertSame('My API Key', $labelVDEF);
    }

    // ---- processCmdmap_deleteAction tests ----

    #[Test]
    public function deleteActionSkipsSoftDelete(): void
    {
        $this->mockFlexFieldSchema('tt_content', ['pi_flexform']);

        $GLOBALS['TCA']['tt_content']['ctrl']['delete'] = 'deleted';

        $recordWasDeleted = false;

        $this->vaultService->expects(self::never())->method('delete');

        $this->subject->processCmdmap_deleteAction(
            'tt_content',
            42,
            ['pi_flexform' => '<T3FlexForms>test</T3FlexForms>'],
            $recordWasDeleted,
            $this->dataHandler,
        );

        unset($GLOBALS['TCA']['tt_content']);
    }

    #[Test]
    public function deleteActionDeletesVaultSecretsOnHardDelete(): void
    {
        $this->stubDeleteDataStructure(['settings.apiKey']);
        $this->mockFlexFieldSchema('tx_test', ['pi_flexform']);

        $GLOBALS['TCA']['tx_test']['ctrl'] = [];

        $uuid = self::VAULT_UUID;
        $xml  = '<?xml version="1.0" encoding="utf-8" standalone="yes" ?><T3FlexForms><data><sheet index="sDEF"><language index="lDEF"><field index="settings.apiKey"><value index="vDEF">' . $uuid . '</value></field></language></sheet></data></T3FlexForms>';

        $this->vaultService
            ->expects(self::atLeastOnce())
            ->method('exists')
            ->with($uuid)
            ->willReturn(true);

        $this->vaultService
            ->expects(self::once())
            ->method('delete')
            ->with($uuid, self::RECORD_DELETED);

        $recordWasDeleted = false;

        $this->subject->processCmdmap_deleteAction(
            'tx_test',
            42,
            ['pi_flexform' => $xml],
            $recordWasDeleted,
            $this->dataHandler,
        );

        unset($GLOBALS['TCA']['tx_test']);
    }

    #[Test]
    public function deleteActionSkipsTableWithoutFlexFields(): void
    {
        $field = $this->createMock(FieldTypeInterface::class);
        $field->method('getName')->willReturn('title');
        $field->method('getConfiguration')->willReturn(['type' => 'input']);

        $schema = $this->createMock(TcaSchema::class);
        $schema->method('getFields')->willReturn($this->createFieldCollection(['title' => $field]));

        $this->tcaSchemaFactory->method('has')->willReturn(true);
        $this->tcaSchemaFactory->method('get')->willReturn($schema);

        $GLOBALS['TCA']['tx_test']['ctrl'] = [];

        $this->vaultService->expects(self::never())->method('delete');

        $recordWasDeleted = false;

        $this->subject->processCmdmap_deleteAction(
            'tx_test',
            42,
            ['title' => 'Some title'],
            $recordWasDeleted,
            $this->dataHandler,
        );

        unset($GLOBALS['TCA']['tx_test']);
    }

    #[Test]
    public function deleteActionSkipsEmptyFlexFormXml(): void
    {
        $this->mockFlexFieldSchema('tx_test', ['pi_flexform']);

        $GLOBALS['TCA']['tx_test']['ctrl'] = [];

        $this->vaultService->expects(self::never())->method('delete');

        $recordWasDeleted = false;

        $this->subject->processCmdmap_deleteAction(
            'tx_test',
            42,
            ['pi_flexform' => ''],
            $recordWasDeleted,
            $this->dataHandler,
        );

        unset($GLOBALS['TCA']['tx_test']);
    }

    #[Test]
    public function deleteActionLogsVaultExceptionOnDelete(): void
    {
        $this->stubDeleteDataStructure(['key']);
        $this->mockFlexFieldSchema('tx_test', ['pi_flexform']);

        $GLOBALS['TCA']['tx_test']['ctrl'] = [];

        $uuid = self::VAULT_UUID;
        $xml  = '<T3FlexForms><data><sheet index="sDEF"><language index="lDEF"><field index="key"><value index="vDEF">' . $uuid . '</value></field></language></sheet></data></T3FlexForms>';

        $this->vaultService->method('exists')->willReturn(true);
        $this->vaultService->method('delete')->willThrowException(new VaultException('Delete failed'));

        $this->dataHandler
            ->expects(self::once())
            ->method('log')
            ->with('tx_test', 42, 3, 0, 1, self::callback(
                // The DataHandler log detail is replayed to the editor, so it
                // must carry the correlation reference and NOT the cause
                // (which distinguishes "not found" from "access denied").
                static fn (string $message): bool => preg_match(self::REFERENCE_PATTERN, $message) === 1
                    && !str_contains($message, 'Delete failed'),
            ));

        $recordWasDeleted = false;

        $this->subject->processCmdmap_deleteAction(
            'tx_test',
            42,
            ['pi_flexform' => $xml],
            $recordWasDeleted,
            $this->dataHandler,
        );

        unset($GLOBALS['TCA']['tx_test']);
    }

    // ---- processCmdmap_postProcess copy tests ----

    #[Test]
    public function postProcessSkipsNonCopyCommand(): void
    {
        $this->vaultService->expects(self::never())->method('retrieve');

        $this->subject->processCmdmap_postProcess('delete', 'tt_content', 42, null, $this->dataHandler, false);
    }

    #[Test]
    public function postProcessSkipsCopyWithoutMappedNewId(): void
    {
        $this->dataHandler->copyMappingArray = [];

        $this->vaultService->expects(self::never())->method('retrieve');

        $this->subject->processCmdmap_postProcess('copy', 'tt_content', 42, null, $this->dataHandler, false);
    }

    #[Test]
    public function postProcessAcceptsArrayPasteUpdate(): void
    {
        // Regression for #207: on the localize / copy-to-language path TYPO3 core
        // reassigns $pasteUpdate from its `false` default to `$value['update']` (an
        // array) before invoking the hook. A `bool`-typed parameter threw a
        // TypeError at the signature, before the command guard could run.
        $this->dataHandler->copyMappingArray = [];

        $this->vaultService->expects(self::never())->method('retrieve');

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
    public function postProcessSkipsCopyForTableWithoutFlexFields(): void
    {
        $this->dataHandler->copyMappingArray = ['tx_test' => [42 => 100]];

        $field = $this->createMock(FieldTypeInterface::class);
        $field->method('getName')->willReturn('title');
        $field->method('getConfiguration')->willReturn(['type' => 'input']);

        $schema = $this->createMock(TcaSchema::class);
        $schema->method('getFields')->willReturn($this->createFieldCollection(['title' => $field]));

        $this->tcaSchemaFactory->method('has')->willReturn(true);
        $this->tcaSchemaFactory->method('get')->willReturn($schema);

        $this->vaultService->expects(self::never())->method('retrieve');

        $this->subject->processCmdmap_postProcess('copy', 'tx_test', 42, null, $this->dataHandler, false);
    }

    #[Test]
    public function postProcessSkipsCopyWhenCopiedRecordNotFound(): void
    {
        $this->dataHandler->copyMappingArray = ['tt_content' => [42 => 100]];

        $this->mockFlexFieldSchema('tt_content', ['pi_flexform']);

        $connection = $this->createMock(Connection::class);
        $result     = $this->createMock(Result::class);
        $result->method('fetchAssociative')->willReturn(false);
        $connection->method('select')->willReturn($result);

        $this->connectionPool->method('getConnectionForTable')->willReturn($connection);

        $this->vaultService->expects(self::never())->method('retrieve');

        $this->subject->processCmdmap_postProcess('copy', 'tt_content', 42, null, $this->dataHandler, false);
    }

    #[Test]
    public function postProcessCopiesFlexFormVaultSecretsSuccessfully(): void
    {
        $this->dataHandler->copyMappingArray = ['tt_content' => [42 => 100]];

        $this->mockFlexFieldSchema('tt_content', ['pi_flexform']);

        $sourceUuid = self::VAULT_UUID;
        $xml        = '<T3FlexForms><data><sheet index="sDEF"><language index="lDEF"><field index="key"><value index="vDEF">' . $sourceUuid . '</value></field></language></sheet></data></T3FlexForms>';

        $connection = $this->stubFlexRowQuery($xml);

        $this->vaultService->method('exists')->willReturn(true);
        $this->vaultService->expects(self::atLeastOnce())->method('retrieve')->with($sourceUuid)->willReturn('the-secret-value');

        $this->vaultService
            ->expects(self::once())
            ->method('store')
            ->with(
                self::matchesRegularExpression(self::UUID_PATTERN),
                'the-secret-value',
                self::callback(static fn (array $options): bool => $options['metadata']['table'] === 'tt_content'
                    && $options['metadata']['flexField'] === 'pi_flexform'
                    && $options['metadata']['uid'] === 100
                    && $options['metadata']['source'] === 'flexform_record_copy'
                    && $options['metadata']['copied_from'] === $sourceUuid),
            );

        $connection
            ->expects(self::once())
            ->method('update')
            ->with(
                'tt_content',
                self::callback(static fn (array $updates): bool => isset($updates['pi_flexform'])
                    && !str_contains($updates['pi_flexform'], $sourceUuid)),
                ['uid' => 100],
            );

        $this->subject->processCmdmap_postProcess('copy', 'tt_content', 42, null, $this->dataHandler, false);
    }

    #[Test]
    public function postProcessSkipsCopyWhenSourceSecretNotFound(): void
    {
        $this->dataHandler->copyMappingArray = ['tt_content' => [42 => 100]];

        $this->mockFlexFieldSchema('tt_content', ['pi_flexform']);

        $sourceUuid = self::VAULT_UUID;
        $xml        = '<T3FlexForms><data><sheet index="sDEF"><language index="lDEF"><field index="key"><value index="vDEF">' . $sourceUuid . '</value></field></language></sheet></data></T3FlexForms>';

        $connection = $this->stubFlexRowQuery($xml);

        $this->vaultService->method('exists')->willReturn(true);
        $this->vaultService->method('retrieve')->willReturn(null);
        $this->vaultService->expects(self::never())->method('store');

        // Fail closed: a duplicate whose source secret is gone must not keep
        // pointing at the source record's identifier.
        $connection
            ->expects(self::once())
            ->method('update')
            ->with(
                'tt_content',
                self::callback(static function (array $updates): bool {
                    $xml = $updates['pi_flexform'] ?? null;

                    return is_string($xml) && !str_contains($xml, self::VAULT_UUID);
                }),
                ['uid' => 100],
            );

        $this->subject->processCmdmap_postProcess('copy', 'tt_content', 42, null, $this->dataHandler, false);
    }

    #[Test]
    public function postProcessLogsVaultExceptionOnCopy(): void
    {
        $this->dataHandler->copyMappingArray = ['tt_content' => [42 => 100]];

        $this->mockFlexFieldSchema('tt_content', ['pi_flexform']);

        $sourceUuid = self::VAULT_UUID;
        $xml        = '<T3FlexForms><data><sheet index="sDEF"><language index="lDEF"><field index="key"><value index="vDEF">' . $sourceUuid . '</value></field></language></sheet></data></T3FlexForms>';

        $this->stubFlexRowQuery($xml);

        $this->vaultService->method('exists')->willReturn(true);
        $this->vaultService->method('retrieve')->willThrowException(new VaultException('Retrieve failed'));

        $this->dataHandler
            ->expects(self::once())
            ->method('log')
            ->with('tt_content', 100, 1, 0, 2, self::callback(
                static fn (string $message): bool => preg_match(self::REFERENCE_PATTERN, $message) === 1
                    && !str_contains($message, 'Retrieve failed'),
            ));

        $this->subject->processCmdmap_postProcess('copy', 'tt_content', 42, null, $this->dataHandler, false);
    }

    /**
     * Without its data structure the copy path cannot tell a vault position
     * from an ordinary element holding a UUID. It changes nothing — cloning or
     * clearing would rewrite ordinary content — and tells the editor that the
     * duplicate may still reference the source secrets.
     */
    #[Test]
    public function postProcessLeavesTheCopyAloneAndReportsWhenTheDataStructureDoesNotResolve(): void
    {
        $this->dataHandler->copyMappingArray = ['tt_content' => [42 => 100]];

        $this->mockFlexFieldSchema('tt_content', ['pi_flexform']);

        $xml = '<T3FlexForms><data><sheet index="sDEF"><language index="lDEF"><field index="key"><value index="vDEF">' . self::VAULT_UUID . '</value></field></language></sheet></data></T3FlexForms>';

        $connection = $this->stubFlexRowQuery($xml, false);

        $this->vaultService->method('exists')->willReturn(true);
        $this->vaultService->expects(self::never())->method('retrieve');
        $this->vaultService->expects(self::never())->method('store');
        $connection->expects(self::never())->method('update');

        $this->dataHandler
            ->expects(self::once())
            ->method('log')
            ->with('tt_content', 100, 1, null, 2, self::callback(
                static fn (string $message): bool => preg_match(self::REFERENCE_PATTERN, $message) === 1
                    && str_contains($message, 'pi_flexform')
                    && str_contains($message, 'could not be located')
                    && str_contains($message, 'may still reference'),
            ));

        $this->subject->processCmdmap_postProcess('copy', 'tt_content', 42, null, $this->dataHandler, false);
    }

    #[Test]
    public function postProcessSkipsCopyForEmptyFlexFormXml(): void
    {
        $this->dataHandler->copyMappingArray = ['tt_content' => [42 => 100]];

        $this->mockFlexFieldSchema('tt_content', ['pi_flexform']);

        $connection = $this->createMock(Connection::class);
        $result     = $this->createMock(Result::class);
        $result->method('fetchAssociative')->willReturn(['pi_flexform' => '']);
        $connection->method('select')->willReturn($result);

        $this->connectionPool->method('getConnectionForTable')->willReturn($connection);

        $this->vaultService->expects(self::never())->method('retrieve');

        $this->subject->processCmdmap_postProcess('copy', 'tt_content', 42, null, $this->dataHandler, false);
    }

    // ---- Record duplication context ----

    #[Test]
    public function duplicationPassClearsTheDuplicatedIdentifierInsteadOfStoringIt(): void
    {
        $this->stubVaultSecretDataStructure();

        $this->dataHandler->dontProcessTransformations = true;
        $this->subject->processCmdmap_preProcess('copy', 'tt_content', 42, null, $this->dataHandler, false);

        $this->vaultService->expects(self::never())->method('store');

        $fieldArray = $this->flexFieldArrayWithValue(self::VAULT_UUID);
        $this->subject->processDatamap_preProcessFieldArray($fieldArray, 'tt_content', 'NEW1', $this->dataHandler);

        self::assertSame('', $this->flexValueOf($fieldArray));
    }

    /**
     * Without a duplicating command, an identifier-shaped value is just a value
     * somebody submitted: it must become a NEW secret, never a reference to the
     * existing one — that would hand the submitter another record's secret.
     */
    #[Test]
    public function anOrdinaryWriteNeverAdoptsASubmittedVaultIdentifier(): void
    {
        $this->stubVaultSecretDataStructure();

        $this->dataHandler->dontProcessTransformations = true;

        $fieldArray = $this->flexFieldArrayWithValue(self::VAULT_UUID);
        $this->subject->processDatamap_preProcessFieldArray($fieldArray, 'tt_content', 'NEW1', $this->dataHandler);

        $storedValue = $this->flexValueOf($fieldArray);
        self::assertNotSame(self::VAULT_UUID, $storedValue);
        self::assertMatchesRegularExpression(self::UUID_PATTERN, $storedValue);
    }

    #[Test]
    public function theDuplicationContextEndsWithTheCommand(): void
    {
        $this->stubVaultSecretDataStructure();

        $this->dataHandler->dontProcessTransformations = true;
        $this->subject->processCmdmap_preProcess('copy', 'tt_content', 42, null, $this->dataHandler, false);
        $this->subject->processCmdmap_postProcess('copy', 'tt_content', 42, null, $this->dataHandler, false);

        $fieldArray = $this->flexFieldArrayWithValue(self::VAULT_UUID);
        $this->subject->processDatamap_preProcessFieldArray($fieldArray, 'tt_content', 'NEW1', $this->dataHandler);

        self::assertNotSame('', $this->flexValueOf($fieldArray));
    }

    // ---- storeFlexFormSecret via processDatamap_afterDatabaseOperations ----

    #[Test]
    public function afterDatabaseOperationsStoresNewSecret(): void
    {
        $this->dataHandler->substNEWwithIDs = [];

        // Prime pending secrets via processDatamap_preProcessFieldArray
        $this->mockFlexFieldSchema('tt_content', ['pi_flexform']);
        $this->flexFormTools->method('getDataStructureIdentifier')->willReturn('test-ds');
        $this->flexFormTools->method('parseDataStructureByIdentifier')->willReturn([
            'sheets' => ['sDEF' => ['ROOT' => ['el' => ['settings.apiKey' => ['config' => ['type' => 'input', 'renderType' => 'vaultSecret']]]]]],
        ]);

        $fieldArray = [
            'pi_flexform' => [
                'data' => ['sDEF' => ['lDEF' => ['settings.apiKey' => ['vDEF' => ['value' => 'my-secret', '_vault_identifier' => '', '_vault_checksum' => '']]]]],
            ],
        ];

        $this->subject->processDatamap_preProcessFieldArray($fieldArray, 'tt_content', 5);

        // Now trigger afterDatabaseOperations — should call store
        $this->vaultService
            ->expects(self::once())
            ->method('store')
            ->with(
                self::anything(),
                'my-secret',
                self::callback(static fn (array $opts): bool => $opts['metadata']['table'] === 'tt_content' && $opts['metadata']['uid'] === 5),
            );

        $this->subject->processDatamap_afterDatabaseOperations('update', 'tt_content', 5, [], $this->dataHandler);
    }

    #[Test]
    public function afterDatabaseOperationsRotatesExistingSecret(): void
    {
        $this->dataHandler->substNEWwithIDs = [];

        $existingUuid = self::EXISTING_UUID;

        $this->mockFlexFieldSchema('tt_content', ['pi_flexform']);
        $this->flexFormTools->method('getDataStructureIdentifier')->willReturn('test-ds');
        $this->flexFormTools->method('parseDataStructureByIdentifier')->willReturn([
            'sheets' => ['sDEF' => ['ROOT' => ['el' => ['settings.token' => ['config' => ['type' => 'input', 'renderType' => 'vaultSecret']]]]]],
        ]);

        $fieldArray = [
            'pi_flexform' => [
                'data' => ['sDEF' => ['lDEF' => ['settings.token' => ['vDEF' => ['value' => 'updated-secret', '_vault_identifier' => $existingUuid, '_vault_checksum' => 'abc123']]]]],
            ],
        ];

        $this->subject->processDatamap_preProcessFieldArray($fieldArray, 'tt_content', 10);

        $this->vaultService
            ->expects(self::once())
            ->method('rotate')
            ->with($existingUuid, 'updated-secret', 'FlexForm field updated');

        $this->subject->processDatamap_afterDatabaseOperations('update', 'tt_content', 10, [], $this->dataHandler);
    }

    #[Test]
    public function afterDatabaseOperationsDeletesSecretWhenExplicitlyCleared(): void
    {
        $this->dataHandler->substNEWwithIDs = [];

        $existingUuid = self::EXISTING_UUID;

        $this->mockFlexFieldSchema('tt_content', ['pi_flexform']);
        $this->flexFormTools->method('getDataStructureIdentifier')->willReturn('test-ds');
        $this->flexFormTools->method('parseDataStructureByIdentifier')->willReturn([
            'sheets' => ['sDEF' => ['ROOT' => ['el' => ['settings.token' => ['config' => ['type' => 'input', 'renderType' => 'vaultSecret']]]]]],
        ]);

        // Empty value with a blanked checksum (the clear control) → delete.
        $fieldArray = [
            'pi_flexform' => [
                'data' => ['sDEF' => ['lDEF' => ['settings.token' => ['vDEF' => ['value' => '', '_vault_identifier' => $existingUuid, '_vault_checksum' => '']]]]],
            ],
        ];

        $this->subject->processDatamap_preProcessFieldArray($fieldArray, 'tt_content', 15);

        $this->vaultService
            ->expects(self::once())
            ->method('delete')
            ->with($existingUuid, 'FlexForm field cleared');

        $this->subject->processDatamap_afterDatabaseOperations('update', 'tt_content', 15, [], $this->dataHandler);
    }

    /**
     * Regression for issue #223 (FlexForm-embedded vault field): an untouched
     * re-save submits an empty value but keeps the checksum. The stored secret
     * must be preserved, not deleted.
     */
    #[Test]
    public function afterDatabaseOperationsKeepsSecretWhenFieldLeftUntouched(): void
    {
        $this->dataHandler->substNEWwithIDs = [];

        $existingUuid = self::EXISTING_UUID;

        $this->mockFlexFieldSchema('tt_content', ['pi_flexform']);
        $this->flexFormTools->method('getDataStructureIdentifier')->willReturn('test-ds');
        $this->flexFormTools->method('parseDataStructureByIdentifier')->willReturn([
            'sheets' => ['sDEF' => ['ROOT' => ['el' => ['settings.token' => ['config' => ['type' => 'input', 'renderType' => 'vaultSecret']]]]]],
        ]);

        // Empty value but the checksum is still present → left untouched.
        $fieldArray = [
            'pi_flexform' => [
                'data' => ['sDEF' => ['lDEF' => ['settings.token' => ['vDEF' => ['value' => '', '_vault_identifier' => $existingUuid, '_vault_checksum' => 'abc123']]]]],
            ],
        ];

        $this->subject->processDatamap_preProcessFieldArray($fieldArray, 'tt_content', 15);

        // The submitted array collapses back to the existing identifier, and the
        // vault is left untouched.
        self::assertSame($existingUuid, $fieldArray['pi_flexform']['data']['sDEF']['lDEF']['settings.token']['vDEF']);
        $this->vaultService->expects(self::never())->method('delete');
        $this->vaultService->expects(self::never())->method('rotate');

        $this->subject->processDatamap_afterDatabaseOperations('update', 'tt_content', 15, [], $this->dataHandler);
    }

    #[Test]
    public function afterDatabaseOperationsLogsErrorOnVaultException(): void
    {
        $this->dataHandler->substNEWwithIDs = [];

        $this->mockFlexFieldSchema('tt_content', ['pi_flexform']);
        $this->flexFormTools->method('getDataStructureIdentifier')->willReturn('test-ds');
        $this->flexFormTools->method('parseDataStructureByIdentifier')->willReturn([
            'sheets' => ['sDEF' => ['ROOT' => ['el' => ['settings.key' => ['config' => ['type' => 'input', 'renderType' => 'vaultSecret']]]]]],
        ]);

        $fieldArray = [
            'pi_flexform' => [
                'data' => ['sDEF' => ['lDEF' => ['settings.key' => ['vDEF' => ['value' => 'secret-val', '_vault_identifier' => '', '_vault_checksum' => '']]]]],
            ],
        ];

        $this->subject->processDatamap_preProcessFieldArray($fieldArray, 'tt_content', 20);

        $this->vaultService
            ->method('store')
            ->willThrowException(new VaultException('Store failed'));

        $this->dataHandler
            ->expects(self::once())
            ->method('log')
            ->with('tt_content', 20, 2, 0, 1, self::callback(
                static fn (string $message): bool => preg_match(self::REFERENCE_PATTERN, $message) === 1
                    && !str_contains($message, 'Store failed'),
            ));

        $this->subject->processDatamap_afterDatabaseOperations('update', 'tt_content', 20, [], $this->dataHandler);
    }

    #[Test]
    public function afterDatabaseOperationsResolvesNewRecordUidFromSubstMap(): void
    {
        $this->dataHandler->substNEWwithIDs = ['NEW456' => 789];

        // No pending secrets — just verifying uid resolution works without error
        $this->subject->processDatamap_afterDatabaseOperations('new', 'tt_content', 'NEW456', [], $this->dataHandler);

        self::assertTrue(true);
    }

    #[Test]
    public function processDatamapPreProcessFieldArraySkipsFieldDataWithNoDataKey(): void
    {
        $this->mockFlexFieldSchema('tt_content', ['pi_flexform']);
        $this->flexFormTools->method('getDataStructureIdentifier')->willReturn('test-ds');
        $this->flexFormTools->method('parseDataStructureByIdentifier')->willReturn([
            'sheets' => ['sDEF' => ['ROOT' => ['el' => ['field' => ['config' => ['renderType' => 'vaultSecret']]]]]],
        ]);

        // FlexForm data without 'data' key
        $fieldArray = [
            'pi_flexform' => ['no_data_key' => []],
        ];

        $this->subject->processDatamap_preProcessFieldArray($fieldArray, 'tt_content', 1);

        // Should not throw or modify data
        self::assertArrayNotHasKey('data', $fieldArray['pi_flexform']);
    }

    // ---- Security: XXE / Billion-Laughs hardening ----

    #[Test]
    public function parseFlexFormRejectsXxePayload(): void
    {
        $this->vaultService
            ->method('getMetadata')
            ->willThrowException(SecretNotFoundException::forIdentifier(self::VAULT_UUID));
        // The delete path gates on a preg_match_all() scan of the raw XML; once
        // it finds an identifier-shaped string it parses the value with
        // GeneralUtility::xml2arrayProcess() (ext/xml xml_parse_into_struct(),
        // as the copy path does), never with simplexml_load_string() or
        // DOMDocument with LIBXML_NOENT.
        //
        // This test is a REGRESSION GUARD: whichever parser the hook uses, the
        // XXE payload must not reach a vault call.
        //
        // We verify the XXE payload does NOT result in /etc/passwd content appearing
        // in any identifier extracted or vault operation triggered.

        $xxeXml = <<<'XML'
            <?xml version="1.0" encoding="utf-8"?>
            <!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
            <T3FlexForms>
              <data>
                <sheet index="sDEF">
                  <language index="lDEF">
                    <field index="settings.apiKey">
                      <value index="vDEF">&xxe;01937b6e-4b6c-7abc-8def-0123456789ab</value>
                    </field>
                  </language>
                </sheet>
              </data>
            </T3FlexForms>
            XML;

        // The hook must NOT call vaultService->delete() for any identifier
        // that contains /etc/passwd content. It should only match the UUID.
        $this->vaultService
            ->method('exists')
            ->willReturn(false); // no vault entry for extracted identifiers

        $this->vaultService->expects(self::never())->method('delete');

        $GLOBALS['TCA']['tx_test']['ctrl'] = [];
        $this->mockFlexFieldSchema('tx_test', ['pi_flexform']);

        $recordWasDeleted = false;
        $this->subject->processCmdmap_deleteAction(
            'tx_test',
            42,
            ['pi_flexform' => $xxeXml],
            $recordWasDeleted,
            $this->dataHandler,
        );

        unset($GLOBALS['TCA']['tx_test']);

        // If we reach here without the hook expanding &xxe; to file contents, the guard holds.
        self::assertTrue(true, 'Hook processed XXE payload without expanding entities');
    }

    #[Test]
    public function parseFlexFormRejectsBillionLaughs(): void
    {
        $this->vaultService
            ->method('getMetadata')
            ->willThrowException(SecretNotFoundException::forIdentifier(self::VAULT_UUID));
        // Billion-laughs (XML bomb) via nested entity expansion.
        // Same rationale as parseFlexFormRejectsXxePayload: the value reaches
        // xml2arrayProcess() only after the identifier scan. This test guards
        // against memory exhaustion through that parse.

        $billionLaughsXml = <<<'XML'
            <?xml version="1.0"?>
            <!DOCTYPE lolz [
              <!ENTITY lol "lol">
              <!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
              <!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">
            ]>
            <T3FlexForms>
              <data>
                <sheet index="sDEF">
                  <language index="lDEF">
                    <field index="settings.token">
                      <value index="vDEF">&lol3;01937b6e-4b6c-7abc-8def-0123456789ab</value>
                    </field>
                  </language>
                </sheet>
              </data>
            </T3FlexForms>
            XML;

        $memBefore = memory_get_peak_usage();

        $this->vaultService->method('exists')->willReturn(false);
        $this->vaultService->expects(self::never())->method('delete');

        $GLOBALS['TCA']['tx_test']['ctrl'] = [];
        $this->mockFlexFieldSchema('tx_test', ['pi_flexform']);

        $recordWasDeleted = false;
        $this->subject->processCmdmap_deleteAction(
            'tx_test',
            42,
            ['pi_flexform' => $billionLaughsXml],
            $recordWasDeleted,
            $this->dataHandler,
        );

        unset($GLOBALS['TCA']['tx_test']);

        $memAfter = memory_get_peak_usage();

        // Memory delta must be well below 10 MB — entity expansion would cause gigabytes.
        $memDeltaMb = ($memAfter - $memBefore) / 1024 / 1024;
        self::assertLessThan(
            10.0,
            $memDeltaMb,
            sprintf('Memory delta %.2f MB exceeds 10 MB — possible entity expansion', $memDeltaMb),
        );
    }

    // =========================================================================
    // Strict-assertion tests — kill IncrementInteger/DecrementInteger/CastInt/
    // Concat/ConcatOperandRemoval mutators on FlexFormVaultHook.
    // =========================================================================

    /**
     * Kill ConcatOperandRemoval + Concat mutations on the DataHandler log message.
     * The message must contain BOTH the literal prefix AND the generic failure
     * sentence — never the exception text, which is an existence oracle.
     */
    #[Test]
    public function deleteActionLogMessageHasExactPrefix(): void
    {
        $this->stubDeleteDataStructure(['key']);
        $this->mockFlexFieldSchema('tx_test', ['pi_flexform']);

        $GLOBALS['TCA']['tx_test']['ctrl'] = [];

        $uuid = self::VAULT_UUID;
        $xml  = '<T3FlexForms><data><sheet index="sDEF"><language index="lDEF"><field index="key"><value index="vDEF">' . $uuid . '</value></field></language></sheet></data></T3FlexForms>';

        $this->vaultService->method('exists')->willReturn(true);
        $this->vaultService->method('delete')->willThrowException(new VaultException('Boom'));

        // Kills ConcatOperandRemoval: prefix and message must both appear in exact order.
        $this->dataHandler
            ->expects(self::once())
            ->method('log')
            ->with(
                'tx_test',
                42,
                3,
                0,
                1,
                self::callback(
                    static fn (string $message): bool => str_starts_with($message, 'Vault error during delete for FlexForm field: ')
                    && preg_match(self::REFERENCE_PATTERN, $message) === 1
                    && !str_contains($message, 'Boom'),
                ),
            );

        $recordWasDeleted = false;

        $this->subject->processCmdmap_deleteAction(
            'tx_test',
            42,
            ['pi_flexform' => $xml],
            $recordWasDeleted,
            $this->dataHandler,
        );

        unset($GLOBALS['TCA']['tx_test']);
    }

    /**
     * Kill ConcatOperandRemoval on the copy-error message.
     */
    #[Test]
    public function postProcessLogMessageOnCopyContainsFieldNameAndError(): void
    {
        $this->dataHandler->copyMappingArray = ['tt_content' => [42 => 100]];

        $this->mockFlexFieldSchema('tt_content', ['pi_flexform']);

        $sourceUuid = self::VAULT_UUID;
        $xml        = '<T3FlexForms><data><sheet index="sDEF"><language index="lDEF"><field index="key"><value index="vDEF">' . $sourceUuid . '</value></field></language></sheet></data></T3FlexForms>';

        $this->stubFlexRowQuery($xml);

        $this->vaultService->method('exists')->willReturn(true);
        $this->vaultService->method('retrieve')->willThrowException(new VaultException('CopyBoom'));

        $this->dataHandler
            ->expects(self::once())
            ->method('log')
            ->with(
                'tt_content',
                100,
                1,
                0,
                2,
                self::callback(static fn (string $msg): bool => str_contains($msg, 'pi_flexform')
                    && preg_match(self::REFERENCE_PATTERN, $msg) === 1
                    && !str_contains($msg, 'CopyBoom')
                    && str_contains($msg, 'Vault error during copy')),
            );

        $this->subject->processCmdmap_postProcess('copy', 'tt_content', 42, null, $this->dataHandler, false);
    }

    /**
     * Kill ConcatOperandRemoval on the store-error flash message format.
     */
    #[Test]
    public function afterDatabaseOperationsLogMessageContainsFieldPathAndError(): void
    {
        $this->dataHandler->substNEWwithIDs = [];

        $this->mockFlexFieldSchema('tt_content', ['pi_flexform']);
        $this->flexFormTools->method('getDataStructureIdentifier')->willReturn('test-ds');
        $this->flexFormTools->method('parseDataStructureByIdentifier')->willReturn([
            'sheets' => ['sDEF' => ['ROOT' => ['el' => ['settings.key' => ['config' => ['type' => 'input', 'renderType' => 'vaultSecret']]]]]],
        ]);

        $fieldArray = [
            'pi_flexform' => [
                'data' => ['sDEF' => ['lDEF' => ['settings.key' => ['vDEF' => ['value' => 'v', '_vault_identifier' => '', '_vault_checksum' => '']]]]],
            ],
        ];

        $this->subject->processDatamap_preProcessFieldArray($fieldArray, 'tt_content', 20);

        $this->vaultService
            ->method('store')
            ->willThrowException(new VaultException('StoreExplode'));

        $this->dataHandler
            ->expects(self::once())
            ->method('log')
            ->with(
                'tt_content',
                20,
                2,
                0,
                1,
                self::callback(static fn (string $msg): bool => str_contains($msg, 'settings.key')
                    && preg_match(self::REFERENCE_PATTERN, $msg) === 1
                    && !str_contains($msg, 'StoreExplode')),
            );

        $this->subject->processDatamap_afterDatabaseOperations('update', 'tt_content', 20, [], $this->dataHandler);
    }

    /**
     * Kill CastInt + Coalesce mutations on the substNEWwithIDs lookup.
     *
     * @return iterable<string, array{string, string|int, array<string, int>, int}>
     */
    public static function newRecordUidResolutionProvider(): iterable
    {
        yield 'status=new, subst found → uses substituted uid' => ['new', 'NEW123', ['NEW123' => 456], 456];
        yield 'status=new, subst missing → keeps raw id 0 (string NEW123 non-numeric)' => ['new', 'NEW123', [], 0];
        yield 'status=new, subst returns numeric string' => ['new', 'NEW777', ['NEW777' => 99], 99];
        yield 'status=update, ignores substMap' => ['update', 5, ['NEW123' => 456], 5];
        yield 'status=update, id is string numeric' => ['update', '42', [], 42];
    }

    /**
     * @param array<string, int> $substMap
     */
    #[Test]
    #[DataProvider('newRecordUidResolutionProvider')]
    public function afterDatabaseOperationsUidResolutionBoundary(
        string $status,
        string|int $id,
        array $substMap,
        int $expectedUid,
    ): void {
        $this->dataHandler->substNEWwithIDs = $substMap;

        // Prime a pending secret so we can observe the uid passed to vaultService->store.
        $this->mockFlexFieldSchema('tt_content', ['pi_flexform']);
        $this->flexFormTools->method('getDataStructureIdentifier')->willReturn('ds');
        $this->flexFormTools->method('parseDataStructureByIdentifier')->willReturn([
            'sheets' => ['sDEF' => ['ROOT' => ['el' => ['k' => ['config' => ['type' => 'input', 'renderType' => 'vaultSecret']]]]]],
        ]);

        $fieldArray = [
            'pi_flexform' => [
                'data' => ['sDEF' => ['lDEF' => ['k' => ['vDEF' => ['value' => 'secret', '_vault_identifier' => '', '_vault_checksum' => '']]]]],
            ],
        ];

        $this->subject->processDatamap_preProcessFieldArray($fieldArray, 'tt_content', $id);

        $capturedUid = null;
        $this->vaultService
            ->method('store')
            ->willReturnCallback(static function (string $ident, string $val, array $opts) use (&$capturedUid): void {
                $capturedUid = $opts['metadata']['uid'] ?? null;
            });

        $this->subject->processDatamap_afterDatabaseOperations($status, 'tt_content', $id, [], $this->dataHandler);

        self::assertSame($expectedUid, $capturedUid);
    }

    /**
     * Kill ArrayItemRemoval on the store() options array:
     * - 'table' must be exact table name
     * - 'flexField', 'sheet', 'fieldPath' must be present
     * - 'source' must be 'flexform_field'
     */
    #[Test]
    public function storeOptionsContainAllRequiredKeysWithExactValues(): void
    {
        $this->dataHandler->substNEWwithIDs = [];

        $this->mockFlexFieldSchema('tt_content', ['pi_flexform']);
        $this->flexFormTools->method('getDataStructureIdentifier')->willReturn('ds');
        $this->flexFormTools->method('parseDataStructureByIdentifier')->willReturn([
            'sheets' => ['sDEF' => ['ROOT' => ['el' => ['settings.api' => ['config' => ['type' => 'input', 'renderType' => 'vaultSecret']]]]]],
        ]);

        $fieldArray = [
            'pi_flexform' => [
                'data' => ['sDEF' => ['lDEF' => ['settings.api' => ['vDEF' => ['value' => 'my-secret', '_vault_identifier' => '', '_vault_checksum' => '']]]]],
            ],
        ];

        $this->subject->processDatamap_preProcessFieldArray($fieldArray, 'tt_content', 5);

        $capturedOptions = null;
        $this->vaultService
            ->method('store')
            ->willReturnCallback(static function (string $id, string $v, array $opts) use (&$capturedOptions): void {
                // The record link goes under `metadata` (#565).
                self::assertSame(['metadata'], array_keys($opts));
                $capturedOptions = $opts['metadata'];
            });

        $this->subject->processDatamap_afterDatabaseOperations('update', 'tt_content', 5, [], $this->dataHandler);

        self::assertIsArray($capturedOptions);
        // Each key must exist AND have exact value — kills ArrayItemRemoval
        // and Coalesce mutations on the options payload.
        self::assertSame('tt_content', $capturedOptions['table']);
        self::assertSame('pi_flexform', $capturedOptions['flexField']);
        self::assertSame('sDEF', $capturedOptions['sheet']);
        self::assertSame('settings.api', $capturedOptions['fieldPath']);
        self::assertSame(5, $capturedOptions['uid']);
        self::assertSame('flexform_field', $capturedOptions['source']);
    }

    /**
     * Kill Coalesce mutation on the copy-store options.
     */
    #[Test]
    public function copyStoreOptionsContainExactKeysWithSourceCopy(): void
    {
        $this->dataHandler->copyMappingArray = ['tt_content' => [42 => 100]];

        $this->mockFlexFieldSchema('tt_content', ['pi_flexform']);

        $sourceUuid = self::VAULT_UUID;
        $xml        = '<T3FlexForms><data><sheet index="sDEF"><language index="lDEF"><field index="key"><value index="vDEF">' . $sourceUuid . '</value></field></language></sheet></data></T3FlexForms>';

        $this->stubFlexRowQuery($xml);

        $this->vaultService->method('exists')->willReturn(true);
        $this->vaultService->expects(self::atLeastOnce())->method('retrieve')->with($sourceUuid)->willReturn('secret-val');

        $capturedOptions = null;
        $this->vaultService
            ->method('store')
            ->willReturnCallback(static function (string $id, string $v, array $opts) use (&$capturedOptions): void {
                // The record link goes under `metadata` (#565).
                self::assertSame(['metadata'], array_keys($opts));
                $capturedOptions = $opts['metadata'];
            });

        $this->subject->processCmdmap_postProcess('copy', 'tt_content', 42, null, $this->dataHandler, false);

        self::assertIsArray($capturedOptions);
        // Kills ArrayItem / Coalesce on the copy options.
        self::assertSame('tt_content', $capturedOptions['table']);
        self::assertSame('pi_flexform', $capturedOptions['flexField']);
        self::assertSame(100, $capturedOptions['uid']);
        self::assertSame('flexform_record_copy', $capturedOptions['source']);
        self::assertSame($sourceUuid, $capturedOptions['copied_from']);
    }

    /**
     * Kill Continue_ mutations (continue → break) inside the fields-loop.
     * If a `continue` is mutated to `break`, secondary vault fields are missed.
     */
    #[Test]
    public function processingTwoFlexFieldsProcessesBoth(): void
    {
        $field1 = $this->createMock(FieldTypeInterface::class);
        $field1->method('getName')->willReturn('flex_one');
        $field1->method('getConfiguration')->willReturn(['type' => 'flex']);

        $field2 = $this->createMock(FieldTypeInterface::class);
        $field2->method('getName')->willReturn('flex_two');
        $field2->method('getConfiguration')->willReturn(['type' => 'flex']);

        $schema = $this->createMock(TcaSchema::class);
        $schema->method('getFields')->willReturn(new FieldCollection(['flex_one' => $field1, 'flex_two' => $field2]));

        $this->tcaSchemaFactory->method('has')->willReturn(true);
        $this->tcaSchemaFactory->method('get')->willReturn($schema);

        $this->flexFormTools->method('getDataStructureIdentifier')->willReturn('ds');
        $this->flexFormTools->method('parseDataStructureByIdentifier')->willReturn([
            'sheets' => ['sDEF' => ['ROOT' => ['el' => ['k' => ['config' => ['type' => 'input', 'renderType' => 'vaultSecret']]]]]],
        ]);

        // Provide both flex fields with secret values.
        $fieldArray = [
            'flex_one' => [
                'data' => ['sDEF' => ['lDEF' => ['k' => ['vDEF' => ['value' => 'secret-1', '_vault_identifier' => '', '_vault_checksum' => '']]]]],
            ],
            'flex_two' => [
                'data' => ['sDEF' => ['lDEF' => ['k' => ['vDEF' => ['value' => 'secret-2', '_vault_identifier' => '', '_vault_checksum' => '']]]]],
            ],
        ];

        $this->subject->processDatamap_preProcessFieldArray($fieldArray, 'tt_content', 1);

        // Both fields must have been rewritten to UUIDs.
        $v1 = $fieldArray['flex_one']['data']['sDEF']['lDEF']['k']['vDEF'];
        $v2 = $fieldArray['flex_two']['data']['sDEF']['lDEF']['k']['vDEF'];

        self::assertMatchesRegularExpression(self::UUID_PATTERN, $v1);
        self::assertMatchesRegularExpression(self::UUID_PATTERN, $v2);

        // If Continue_ is mutated to break, field two is never touched.
        self::assertNotSame($v1, $v2);
    }

    /**
     * Kill Identical mutation `=== 'new'` vs `!== 'new'` — status other than
     * 'new' must NOT consult substNEWwithIDs.
     */
    #[Test]
    public function afterDatabaseOperationsUpdateStatusIgnoresSubstMap(): void
    {
        $this->dataHandler->substNEWwithIDs = ['anything' => 999];

        $this->mockFlexFieldSchema('tt_content', ['pi_flexform']);
        $this->flexFormTools->method('getDataStructureIdentifier')->willReturn('ds');
        $this->flexFormTools->method('parseDataStructureByIdentifier')->willReturn([
            'sheets' => ['sDEF' => ['ROOT' => ['el' => ['k' => ['config' => ['type' => 'input', 'renderType' => 'vaultSecret']]]]]],
        ]);

        $fieldArray = [
            'pi_flexform' => [
                'data' => ['sDEF' => ['lDEF' => ['k' => ['vDEF' => ['value' => 'secret', '_vault_identifier' => '', '_vault_checksum' => '']]]]],
            ],
        ];

        $this->subject->processDatamap_preProcessFieldArray($fieldArray, 'tt_content', 77);

        $capturedUid = null;
        $this->vaultService
            ->method('store')
            ->willReturnCallback(static function (string $id, string $v, array $opts) use (&$capturedUid): void {
                $capturedUid = $opts['metadata']['uid'] ?? null;
            });

        $this->subject->processDatamap_afterDatabaseOperations('update', 'tt_content', 77, [], $this->dataHandler);

        // For update status, $id=77 is used directly — substNEWwithIDs is ignored.
        self::assertSame(77, $capturedUid);
    }

    /**
     * Kill MethodCallRemoval on $vaultService->store() for empty value+no checksum (should NOT be called).
     */
    #[Test]
    public function processDatamapDoesNotStoreWhenValueAndChecksumBothEmpty(): void
    {
        $this->mockFlexFieldSchema('tt_content', ['pi_flexform']);

        $this->flexFormTools->method('getDataStructureIdentifier')->willReturn('ds');
        $this->flexFormTools->method('parseDataStructureByIdentifier')->willReturn([
            'sheets' => ['sDEF' => ['ROOT' => ['el' => ['k' => ['config' => ['type' => 'input', 'renderType' => 'vaultSecret']]]]]],
        ]);

        $fieldArray = [
            'pi_flexform' => [
                'data' => ['sDEF' => ['lDEF' => ['k' => ['vDEF' => ['value' => '', '_vault_identifier' => '', '_vault_checksum' => '']]]]],
            ],
        ];

        $this->vaultService->expects(self::never())->method('store');
        $this->vaultService->expects(self::never())->method('delete');
        $this->vaultService->expects(self::never())->method('rotate');

        $this->subject->processDatamap_preProcessFieldArray($fieldArray, 'tt_content', 1);
        $this->dataHandler->substNEWwithIDs = [];
        $this->subject->processDatamap_afterDatabaseOperations('update', 'tt_content', 1, [], $this->dataHandler);
    }

    /**
     * Kill MethodCallRemoval on $vaultService->delete() when field is cleared.
     * Explicit 'FlexForm field cleared' reason must be passed exactly.
     */
    #[Test]
    public function deleteReasonForClearedFieldIsExactString(): void
    {
        $this->dataHandler->substNEWwithIDs = [];

        $uuid = self::EXISTING_UUID;

        $this->mockFlexFieldSchema('tt_content', ['pi_flexform']);
        $this->flexFormTools->method('getDataStructureIdentifier')->willReturn('ds');
        $this->flexFormTools->method('parseDataStructureByIdentifier')->willReturn([
            'sheets' => ['sDEF' => ['ROOT' => ['el' => ['k' => ['config' => ['type' => 'input', 'renderType' => 'vaultSecret']]]]]],
        ]);

        $fieldArray = [
            'pi_flexform' => [
                'data' => ['sDEF' => ['lDEF' => ['k' => ['vDEF' => ['value' => '', '_vault_identifier' => $uuid, '_vault_checksum' => '']]]]],
            ],
        ];

        $this->subject->processDatamap_preProcessFieldArray($fieldArray, 'tt_content', 15);

        // Exact reason — kills ConcatOperandRemoval on the reason string.
        $this->vaultService
            ->expects(self::once())
            ->method('delete')
            ->with($uuid, 'FlexForm field cleared');

        $this->subject->processDatamap_afterDatabaseOperations('update', 'tt_content', 15, [], $this->dataHandler);
    }

    /**
     * Kill MethodCallRemoval on $vaultService->rotate() reason.
     */
    #[Test]
    public function rotateReasonIsExactFlexFormFieldUpdated(): void
    {
        $this->dataHandler->substNEWwithIDs = [];

        $uuid = self::EXISTING_UUID;

        $this->mockFlexFieldSchema('tt_content', ['pi_flexform']);
        $this->flexFormTools->method('getDataStructureIdentifier')->willReturn('ds');
        $this->flexFormTools->method('parseDataStructureByIdentifier')->willReturn([
            'sheets' => ['sDEF' => ['ROOT' => ['el' => ['k' => ['config' => ['type' => 'input', 'renderType' => 'vaultSecret']]]]]],
        ]);

        $fieldArray = [
            'pi_flexform' => [
                'data' => ['sDEF' => ['lDEF' => ['k' => ['vDEF' => ['value' => 'newval', '_vault_identifier' => $uuid, '_vault_checksum' => 'cs']]]]],
            ],
        ];

        $this->subject->processDatamap_preProcessFieldArray($fieldArray, 'tt_content', 33);

        $this->vaultService
            ->expects(self::once())
            ->method('rotate')
            ->with($uuid, 'newval', 'FlexForm field updated');

        $this->subject->processDatamap_afterDatabaseOperations('update', 'tt_content', 33, [], $this->dataHandler);
    }

    /**
     * Kill MethodCallRemoval on the DataHandler connection->update call after copy.
     * The exact `['uid' => $newId]` criteria must be passed.
     */
    #[Test]
    public function postProcessCopyUpdateUsesExactUidCriteria(): void
    {
        $this->dataHandler->copyMappingArray = ['tt_content' => [42 => 100]];

        $this->mockFlexFieldSchema('tt_content', ['pi_flexform']);

        $sourceUuid = self::VAULT_UUID;
        $xml        = '<T3FlexForms><data><sheet index="sDEF"><language index="lDEF"><field index="key"><value index="vDEF">' . $sourceUuid . '</value></field></language></sheet></data></T3FlexForms>';

        $connection = $this->stubFlexRowQuery($xml);

        $this->vaultService->method('exists')->willReturn(true);
        $this->vaultService->expects(self::atLeastOnce())->method('retrieve')->with($sourceUuid)->willReturn('v');

        // Kill ArrayItemRemoval on `['uid' => 100]`.
        $connection
            ->expects(self::once())
            ->method('update')
            ->with(
                'tt_content',
                self::isArray(),
                ['uid' => 100],
            );

        $this->subject->processCmdmap_postProcess('copy', 'tt_content', 42, null, $this->dataHandler, false);
    }

    /**
     * Kill ArrayOneItem mutator — when only one flex field exists, it must still
     * pass through the foreach correctly.
     */
    #[Test]
    public function deleteActionWithOnlyOneFlexFieldCallsVaultDeleteOnce(): void
    {
        $this->stubDeleteDataStructure(['k']);
        $this->mockFlexFieldSchema('tx_single', ['only_flex']);

        $GLOBALS['TCA']['tx_single']['ctrl'] = [];

        $uuid = self::VAULT_UUID;
        $xml  = '<T3FlexForms><data><sheet index="sDEF"><language index="lDEF"><field index="k"><value index="vDEF">' . $uuid . '</value></field></language></sheet></data></T3FlexForms>';

        $this->vaultService->method('exists')->willReturn(true);
        $this->vaultService
            ->expects(self::once())
            ->method('delete')
            ->with($uuid, self::RECORD_DELETED);

        $recordWasDeleted = false;

        $this->subject->processCmdmap_deleteAction(
            'tx_single',
            42,
            ['only_flex' => $xml],
            $recordWasDeleted,
            $this->dataHandler,
        );

        unset($GLOBALS['TCA']['tx_single']);
    }

    /**
     * Kill UnwrapArrayValues + UnwrapArrayUnique mutations on extractVaultIdentifiersFromXml():
     * duplicate identifiers in the XML must be de-duplicated.
     */
    #[Test]
    public function duplicateIdentifiersInXmlResultInSingleDeleteCall(): void
    {
        $this->stubDeleteDataStructure(['a', 'b']);
        $this->mockFlexFieldSchema('tx_test', ['pi_flexform']);

        $GLOBALS['TCA']['tx_test']['ctrl'] = [];

        $uuid = self::VAULT_UUID;
        // Same UUID appears twice — array_unique must collapse.
        $xml = '<T3FlexForms><data><sheet index="sDEF"><language index="lDEF"><field index="a"><value index="vDEF">' . $uuid . '</value></field><field index="b"><value index="vDEF">' . $uuid . '</value></field></language></sheet></data></T3FlexForms>';

        $this->vaultService->method('exists')->willReturn(true);

        // Must be called exactly once despite the duplicate.
        $this->vaultService
            ->expects(self::once())
            ->method('delete')
            ->with($uuid, self::RECORD_DELETED);

        $recordWasDeleted = false;

        $this->subject->processCmdmap_deleteAction(
            'tx_test',
            42,
            ['pi_flexform' => $xml],
            $recordWasDeleted,
            $this->dataHandler,
        );

        unset($GLOBALS['TCA']['tx_test']);
    }

    /**
     * Kill MethodCallRemoval + LogicalNot on the exists() check — only identifiers
     * that exist in the vault are deleted.
     */
    #[Test]
    public function deleteActionSkipsNonExistentVaultIdentifiers(): void
    {
        $this->stubDeleteDataStructure(['k']);
        $this->vaultService
            ->method('getMetadata')
            ->willThrowException(SecretNotFoundException::forIdentifier(self::VAULT_UUID));
        $this->mockFlexFieldSchema('tx_test', ['pi_flexform']);

        $GLOBALS['TCA']['tx_test']['ctrl'] = [];

        $uuid = self::VAULT_UUID;
        $xml  = '<T3FlexForms><data><sheet index="sDEF"><language index="lDEF"><field index="k"><value index="vDEF">' . $uuid . '</value></field></language></sheet></data></T3FlexForms>';

        // Secret does NOT exist — delete must NOT be called.
        $this->vaultService->expects(self::atLeastOnce())->method('exists')->with($uuid)->willReturn(false);
        $this->vaultService->expects(self::never())->method('delete');

        $recordWasDeleted = false;

        $this->subject->processCmdmap_deleteAction(
            'tx_test',
            42,
            ['pi_flexform' => $xml],
            $recordWasDeleted,
            $this->dataHandler,
        );

        unset($GLOBALS['TCA']['tx_test']);
    }

    /**
     * Kill ConcatOperandRemoval on line 259 — error message includes field name
     * in the exact order: 'Vault error during copy for FlexForm field "<name>": <msg>'.
     */
    #[Test]
    public function postProcessCopyLogsExactErrorMessageFormat(): void
    {
        $this->dataHandler->copyMappingArray = ['tt_content' => [42 => 100]];

        $this->mockFlexFieldSchema('tt_content', ['pi_flexform']);

        $sourceUuid = self::VAULT_UUID;
        $xml        = '<T3FlexForms><data><sheet index="sDEF"><language index="lDEF"><field index="key"><value index="vDEF">' . $sourceUuid . '</value></field></language></sheet></data></T3FlexForms>';

        $this->stubFlexRowQuery($xml);

        $this->vaultService->method('exists')->willReturn(true);
        $this->vaultService->method('retrieve')->willThrowException(new VaultException('Boom'));

        $this->dataHandler
            ->expects(self::once())
            ->method('log')
            ->with(
                'tt_content',
                100,
                1,
                0,
                2,
                self::callback(
                    // Kills both Concat and ConcatOperandRemoval: message starts
                    // with the literal prefix, contains the field name
                    // 'pi_flexform', then ': ', then the generic failure
                    // sentence with its correlation reference — never the
                    // exception text.
                    static fn (string $message): bool => str_starts_with($message, 'Vault error during copy for FlexForm field "')
                    && str_contains($message, '"pi_flexform": ')
                    && preg_match(self::REFERENCE_PATTERN, $message) === 1
                    && !str_contains($message, 'Boom'),
                ),
            );

        $this->subject->processCmdmap_postProcess('copy', 'tt_content', 42, null, $this->dataHandler, false);
    }

    #[Test]
    public function failedFlexSecretDeleteCancelsCoreRecordDeletion(): void
    {
        $this->stubDeleteDataStructure(['key']);
        $this->mockFlexFieldSchema('tx_test', ['pi_flexform']);
        $GLOBALS['TCA']['tx_test']['ctrl'] = [];
        $xml                               = '<T3FlexForms><data><sheet index="sDEF"><language index="lDEF"><field index="key"><value index="vDEF">' . self::VAULT_UUID . '</value></field></language></sheet></data></T3FlexForms>';
        $this->vaultService->method('exists')->willReturn(true);
        $this->vaultService
            ->method('delete')
            ->willThrowException(new VaultException('synthetic denied delete'));
        $recordWasDeleted = false;
        $caught           = null;

        try {
            $this->subject->processCmdmap_deleteAction(
                'tx_test',
                42,
                ['pi_flexform' => $xml],
                $recordWasDeleted,
                $this->dataHandler,
            );
        } catch (Throwable $failure) {
            $caught = $failure;
        } finally {
            unset($GLOBALS['TCA']['tx_test']);
        }

        self::assertNull($caught);
        self::assertTrue(
            $recordWasDeleted,
            'Core must stop before deleting a record whose FlexForm secret survives.',
        );
    }

    // ---- Helper methods ----

    /**
     * A data structure configuring the given flat elements as vault secrets,
     * so stored identifiers at those positions are delete candidates.
     *
     * @param list<string> $vaultElements
     */
    private function stubDeleteDataStructure(array $vaultElements): void
    {
        $elements = [];
        foreach ($vaultElements as $element) {
            $elements[$element] = ['config' => ['type' => 'input', 'renderType' => 'vaultSecret']];
        }

        $this->flexFormTools->method('getDataStructureIdentifier')->willReturn('delete-ds');
        $this->flexFormTools->method('parseDataStructureByIdentifier')->willReturn(
            ['sheets' => ['sDEF' => ['ROOT' => ['el' => $elements]]]],
        );
    }

    /**
     * A `tt_content.pi_flexform` data structure with one vault secret element.
     */
    private function stubVaultSecretDataStructure(): void
    {
        $this->mockFlexFieldSchema('tt_content', ['pi_flexform']);
        $this->flexFormTools->method('getDataStructureIdentifier')->willReturn('test-ds');
        $this->flexFormTools->method('parseDataStructureByIdentifier')->willReturn([
            'sheets' => [
                'sDEF' => ['ROOT' => ['el' => ['apiKey' => ['config' => ['type' => 'input', 'renderType' => 'vaultSecret']]]]],
            ],
        ]);
    }

    /**
     * The value the single vault field of a submitted FlexForm array holds.
     *
     * @param array<string, mixed> $fieldArray
     */
    private function flexValueOf(array $fieldArray): string
    {
        $flex = $fieldArray['pi_flexform'] ?? null;
        self::assertIsArray($flex);
        $value = $flex['data']['sDEF']['lDEF']['apiKey']['vDEF'] ?? null;
        self::assertIsString($value);

        return $value;
    }

    /**
     * The submitted FlexForm array with $value in its single vault field.
     *
     * @return array<string, mixed>
     */
    private function flexFieldArrayWithValue(string $value): array
    {
        return [
            'pi_flexform' => [
                'data' => ['sDEF' => ['lDEF' => ['apiKey' => ['vDEF' => $value]]]],
            ],
        ];
    }

    /**
     * Stub the record read of the duplication path: the source record (uid 42)
     * and the record duplicated from it (uid 100), both carrying $xml — which
     * is the state core leaves behind when it duplicates a FlexForm verbatim.
     * The data structure configures the `key` element these XML values use with
     * renderType `vaultSecret`, which is what makes it a position to clone;
     * with $resolvableDataStructure false its lookup throws instead.
     *
     * Returns the connection mock the copy is written back through.
     */
    private function stubFlexRowQuery(string $xml, bool $resolvableDataStructure = true): Connection&MockObject
    {
        if ($resolvableDataStructure) {
            $this->flexFormTools->method('getDataStructureIdentifier')->willReturn('copy-ds');
            $this->flexFormTools->method('parseDataStructureByIdentifier')->willReturn([
                'sheets' => [
                    'sDEF' => ['ROOT' => ['el' => ['key' => ['config' => ['type' => 'input', 'renderType' => 'vaultSecret']]]]],
                ],
            ]);
        } else {
            $this->flexFormTools
                ->method('getDataStructureIdentifier')
                ->willThrowException(new RuntimeException('synthetic unresolvable data structure', 1792483299));
        }

        $result = $this->createMock(Result::class);
        $result->method('fetchAllAssociative')->willReturn([
            ['uid' => 42, 'pi_flexform' => $xml],
            ['uid' => 100, 'pi_flexform' => $xml],
        ]);

        $queryBuilder = $this->createMock(QueryBuilder::class);
        $queryBuilder->method('select')->willReturnSelf();
        $queryBuilder->method('from')->willReturnSelf();
        $queryBuilder->method('where')->willReturnSelf();
        $queryBuilder->method('executeQuery')->willReturn($result);

        $this->connectionPool->method('getQueryBuilderForTable')->willReturn($queryBuilder);

        $this->flexFormTools
            ->method('flexArray2Xml')
            ->willReturnCallback(static fn (array $flex): string => json_encode($flex, JSON_THROW_ON_ERROR));

        $connection = $this->createMock(Connection::class);
        $this->connectionPool->method('getConnectionForTable')->willReturn($connection);

        return $connection;
    }

    /**
     * @param array<string, FieldTypeInterface&MockObject> $fields
     */
    private function createFieldCollection(array $fields): FieldCollection
    {
        return new FieldCollection($fields);
    }

    /**
     * Mock TCA schema with flex fields for a table.
     *
     * @param list<string> $flexFieldNames
     */
    private function mockFlexFieldSchema(string $table, array $flexFieldNames): void
    {
        $this->mockTcaSchemaForTable($table, array_fill_keys($flexFieldNames, ['type' => 'flex']));
    }
}
