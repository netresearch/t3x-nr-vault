<?php

/*
 * Copyright (c) 2025-2026 Netresearch DTT GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Hook;

use Doctrine\DBAL\Result;
use Netresearch\NrVault\Domain\Dto\SecretRecordLink;
use Netresearch\NrVault\Hook\RecordLinkFactory;
use Netresearch\NrVault\Tests\Unit\TestCase;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\MockObject\MockObject;
use RuntimeException;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\Database\Query\QueryBuilder;
use TYPO3\CMS\Core\Schema\TcaSchema;
use TYPO3\CMS\Core\Schema\TcaSchemaFactory;

/**
 * The record link names the live record: a workspace version is linked
 * through its `t3ver_oid` (#565).
 */
#[CoversClass(RecordLinkFactory::class)]
#[AllowMockObjectsWithoutExpectations]
final class RecordLinkFactoryTest extends TestCase
{
    private ConnectionPool&MockObject $connectionPool;

    protected function setUp(): void
    {
        parent::setUp();

        $this->connectionPool = $this->createMock(ConnectionPool::class);
    }

    #[Test]
    public function aWorkspaceVersionIsLinkedThroughItsLiveUid(): void
    {
        $this->originalUidIs(7);

        self::assertSame(
            SecretRecordLink::forField(SecretRecordLink::SOURCE_TCA_FIELD, 'tx_test', 'api_key', 7, ['copied_from' => 'x']),
            $this->factory(workspaceAware: true)->forField(SecretRecordLink::SOURCE_TCA_FIELD, 'tx_test', 'api_key', 12, ['copied_from' => 'x']),
        );
    }

    #[Test]
    public function aFlexFormLinkOfAWorkspaceVersionNamesTheLiveUid(): void
    {
        $this->originalUidIs(7);

        self::assertSame(
            SecretRecordLink::forFlexField(SecretRecordLink::SOURCE_FLEXFORM_FIELD, 'tt_content', 'pi_flexform', 7),
            $this->factory(workspaceAware: true)->forFlexField(SecretRecordLink::SOURCE_FLEXFORM_FIELD, 'tt_content', 'pi_flexform', 12),
        );
    }

    #[Test]
    public function aLiveRecordKeepsItsUid(): void
    {
        $this->originalUidIs(0);

        self::assertSame(12, $this->factory(workspaceAware: true)->liveUid('tx_test', 12));
    }

    #[Test]
    public function aTableWithoutWorkspacesIsNotQueried(): void
    {
        $this->connectionPool->expects(self::never())->method('getQueryBuilderForTable');

        self::assertSame(12, $this->factory(workspaceAware: false)->liveUid('tx_test', 12));
    }

    #[Test]
    public function aTableWithoutSchemaIsNotQueried(): void
    {
        $this->connectionPool->expects(self::never())->method('getQueryBuilderForTable');

        self::assertSame(12, $this->factory(workspaceAware: true, known: false)->liveUid('tx_unknown', 12));
    }

    #[Test]
    public function aUidOfZeroIsNotQueried(): void
    {
        $this->connectionPool->expects(self::never())->method('getQueryBuilderForTable');

        self::assertSame(0, $this->factory(workspaceAware: true)->liveUid('tx_test', 0));
    }

    /**
     * The caller decides what a failed lookup means; the factory does not
     * guess a uid.
     */
    #[Test]
    public function aFailedLookupIsPassedOn(): void
    {
        $queryBuilder = $this->queryBuilder();
        $queryBuilder->method('executeQuery')->willThrowException(new RuntimeException('connection lost', 1795100101));
        $this->connectionPool->method('getQueryBuilderForTable')->willReturn($queryBuilder);

        $this->expectException(RuntimeException::class);

        $this->factory(workspaceAware: true)->liveUid('tx_test', 12);
    }

    private function factory(bool $workspaceAware, bool $known = true): RecordLinkFactory
    {
        $schema = self::createStub(TcaSchema::class);
        $schema->method('isWorkspaceAware')->willReturn($workspaceAware);

        $tcaSchemaFactory = self::createStub(TcaSchemaFactory::class);
        $tcaSchemaFactory->method('has')->willReturn($known);
        $tcaSchemaFactory->method('get')->willReturn($schema);

        return new RecordLinkFactory($this->connectionPool, $tcaSchemaFactory);
    }

    private function originalUidIs(int $originalUid): void
    {
        $result = self::createStub(Result::class);
        $result->method('fetchOne')->willReturn($originalUid);

        $queryBuilder = $this->queryBuilder();
        $queryBuilder->method('executeQuery')->willReturn($result);

        $this->connectionPool->method('getQueryBuilderForTable')->willReturn($queryBuilder);
    }

    private function queryBuilder(): QueryBuilder&MockObject
    {
        $queryBuilder = $this->createMock(QueryBuilder::class);
        $queryBuilder->method('select')->willReturnSelf();
        $queryBuilder->method('from')->willReturnSelf();
        $queryBuilder->method('where')->willReturnSelf();

        return $queryBuilder;
    }
}
