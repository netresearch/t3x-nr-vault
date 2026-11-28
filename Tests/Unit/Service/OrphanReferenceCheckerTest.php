<?php

/*
 * Copyright (c) 2025-2026 Netresearch DTT GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Service;

use Doctrine\DBAL\Result;
use Doctrine\DBAL\Schema\AbstractSchemaManager;
use Netresearch\NrVault\Domain\Dto\OrphanReference;
use Netresearch\NrVault\Service\OrphanReferenceChecker;
use Netresearch\NrVault\Tests\Unit\TestCase;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\MockObject\MockObject;
use Psr\Log\LoggerInterface;
use RuntimeException;
use TYPO3\CMS\Core\Database\Connection;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\Database\Query\QueryBuilder;

/**
 * A secret is an orphan only when a lookup that succeeds finds no record;
 * everything else keeps the secret (#565).
 */
#[CoversClass(OrphanReferenceChecker::class)]
#[AllowMockObjectsWithoutExpectations]
final class OrphanReferenceCheckerTest extends TestCase
{
    private const IDENTIFIER = '01937b6e-4b6c-7abc-8def-0123456789ab';

    private ConnectionPool&MockObject $connectionPool;

    private LoggerInterface&MockObject $logger;

    protected function setUp(): void
    {
        parent::setUp();

        $this->connectionPool = $this->createMock(ConnectionPool::class);
        $this->logger         = $this->createMock(LoggerInterface::class);
    }

    #[Test]
    public function aRecordThatIsGoneMakesTheSecretAnOrphan(): void
    {
        $this->tableExists(true);
        $this->countIs(0);

        self::assertTrue($this->checker()->isOrphaned($this->reference(), self::IDENTIFIER));
    }

    #[Test]
    public function aRecordThatExistsKeepsTheSecret(): void
    {
        $this->tableExists(true);
        $this->countIs(1);

        self::assertFalse($this->checker()->isOrphaned($this->reference(), self::IDENTIFIER));
    }

    #[Test]
    public function aCountThatIsNoNumberKeepsTheSecret(): void
    {
        $this->tableExists(true);
        $this->countIs(false);

        self::assertFalse($this->checker()->isOrphaned($this->reference(), self::IDENTIFIER));
    }

    /**
     * An unknown table proves nothing about the record. The warning names the
     * secret and the record, so an operator can act on it.
     */
    #[Test]
    public function anUnknownTableKeepsTheSecretAndNamesItInTheWarning(): void
    {
        $this->tableExists(false);
        $this->logger->expects(self::once())->method('warning')->with(
            self::logicalAnd(
                self::stringContains('{identifier}'),
                self::stringContains('{table}:{uid}'),
            ),
            ['table' => 'tx_gone', 'uid' => 5, 'identifier' => self::IDENTIFIER],
        );

        self::assertFalse($this->checker()->isOrphaned($this->reference(), self::IDENTIFIER));
    }

    #[Test]
    public function aLookupThatFailsKeepsTheSecretAndNamesTheError(): void
    {
        $connection = $this->createMock(Connection::class);
        $connection->method('createSchemaManager')->willThrowException(new RuntimeException('connection lost', 1795100201));
        $this->connectionPool->method('getConnectionForTable')->willReturn($connection);
        $this->logger->expects(self::once())->method('warning')->with(
            self::stringContains('{error}'),
            ['table' => 'tx_gone', 'uid' => 5, 'identifier' => self::IDENTIFIER, 'error' => 'connection lost'],
        );

        self::assertFalse($this->checker()->isOrphaned($this->reference(), self::IDENTIFIER));
    }

    /**
     * The CLI hands in a logger that writes to its own output; the checker's
     * own logger then stays silent.
     */
    #[Test]
    public function aLoggerPassedInReceivesTheWarningInsteadOfTheOwnLogger(): void
    {
        $this->tableExists(false);
        $this->logger->expects(self::never())->method('warning');
        $passedIn = $this->createMock(LoggerInterface::class);
        $passedIn->expects(self::once())->method('warning');

        $this->checker()->isOrphaned($this->reference(), self::IDENTIFIER, $passedIn);
    }

    /**
     * A table mapped to another connection lives in that database: the table
     * check asks the table's own connection.
     */
    #[Test]
    public function theTableIsLookedUpOnItsOwnConnection(): void
    {
        $schemaManager = self::createStub(AbstractSchemaManager::class);
        $schemaManager->method('tablesExist')->willReturn(false);
        $connection = self::createStub(Connection::class);
        $connection->method('createSchemaManager')->willReturn($schemaManager);
        $this->connectionPool->expects(self::once())->method('getConnectionForTable')->with('tx_gone')->willReturn($connection);

        $this->checker()->isOrphaned($this->reference(), self::IDENTIFIER);
    }

    private function checker(): OrphanReferenceChecker
    {
        return new OrphanReferenceChecker($this->connectionPool, $this->logger);
    }

    private function reference(): OrphanReference
    {
        return new OrphanReference(table: 'tx_gone', field: 'api_key', uid: 5);
    }

    private function tableExists(bool $exists): void
    {
        $schemaManager = self::createStub(AbstractSchemaManager::class);
        $schemaManager->method('tablesExist')->willReturn($exists);

        $connection = self::createStub(Connection::class);
        $connection->method('createSchemaManager')->willReturn($schemaManager);

        $this->connectionPool->method('getConnectionForTable')->willReturn($connection);
    }

    private function countIs(int|false $count): void
    {
        $result = self::createStub(Result::class);
        $result->method('fetchOne')->willReturn($count);

        $queryBuilder = $this->createMock(QueryBuilder::class);
        $queryBuilder->method('count')->willReturnSelf();
        $queryBuilder->method('from')->willReturnSelf();
        $queryBuilder->method('where')->willReturnSelf();
        $queryBuilder->method('executeQuery')->willReturn($result);

        $this->connectionPool->method('getQueryBuilderForTable')->willReturn($queryBuilder);
    }
}
