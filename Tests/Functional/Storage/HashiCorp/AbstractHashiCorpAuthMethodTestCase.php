<?php

/*
 * Copyright (c) 2025-2026 Netresearch DTT GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Storage\HashiCorp;

use Netresearch\NrVault\Audit\AuditLogServiceInterface;
use Netresearch\NrVault\Exception\AuditWriteException;
use Netresearch\NrVault\Exception\HashiCorpException;
use Netresearch\NrVault\Service\VaultServiceInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use TYPO3\CMS\Core\Database\ConnectionPool;

/**
 * The cases every auth method must pass against a real Vault, through the real
 * VaultService and database. Each concrete class runs them under one method, so
 * "approle and kubernetes work" is a statement about the same behaviour token
 * auth has, not a lighter check.
 */
abstract class AbstractHashiCorpAuthMethodTestCase extends AbstractHashiCorpContainerTestCase
{
    private const KV_DATA_PATH_PREFIX = '/v1/secret/data/typo3/';

    #[Test]
    public function aSecretRoundTripsThroughVaultAndTheRowKeepsNoEnvelope(): void
    {
        $identifier = $this->newIdentifier();
        $plaintext  = 'correct-horse-' . bin2hex(random_bytes(8));

        $service = $this->get(VaultServiceInterface::class);
        $service->store($identifier, $plaintext);

        self::assertSame($plaintext, $service->retrieve($identifier));

        $row = $this->row($identifier);
        self::assertSame('hashicorp', $row['adapter']);
        self::assertSame('secret/data/typo3/' . $identifier, $row['external_reference']);
        self::assertContains($row['encrypted_value'], [null, ''], 'the database row holds no ciphertext');
        self::assertSame('', $row['encrypted_dek']);
        self::assertSame('', $row['value_checksum']);

        $stored = $this->server->storedData($identifier);
        self::assertNotNull($stored, 'Vault holds the key');
        $raw = (string) json_encode($stored);
        self::assertStringNotContainsString($plaintext, $raw, 'Vault holds ciphertext, not the secret');
        self::assertStringNotContainsString(base64_encode($plaintext), $raw);
        self::assertArrayHasKey('encrypted_value', $stored);
    }

    #[Test]
    public function everyOperationIsAuditedAndTheChainStaysValid(): void
    {
        $identifier = $this->newIdentifier();
        $service    = $this->get(VaultServiceInterface::class);
        $audit      = $this->get(AuditLogServiceInterface::class);

        $service->store($identifier, 'first-value');
        $service->retrieve($identifier);
        $service->rotate($identifier, 'second-value');
        $service->delete($identifier);

        self::assertGreaterThanOrEqual(4, $audit->count());
        self::assertTrue($audit->verifyHashChain()->isValid());
    }

    #[Test]
    public function rotatingWritesANewVaultVersion(): void
    {
        $identifier = $this->newIdentifier();
        $service    = $this->get(VaultServiceInterface::class);

        $service->store($identifier, 'first-value');
        $service->rotate($identifier, 'second-value');

        self::assertSame('second-value', $service->retrieve($identifier));
        self::assertSame(2, $this->server->currentVersion($identifier));
    }

    #[Test]
    public function deletingRemovesTheVaultKeyWithItsVersionsAndTheRow(): void
    {
        $identifier = $this->newIdentifier();
        $service    = $this->get(VaultServiceInterface::class);

        $service->store($identifier, 'first-value');
        $service->rotate($identifier, 'second-value');
        $service->delete($identifier);

        self::assertFalse($service->exists($identifier));
        self::assertSame(0, $this->server->currentVersion($identifier), 'no version survives in Vault');
    }

    #[Test]
    public function aDisabledSecretIsWithheldAndComesBackIntact(): void
    {
        $identifier = $this->newIdentifier();
        $service    = $this->get(VaultServiceInterface::class);
        $service->store($identifier, 'kept-value');

        $service->setEnabled($identifier, false);
        self::assertNull($service->retrieve($identifier));

        $service->setEnabled($identifier, true);
        self::assertSame('kept-value', $service->retrieve($identifier));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function auditFailureOperations(): iterable
    {
        yield 'create' => ['create'];
        yield 'rotate' => ['rotate'];
        yield 'delete' => ['delete'];
    }

    #[Test]
    #[DataProvider('auditFailureOperations')]
    public function anAuditFailureLeavesVaultAndTheRowAsTheyWere(string $operation): void
    {
        $identifier = $this->newIdentifier();
        $service    = $this->get(VaultServiceInterface::class);
        if ($operation !== 'create') {
            $service->store($identifier, 'original-value');
        }

        $valueBefore = $operation === 'create' ? null : $this->server->storedData($identifier);

        $connection = $this->get(ConnectionPool::class)->getConnectionForTable('tx_nrvault_secret');
        $schema     = $connection->createSchemaManager();
        $table      = $schema->introspectSchema()->getTable('tx_nrvault_audit_log');
        $schema->dropTable('tx_nrvault_audit_log');

        try {
            $failure = $this->thrownBy(static fn () => match ($operation) {
                'create' => $service->store($identifier, 'new-value'),
                'rotate' => $service->rotate($identifier, 'new-value'),
                default  => $service->delete($identifier),
            });
        } finally {
            $schema->createTable($table);
        }

        self::assertInstanceOf(AuditWriteException::class, $failure);

        if ($operation === 'create') {
            self::assertFalse($service->exists($identifier));
            self::assertNull($this->server->storedData($identifier), 'no Vault key survives a failed create');

            return;
        }

        self::assertSame('hashicorp', $this->row($identifier)['adapter']);
        self::assertSame('original-value', $service->retrieve($identifier), 'the value is back after the compensation');
        self::assertSame($valueBefore, $this->server->storedData($identifier));
    }

    /**
     * @return iterable<string, array{bool}>
     */
    public static function failureModes(): iterable
    {
        yield 'without an audit failure' => [false];
        yield 'with an audit failure' => [true];
    }

    #[Test]
    #[DataProvider('failureModes')]
    public function dataOfSomebodyElseAtTheKvPathIsNeitherOverwrittenNorDestroyed(bool $auditFails): void
    {
        $identifier = $this->newIdentifier();
        $this->server->admin('POST', self::KV_DATA_PATH_PREFIX . $identifier, ['data' => ['theirs' => 'somebody-elses-value']]);
        $service = $this->get(VaultServiceInterface::class);

        $connection = $this->get(ConnectionPool::class)->getConnectionForTable('tx_nrvault_secret');
        $schema     = $connection->createSchemaManager();
        $table      = $schema->introspectSchema()->getTable('tx_nrvault_audit_log');
        if ($auditFails) {
            $schema->dropTable('tx_nrvault_audit_log');
        }

        try {
            $failure = $this->thrownBy(static fn () => $service->store($identifier, 'new-value'));
        } finally {
            if ($auditFails) {
                $schema->createTable($table);
            }
        }

        self::assertInstanceOf(HashiCorpException::class, $failure);
        self::assertSame(1794400012, $failure->getCode());
        self::assertSame(['theirs' => 'somebody-elses-value'], $this->server->storedData($identifier), 'the foreign data is untouched');
        self::assertSame(1, $this->server->currentVersion($identifier), 'no version was added to it');
        self::assertSame(0, (int) $connection->count('*', 'tx_nrvault_secret', ['identifier' => $identifier]));
    }

    #[Test]
    public function anAuditFailureOfACreateThatAdoptedAnOrphanPutsTheOrphanBack(): void
    {
        $identifier = $this->newIdentifier();
        $service    = $this->get(VaultServiceInterface::class);
        $service->store($identifier, 'orphaned-value');

        $orphan = $this->server->storedData($identifier);

        // The row is gone, the Vault key written by this installation stays.
        $connection = $this->get(ConnectionPool::class)->getConnectionForTable('tx_nrvault_secret');
        $connection->delete('tx_nrvault_secret', ['identifier' => $identifier]);

        $schema = $connection->createSchemaManager();
        $table  = $schema->introspectSchema()->getTable('tx_nrvault_audit_log');
        $schema->dropTable('tx_nrvault_audit_log');

        try {
            $failure = $this->thrownBy(static fn () => $service->store($identifier, 'new-value'));
        } finally {
            $schema->createTable($table);
        }

        self::assertInstanceOf(AuditWriteException::class, $failure);
        self::assertFalse($service->exists($identifier));
        self::assertSame($orphan, $this->server->storedData($identifier), 'the adopted key is back, not destroyed');
    }

    #[Test]
    public function aRowWhoseKeyHoldsAnUnreadableEnvelopeCanStillBeDeleted(): void
    {
        $identifier = $this->newIdentifier();
        $service    = $this->get(VaultServiceInterface::class);
        $service->store($identifier, 'value');

        $this->server->admin('POST', self::KV_DATA_PATH_PREFIX . $identifier, ['data' => ['identifier' => $identifier, 'format' => 1, 'encrypted_value' => '***not base64***']]);

        $service->delete($identifier);

        self::assertFalse($service->exists($identifier));
        self::assertNull($this->server->storedData($identifier));
    }

    #[Test]
    public function aRowWhoseKeyHoldsAnotherIdentifiersPayloadIsNotDeletedByDeletingTheRow(): void
    {
        $identifier = $this->newIdentifier();
        $service    = $this->get(VaultServiceInterface::class);
        $service->store($identifier, 'value');

        $foreign = ['identifier' => 'somebody_else', 'format' => 1, 'theirs' => 'kept'];
        $this->server->admin('POST', self::KV_DATA_PATH_PREFIX . $identifier, ['data' => $foreign]);

        $failure = $this->thrownBy(static fn () => $service->delete($identifier));

        self::assertInstanceOf(HashiCorpException::class, $failure);
        self::assertSame(1794400012, $failure->getCode());
        self::assertEqualsCanonicalizing($foreign, $this->server->storedData($identifier), 'the foreign data is untouched');
        self::assertTrue($service->exists($identifier));
    }

    #[Test]
    public function aRowWhoseVaultKeyWasRemovedIsReportedAndCanBeRepaired(): void
    {
        $identifier = $this->newIdentifier();
        $service    = $this->get(VaultServiceInterface::class);
        $service->store($identifier, 'lost-value');

        $this->server->admin('DELETE', '/v1/secret/metadata/typo3/' . $identifier);

        $failure = $this->thrownBy(static fn () => $service->retrieve($identifier));
        self::assertInstanceOf(HashiCorpException::class, $failure, 'a row without its Vault key must not read as an empty secret');
        self::assertSame(1794400009, $failure->getCode());

        $service->rotate($identifier, 'restored-value');

        self::assertSame('restored-value', $service->retrieve($identifier));
    }

    #[Test]
    public function aRevokedTokenIsHandledAccordingToTheAuthMethod(): void
    {
        $identifier = $this->newIdentifier();
        $service    = $this->get(VaultServiceInterface::class);
        $service->store($identifier, 'kept-value');

        self::assertGreaterThan(0, $this->server->revokeAllExtensionTokens());

        if ($this->refreshesAfterRevocation()) {
            self::assertSame('kept-value', $service->retrieve($identifier), 'a new login replaces the revoked token');

            return;
        }

        $this->expectException(HashiCorpException::class);
        $this->expectExceptionCode(1794400006);

        $service->retrieve($identifier);
    }

    /**
     * Whether a revoked login token is replaced by a new login. Only a login
     * based method can do that; a configured token has nothing to fall back on.
     */
    abstract protected function refreshesAfterRevocation(): bool;
}
