<?php

/*
 * Copyright (c) 2025-2026 Netresearch DTT GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Controller;

use Netresearch\NrVault\Controller\SecretsController;
use Netresearch\NrVault\Domain\Dto\SecretMetadata;
use Netresearch\NrVault\Tests\Unit\TestCase;
use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Psr\Http\Message\ServerRequestInterface;
use ReflectionClass;
use ReflectionMethod;

/**
 * The filter and row helpers of SecretsController::listAction(). The action
 * itself needs a rendered backend module; its helpers do not touch any
 * dependency, so they are called on an instance built without one.
 *
 * SecretsController is excluded from unit coverage in Build/phpunit.xml
 * (backend controllers are covered functionally), so this test covers
 * nothing in the coverage sense.
 */
#[CoversNothing]
final class SecretsControllerListTest extends TestCase
{
    /**
     * @return iterable<string, array{array<string, mixed>, array{identifier: string, status: string, owner: int}}>
     */
    public static function postedFilterProvider(): iterable
    {
        yield 'nothing posted' => [[], ['identifier' => '', 'status' => '', 'owner' => 0]];
        yield 'all three, identifier trimmed' => [
            ['identifier' => '  api  ', 'status' => 'active', 'owner' => '7'],
            ['identifier' => 'api', 'status' => 'active', 'owner' => 7],
        ];
        yield 'wrong types fall back' => [
            ['identifier' => ['api'], 'status' => 3, 'owner' => 'abc'],
            ['identifier' => '', 'status' => '', 'owner' => 0],
        ];
    }

    /**
     * @param array<string, mixed>                                  $body
     * @param array{identifier: string, status: string, owner: int} $expected
     */
    #[Test]
    #[DataProvider('postedFilterProvider')]
    public function listFiltersAreReadFromThePostBody(array $body, array $expected): void
    {
        $request = self::createStub(ServerRequestInterface::class);
        $request->method('getParsedBody')->willReturn($body);

        self::assertSame($expected, $this->call('listFilters', $request));
    }

    /**
     * @return iterable<string, array{array{identifier: string, status: string, owner: int}, bool}>
     */
    public static function filterMatchProvider(): iterable
    {
        yield 'no filter' => [['identifier' => '', 'status' => '', 'owner' => 0], true];
        yield 'identifier matches case-insensitively' => [['identifier' => 'API', 'status' => '', 'owner' => 0], true];
        yield 'identifier does not match' => [['identifier' => 'smtp', 'status' => '', 'owner' => 0], false];
        yield 'active wanted, secret enabled' => [['identifier' => '', 'status' => 'active', 'owner' => 0], true];
        yield 'disabled wanted, secret enabled' => [['identifier' => '', 'status' => 'disabled', 'owner' => 0], false];
        yield 'owner matches' => [['identifier' => '', 'status' => '', 'owner' => 7], true];
        yield 'other owner' => [['identifier' => '', 'status' => '', 'owner' => 8], false];
        yield 'unknown status matches all' => [['identifier' => '', 'status' => 'foo', 'owner' => 0], true];
        yield 'identifier and status combined, both match' => [['identifier' => 'shop', 'status' => 'active', 'owner' => 0], true];
        yield 'identifier and status combined, status misses' => [['identifier' => 'shop', 'status' => 'disabled', 'owner' => 0], false];
        yield 'owner -1 is no owner filter' => [['identifier' => '', 'status' => '', 'owner' => -1], true];
    }

    /**
     * @param array{identifier: string, status: string, owner: int} $filters
     */
    #[Test]
    #[DataProvider('filterMatchProvider')]
    public function anEnabledSecretMatchesTheListFilters(array $filters, bool $expected): void
    {
        self::assertSame($expected, $this->call('matchesListFilters', $this->secret(enabled: true), $filters));
    }

    #[Test]
    public function aDisabledSecretMatchesOnlyTheDisabledStatusFilter(): void
    {
        $secret = $this->secret(enabled: false);

        self::assertFalse($this->call('matchesListFilters', $secret, ['identifier' => '', 'status' => 'active', 'owner' => 0]));
        self::assertTrue($this->call('matchesListFilters', $secret, ['identifier' => '', 'status' => 'disabled', 'owner' => 0]));
    }

    #[Test]
    public function aListRowNamesTheOwnerFromTheCacheOrByUid(): void
    {
        $secret = $this->secret(enabled: false);

        self::assertSame(
            [
                'identifier'  => 'shop_api_key',
                'owner_uid'   => 7,
                'owner_name'  => 'User #7',
                'created'     => date('Y-m-d H:i:s', 1_700_000_000),
                'updated'     => date('Y-m-d H:i:s', 1_700_000_100),
                'read_count'  => 3,
                'last_read'   => '-',
                'description' => 'Shop API',
                'hidden'      => true,
            ],
            $this->call('formatListRow', $secret, []),
        );
        self::assertSame('editor', $this->call('formatListRow', $secret, [7 => 'editor'])['owner_name']);
    }

    private function secret(bool $enabled): SecretMetadata
    {
        return new SecretMetadata(
            identifier: 'shop_api_key',
            ownerUid: 7,
            createdAt: 1_700_000_000,
            updatedAt: 1_700_000_100,
            readCount: 3,
            lastReadAt: null,
            description: 'Shop API',
            version: 1,
            enabled: $enabled,
        );
    }

    private function call(string $method, mixed ...$arguments): mixed
    {
        $controller = (new ReflectionClass(SecretsController::class))->newInstanceWithoutConstructor();

        return (new ReflectionMethod(SecretsController::class, $method))->invoke($controller, ...$arguments);
    }
}
