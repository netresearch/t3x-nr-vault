<?php

/*
 * Copyright (c) 2025-2026 Netresearch DTT GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Api;

use Netresearch\NrVault\Tests\Unit\Api\Fixtures\AddedMethod;
use Netresearch\NrVault\Tests\Unit\Api\Fixtures\BackedFixtureEnum;
use Netresearch\NrVault\Tests\Unit\Api\Fixtures\ConsumedInterfaceFixture;
use Netresearch\NrVault\Tests\Unit\Api\Fixtures\ConsumedInterfaceWithAddedMethod;
use Netresearch\NrVault\Tests\Unit\Api\Fixtures\ExtensionPointFixture;
use Netresearch\NrVault\Tests\Unit\Api\Fixtures\ExtensionPointWithAddedMethod;
use Netresearch\NrVault\Tests\Unit\Api\Fixtures\ExtensionPointWithOptionalParameter;
use Netresearch\NrVault\Tests\Unit\Api\Fixtures\InheritsForeignConstructor;
use Netresearch\NrVault\Tests\Unit\Api\Fixtures\InheritsOwnConstructor;
use Netresearch\NrVault\Tests\Unit\Api\Fixtures\NarrowConstructor;
use Netresearch\NrVault\Tests\Unit\Api\Fixtures\WidenedConstructor;
use Netresearch\NrVault\Tests\Unit\Api\Support\ApiSurfaceDiff;
use Netresearch\NrVault\Tests\Unit\Api\Support\ApiSurfaceRenderer;
use Netresearch\NrVault\Tests\Unit\TestCase;
use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\Attributes\Test;

use function array_slice;

/**
 * Proves what ApiSurfaceSnapshotTest cannot prove about itself.
 *
 * A snapshot assertion only ever shows that today's surface equals the
 * committed one. It cannot show that a given break WOULD have been caught.
 * These tests run the renderer and the classifier against fixture classes
 * that differ in one property each, so the claim "the snapshot catches a
 * widened constructor" is checked rather than asserted.
 */
#[CoversNothing] // both subjects live under Tests/, never a coverage target
final class ApiSurfaceRendererTest extends TestCase
{
    private const SHOUT_METHOD_SURFACE = ' :: method shout(): string';

    #[Test]
    public function aWidenedConstructorIsTheOnlyDifferenceTheRendererReports(): void
    {
        $renderer = new ApiSurfaceRenderer();

        $narrow  = $this->linesOf($renderer->render([NarrowConstructor::class]));
        $widened = $this->linesOf($renderer->render([WidenedConstructor::class]));

        // Everything but the constructor is identical between the two
        // fixtures — that is what makes the next assertion mean something.
        self::assertSame(
            $this->withoutConstructor($narrow),
            $this->withoutConstructor($widened),
            'The fixtures must differ in the constructor and nothing else.',
        );

        self::assertNotSame(
            $narrow,
            $widened,
            'A new required constructor argument left the rendered surface unchanged — '
            . 'the snapshot is blind to constructor breaks.',
        );

        self::assertSame(
            ['constructor(string $name)'],
            $this->constructorLines($narrow),
        );
        self::assertSame(
            ['constructor(string $name, int $limit)'],
            $this->constructorLines($widened),
        );
    }

    #[Test]
    public function aWidenedConstructorClassifiesAsBreaking(): void
    {
        $diff = $this->diffBetween(NarrowConstructor::class, WidenedConstructor::class);

        self::assertSame('breaking', $diff->verdict());
        self::assertSame([], $diff->added);
        self::assertSame([], $diff->removed);
        self::assertCount(1, $diff->changed);
        self::assertSame(
            WidenedConstructor::class . ' :: constructor',
            $diff->changed[0]['entry'],
        );
        self::assertStringContainsString('this is a decision, not a regeneration', $diff->describe());
        self::assertStringStartsWith(strtoupper($diff->verdict()) . ' — ', $diff->describe());
    }

    #[Test]
    public function anAddedMethodClassifiesAsAdditive(): void
    {
        $diff = $this->diffBetween(NarrowConstructor::class, AddedMethod::class);

        self::assertSame('additive', $diff->verdict());
        self::assertSame([], $diff->removed);
        self::assertSame([], $diff->changed);
        self::assertSame(
            [AddedMethod::class . self::SHOUT_METHOD_SURFACE],
            $diff->added,
        );
        self::assertStringContainsString('regenerate the snapshot', $diff->describe());
        self::assertStringStartsWith(strtoupper($diff->verdict()) . ' — ', $diff->describe());
    }

    #[Test]
    public function aRemovedMethodClassifiesAsBreaking(): void
    {
        $diff = $this->diffBetween(AddedMethod::class, NarrowConstructor::class);

        self::assertSame('breaking', $diff->verdict());
        self::assertSame([], $diff->added);
        self::assertSame([], $diff->changed);
        self::assertSame(
            [NarrowConstructor::class . self::SHOUT_METHOD_SURFACE],
            $diff->removed,
        );
    }

    #[Test]
    public function aConstructorInheritedFromAnOwnNamespaceBaseIsRecorded(): void
    {
        $rendered = (new ApiSurfaceRenderer())->render([InheritsOwnConstructor::class]);

        self::assertSame(
            ['constructor(string $endpoint)'],
            $this->constructorLines($this->linesOf($rendered)),
            'A class that declares no constructor still gets one from its own-namespace base, '
            . 'and `new` binds to that — leaving it out is how a required argument added to the '
            . 'base passes the gate in silence.',
        );
    }

    #[Test]
    public function aConstructorInheritedFromOutsideTheRepositoryIsNotRecorded(): void
    {
        $rendered = (new ApiSurfaceRenderer())->render([InheritsForeignConstructor::class]);

        self::assertSame(
            [],
            $this->constructorLines($this->linesOf($rendered)),
            'A constructor inherited from TYPO3 core or the SPL is not ours and may differ '
            . 'between the 13.4 and 14.x legs; recording it would make the snapshot '
            . 'matrix-dependent.',
        );
    }

    #[Test]
    public function aBackedEnumRendersItsBackingValues(): void
    {
        $rendered = (new ApiSurfaceRenderer())->render([BackedFixtureEnum::class]);

        // The engine-declared enum members (cases/from/tryFrom, name/value)
        // reflect as DECLARED on the enum itself and are therefore rendered —
        // the committed snapshot has carried them across all eight matrix
        // legs since its first version, so they are matrix-stable.
        self::assertSame(
            [
                'case Read = "read"',
                'case Write = "write"',
                'method static cases(): array',
                'method static from(int|string $value): static',
                'method static tryFrom(int|string $value): ?static',
                'property readonly name: string',
                'property readonly value: string',
            ],
            $this->linesOf($rendered),
            'The backing value is the frozen vocabulary — a name-only line would let a value change pass green.',
        );
    }

    #[Test]
    public function aChangedBackingValueClassifiesAsBreaking(): void
    {
        $renderer = new ApiSurfaceRenderer();
        $rendered = $renderer->render([BackedFixtureEnum::class]);

        // Simulate the value change textually: same case name, new value —
        // exactly the shape of a `case Read = 'read'` → `= 'reveal'` edit.
        $diff = ApiSurfaceDiff::between($rendered, str_replace('"read"', '"reveal"', $rendered));

        self::assertSame('breaking', $diff->verdict());
        self::assertCount(1, $diff->changed);
        self::assertSame(BackedFixtureEnum::class . ' :: case Read', $diff->changed[0]['entry']);
        self::assertSame('case Read = "read"', $diff->changed[0]['was']);
        self::assertSame('case Read = "reveal"', $diff->changed[0]['now']);
    }

    #[Test]
    public function anUnchangedSurfaceProducesNoDiff(): void
    {
        $renderer = new ApiSurfaceRenderer();
        $rendered = $renderer->render([NarrowConstructor::class, AddedMethod::class]);

        $diff = ApiSurfaceDiff::between($rendered, $rendered);

        self::assertTrue($diff->isEmpty());
        self::assertSame('identical', $diff->verdict());
    }

    #[Test]
    public function anExtensionPointCarriesItsMarkInTheDeclaration(): void
    {
        $rendered = (new ApiSurfaceRenderer())->render([ExtensionPointFixture::class, ConsumedInterfaceFixture::class]);

        self::assertStringContainsString(ExtensionPointFixture::class . ' (interface, extension point)', $rendered);
        self::assertStringContainsString(ConsumedInterfaceFixture::class . ' (interface)', $rendered);
    }

    #[Test]
    public function aMethodAddedToAnExtensionPointBreaksImplementers(): void
    {
        $diff = $this->diffBetween(ExtensionPointFixture::class, ExtensionPointWithAddedMethod::class);

        self::assertSame('breaking', $diff->verdict());
        self::assertSame([], $diff->added, 'Additive for a caller is not additive for an implementation.');
        self::assertSame(
            [ExtensionPointWithAddedMethod::class . self::SHOUT_METHOD_SURFACE],
            $diff->implementerBreaks,
        );
        self::assertStringContainsString('breaks every existing implementation', $diff->describe());
        self::assertStringContainsString('breaks implementers:', $diff->describe());
    }

    #[Test]
    public function aMethodAddedToAnInterfaceThatIsOnlyCalledStaysAdditive(): void
    {
        $diff = $this->diffBetween(ConsumedInterfaceFixture::class, ConsumedInterfaceWithAddedMethod::class);

        self::assertSame('additive', $diff->verdict());
        self::assertSame([], $diff->implementerBreaks);
        self::assertSame(
            [ConsumedInterfaceWithAddedMethod::class . self::SHOUT_METHOD_SURFACE],
            $diff->added,
        );
    }

    #[Test]
    public function anOptionalParameterOnAnExtensionPointIsBreaking(): void
    {
        $diff = $this->diffBetween(ExtensionPointFixture::class, ExtensionPointWithOptionalParameter::class);

        self::assertSame('breaking', $diff->verdict());
        self::assertCount(1, $diff->changed);
        self::assertSame(ExtensionPointWithOptionalParameter::class . ' :: method label', $diff->changed[0]['entry']);
        self::assertStringContainsString('optional parameter or not', $diff->describe());
    }

    #[Test]
    public function gainingTheExtensionPointMarkIsAdditive(): void
    {
        $diff = $this->diffBetween(ConsumedInterfaceFixture::class, ExtensionPointFixture::class);

        self::assertSame('additive', $diff->verdict(), 'Promising more to implementations breaks nobody.');
        self::assertSame(
            [ExtensionPointFixture::class . ' (interface, extension point)'],
            $diff->added,
        );
        self::assertSame([], $diff->changed);
    }

    #[Test]
    public function losingTheExtensionPointMarkIsBreaking(): void
    {
        $diff = $this->diffBetween(ExtensionPointFixture::class, ConsumedInterfaceFixture::class);

        self::assertSame('breaking', $diff->verdict(), 'Withdrawing the promise strands every implementation.');
        self::assertCount(1, $diff->changed);
        self::assertSame(ConsumedInterfaceFixture::class . ' :: (declaration)', $diff->changed[0]['entry']);
    }

    /**
     * Renders both fixtures and rewrites the first one's class name to the
     * second's, so the diff sees ONE class whose members moved rather than
     * one class removed and another added. Deriving the "before" side from a
     * real rendering keeps this test honest if the rendering format changes.
     *
     * @param class-string $before
     * @param class-string $after
     */
    private function diffBetween(string $before, string $after): ApiSurfaceDiff
    {
        $renderer = new ApiSurfaceRenderer();

        return ApiSurfaceDiff::between(
            str_replace($before, $after, $renderer->render([$before])),
            $renderer->render([$after]),
        );
    }

    /**
     * @return list<string> the member lines of a single-class rendering
     */
    private function linesOf(string $rendered): array
    {
        $lines = array_map(trim(...), explode("\n", trim($rendered)));

        // Drop the `FQCN (class)` header — the fixtures have different names
        // by construction, and that is not the difference under test.
        return array_values(array_slice($lines, 1));
    }

    /**
     * @param list<string> $lines
     *
     * @return list<string>
     */
    private function withoutConstructor(array $lines): array
    {
        return array_values(array_filter(
            $lines,
            static fn (string $line): bool => !str_starts_with($line, 'constructor('),
        ));
    }

    /**
     * @param list<string> $lines
     *
     * @return list<string>
     */
    private function constructorLines(array $lines): array
    {
        return array_values(array_filter(
            $lines,
            static fn (string $line): bool => str_starts_with($line, 'constructor('),
        ));
    }
}
