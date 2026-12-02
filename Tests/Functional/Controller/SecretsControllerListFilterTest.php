<?php

/*
 * Copyright (c) 2025-2026 Netresearch DTT GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Controller;

use Netresearch\NrVault\Controller\SecretsController;
use Netresearch\NrVault\Tests\Functional\AbstractVaultFunctionalTestCase;
use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Psr\Http\Message\ServerRequestInterface;
use Symfony\Component\Routing\Route as SymfonyRoute;
use TYPO3\CMS\Backend\Module\ModuleData;
use TYPO3\CMS\Backend\Module\ModuleInterface;
use TYPO3\CMS\Backend\Module\ModuleProvider;
use TYPO3\CMS\Backend\Routing\Route;
use TYPO3\CMS\Backend\Routing\Router;
use TYPO3\CMS\Core\Authentication\BackendUserAuthentication;
use TYPO3\CMS\Core\Core\SystemEnvironmentBuilder;
use TYPO3\CMS\Core\Http\NormalizedParams;
use TYPO3\CMS\Core\Http\ServerRequest;
use TYPO3\CMS\Core\Localization\LanguageServiceFactory;

/**
 * Which secrets SecretsController::listAction() renders for the filters the
 * module's filter form posts. The action is run end to end (module template
 * included), and the rows are read from the rendered page.
 *
 * `CoversNothing` because SecretsController is excluded from unit coverage
 * in Build/phpunit.xml; see OverviewControllerTest.
 */
#[CoversNothing]
final class SecretsControllerListFilterTest extends AbstractVaultFunctionalTestCase
{
    private const SECRET_TABLE = 'tx_nrvault_secret';

    private const MODULE_ROUTE = 'admin_vault_secrets';

    /** identifier => [owner uid, hidden] */
    private const SECRETS = [
        'lf_alpha_admin'    => [1, 0],
        'lf_alpha_editor'   => [2, 1],
        'lf_beta_admin_off' => [1, 1],
        'lf_beta_editor'    => [2, 0],
    ];

    protected ?string $backendUserFixture = __DIR__ . '/../Fixtures/Users/be_users.csv';

    /**
     * @return iterable<string, array{array<string, mixed>, list<string>}>
     */
    public static function filterProvider(): iterable
    {
        $all = array_keys(self::SECRETS);

        yield 'no filter' => [[], $all];
        yield 'identifier, case-insensitive' => [['identifier' => 'ALPHA'], ['lf_alpha_admin', 'lf_alpha_editor']];
        yield 'status active' => [['status' => 'active'], ['lf_alpha_admin', 'lf_beta_editor']];
        yield 'status disabled' => [['status' => 'disabled'], ['lf_alpha_editor', 'lf_beta_admin_off']];
        yield 'unknown status matches all' => [['status' => 'foo'], $all];
        yield 'identifier and status combined' => [['identifier' => 'beta', 'status' => 'disabled'], ['lf_beta_admin_off']];
        yield 'owner' => [['owner' => '2'], ['lf_alpha_editor', 'lf_beta_editor']];
        yield 'owner 0 matches all' => [['owner' => '0'], $all];
        yield 'owner -1 matches all' => [['owner' => '-1'], $all];
    }

    /**
     * @param array<string, mixed> $filters
     * @param list<string>         $expected
     */
    #[Test]
    #[DataProvider('filterProvider')]
    public function listActionRendersTheSecretsThePostedFiltersSelect(array $filters, array $expected): void
    {
        foreach (self::SECRETS as $identifier => [$owner, $hidden]) {
            $this->getConnectionPool()
                ->getConnectionForTable(self::SECRET_TABLE)
                ->insert(self::SECRET_TABLE, [
                    'pid'        => 0,
                    'identifier' => $identifier,
                    'owner_uid'  => $owner,
                    'hidden'     => $hidden,
                ]);
        }

        $html = $this->renderList($filters);

        $rendered = array_values(array_filter(
            array_keys(self::SECRETS),
            static fn (string $identifier): bool => str_contains($html, $identifier),
        ));
        self::assertSame($expected, $rendered);
    }

    /**
     * @param array<string, mixed> $filters
     */
    private function renderList(array $filters): string
    {
        $backendUser = $GLOBALS['BE_USER'];
        self::assertInstanceOf(BackendUserAuthentication::class, $backendUser);
        $GLOBALS['LANG'] = $this->get(LanguageServiceFactory::class)->createFromUserPreferences($backendUser);

        $route = $this->get(Router::class)->getRoute(self::MODULE_ROUTE);
        self::assertNotNull($route);
        $module = $this->get(ModuleProvider::class)->getModule(self::MODULE_ROUTE, $backendUser);
        self::assertInstanceOf(ModuleInterface::class, $module);

        // Same construction as OverviewControllerTest: core marks
        // ServerRequest, the request-type constant and NormalizedParams
        // @internal and offers no public equivalent.
        /** @phpstan-ignore new.internalClass, method.internalClass */
        $request = new ServerRequest('https://localhost/typo3' . $route->getPath(), 'POST');
        $request = $this->withModuleContext($request, $route, $module)->withParsedBody($filters);

        $GLOBALS['TYPO3_REQUEST'] = $request;

        $response = $this->get(SecretsController::class)->listAction($request);
        self::assertSame(200, $response->getStatusCode());

        return $response->getBody()->__toString();
    }

    private function withModuleContext(ServerRequestInterface $request, Route|SymfonyRoute $route, ModuleInterface $module): ServerRequestInterface
    {
        /** @phpstan-ignore classConstant.internal */
        $applicationType = SystemEnvironmentBuilder::REQUESTTYPE_BE;

        $request = $request
            ->withAttribute('applicationType', $applicationType)
            ->withAttribute('route', $route)
            ->withAttribute('module', $module)
            ->withAttribute('moduleData', ModuleData::createFromModule($module, []));

        /** @phpstan-ignore staticMethod.internal */
        $normalizedParams = NormalizedParams::createFromRequest($request);

        return $request->withAttribute('normalizedParams', $normalizedParams);
    }
}
