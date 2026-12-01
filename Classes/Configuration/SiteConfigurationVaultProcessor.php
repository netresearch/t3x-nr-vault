<?php

/*
 * Copyright (c) 2025-2026 Netresearch DTT GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Configuration;

use Netresearch\NrVault\Domain\Dto\SecretDetails;
use Netresearch\NrVault\Exception\SecretNotFoundException;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Psr\Log\LoggerInterface;
use Throwable;
use TYPO3\CMS\Core\Site\Entity\Site;

use function is_array;
use function is_string;
use function sprintf;

/**
 * Processor for resolving vault references in site configuration.
 *
 * Supports vault references in site configuration using the format:
 *
 *     someApiKey: '%vault(my_api_key)%'
 *     settings:
 *         secret: '%vault(site_payment_secret)%'
 *
 * Resolution is caller-driven and happens at read time. There is deliberately
 * NO event listener that resolves references when TYPO3 loads the site
 * configuration: TYPO3 persists the loaded configuration array into the shared,
 * on-disk `core` cache, so eager resolution would write decrypted secrets to
 * that cache file in cleartext (defeating encryption-at-rest) and would evaluate
 * the per-principal access check exactly once, at cache-warm time, instead of
 * for each reader. Callers therefore resolve explicitly, in their own request
 * context, and the resolved plaintext lives only for that request.
 *
 * Usage in site configuration (config/sites/<identifier>/config.yaml):
 *
 *     base: 'https://example.com/'
 *     languages: []
 *     settings:
 *         payment:
 *             apiKey: '%vault(payment_api_key)%'
 *             secret: '%vault(payment_secret)%'
 *
 * Then resolve in code, at the point of use:
 *
 *     $site = $request->getAttribute('site');
 *     $processor = GeneralUtility::makeInstance(SiteConfigurationVaultProcessor::class);
 *     $config = $processor->processConfiguration($site->getConfiguration(), $site);
 *     $apiKey = $config['settings']['payment']['apiKey']; // Resolved secret value
 */
final readonly class SiteConfigurationVaultProcessor implements SiteConfigurationVaultProcessorInterface
{
    private const VAULT_PATTERN = '/%vault\(([^)]+)\)%/';

    public function __construct(
        private VaultServiceInterface $vaultService,
        private LoggerInterface $logger,
    ) {}

    /**
     * Process site configuration and resolve vault references.
     *
     * @param array<string, mixed> $configuration
     *
     * @return array<string, mixed>
     */
    public function processConfiguration(array $configuration, ?Site $site = null): array
    {
        return $this->resolveVaultReferences($configuration, $site);
    }

    /**
     * Process a single configuration value.
     *
     * Returns the resolved secret if the value is a vault reference,
     * or the original value otherwise.
     */
    public function processValue(mixed $value, ?Site $site = null): mixed
    {
        if (!is_string($value)) {
            return $value;
        }

        if (!$this->isVaultReference($value)) {
            return $value;
        }

        return $this->resolveVaultReference($value, $site);
    }

    /**
     * Check if a value is a vault reference.
     */
    public function isVaultReference(mixed $value): bool
    {
        return is_string($value) && preg_match(self::VAULT_PATTERN, $value) === 1;
    }

    /**
     * Build a vault reference string for use in configuration.
     */
    public static function buildVaultReference(string $identifier): string
    {
        return sprintf('%%vault(%s)%%', $identifier);
    }

    /**
     * Extract the vault identifier from a reference string.
     */
    public function extractIdentifier(string $reference): ?string
    {
        if (preg_match(self::VAULT_PATTERN, $reference, $matches)) {
            return $matches[1];
        }

        return null;
    }

    /**
     * @param array<string, mixed> $configuration
     *
     * @return array<string, mixed>
     */
    private function resolveVaultReferences(array $configuration, ?Site $site): array
    {
        $resolved = [];

        foreach ($configuration as $key => $value) {
            $keyStr = is_string($key) ? $key : (string) $key;
            if (is_array($value)) {
                /** @var array<string, mixed> $value */
                $resolved[$keyStr] = $this->resolveVaultReferences($value, $site);
            } elseif (is_string($value) && $this->isVaultReference($value)) {
                $resolved[$keyStr] = $this->resolveVaultReference($value, $site);
            } else {
                $resolved[$keyStr] = $value;
            }
        }

        return $resolved;
    }

    private function resolveVaultReference(string $value, ?Site $site): mixed
    {
        $identifier = $this->extractIdentifier($value);
        if ($identifier === null) {
            return $value;
        }

        if ($site instanceof Site && !str_contains($identifier, ':')) {
            $siteIdentifier = sprintf('site:%s:%s', $site->getIdentifier(), $identifier);

            try {
                $metadata = $this->vaultService->getMetadata($siteIdentifier);
            } catch (SecretNotFoundException) {
                // Only true absence permits the global credential below.
                $metadata = null;
            } catch (Throwable $error) {
                $this->warnUnresolved($site, $error::class);

                return $value;
            }

            if ($metadata instanceof SecretDetails) {
                return $this->resolvePresentSiteSecret($site, $siteIdentifier, $metadata, $value);
            }
        }

        try {
            return $this->vaultService->retrieve($identifier) ?? $value;
        } catch (Throwable $error) {
            $this->warnUnresolved($site, $error::class);

            return $value;
        }
    }

    /**
     * Resolve a site-scoped secret whose metadata exists. A disabled secret,
     * a failed read, or a value removed after the metadata lookup leaves the
     * reference unresolved; none of them falls back to the global secret.
     */
    private function resolvePresentSiteSecret(
        Site $site,
        string $siteIdentifier,
        SecretDetails $metadata,
        string $value,
    ): mixed {
        if (!$metadata->enabled) {
            $this->warnUnresolved($site, 'disabled');

            return $value;
        }

        try {
            $secret = $this->vaultService->retrieve($siteIdentifier);
        } catch (Throwable $error) {
            $this->warnUnresolved($site, $error::class);

            return $value;
        }

        if ($secret === null) {
            // A value removed after metadata lookup is not a fallback grant.
            $this->warnUnresolved(
                $site,
                'unavailable after presence lookup',
            );

            return $value;
        }

        return $secret;
    }

    /**
     * Error messages can contain backend details; log a bounded classification.
     */
    private function warnUnresolved(?Site $site, string $failure): void
    {
        $this->logger->warning(
            'Failed to resolve vault reference',
            ['site' => $site?->getIdentifier(), 'error' => $failure],
        );
    }
}
