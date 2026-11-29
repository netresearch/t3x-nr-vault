<?php

/*
 * Copyright (c) 2025-2026 Netresearch DTT GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

use Netresearch\NrVault\TCA\VaultFieldHelper;

/*
 * Test-only workspace-aware and language-aware record table whose vault
 * field is not translatable (`l10n_mode = exclude`, from
 * VaultFieldHelper::getSecureFieldConfig()), so every translation holds the
 * default-language record's identifier. The workspace tests use it to check
 * that a translation keeps sharing the secret the default record's version
 * gets of its own.
 */
return [
    'ctrl' => [
        'title'                 => 'Vault test versioned translated record',
        'label'                 => 'title',
        'crdate'                => 'crdate',
        'tstamp'                => 'tstamp',
        'delete'                => 'deleted',
        'versioningWS'          => true,
        'languageField'         => 'sys_language_uid',
        'transOrigPointerField' => 'l10n_parent',
        'translationSource'     => 'l10n_source',
        'rootLevel'             => -1,
    ],
    'columns' => [
        'sys_language_uid' => [
            'label'  => 'Language',
            'config' => [
                'type' => 'language',
            ],
        ],
        'l10n_parent' => [
            'label'  => 'Translation parent',
            'config' => [
                'type'                => 'select',
                'renderType'          => 'selectSingle',
                'default'             => 0,
                'items'               => [['label' => '', 'value' => 0]],
                'foreign_table'       => 'tx_nrvaulttest_versionedl10n',
                'foreign_table_where' => 'AND {#tx_nrvaulttest_versionedl10n}.{#sys_language_uid} IN (-1,0)',
            ],
        ],
        'l10n_source' => [
            'config' => [
                'type' => 'passthrough',
            ],
        ],
        'title' => [
            'label'  => 'Title',
            'config' => [
                'type' => 'input',
            ],
        ],
        'api_token' => VaultFieldHelper::getSecureFieldConfig('API token'),
    ],
    'types' => [
        '0' => ['showitem' => 'title, api_token'],
    ],
];
