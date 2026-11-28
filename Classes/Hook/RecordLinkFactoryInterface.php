<?php

/*
 * Copyright (c) 2025-2026 Netresearch DTT GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Hook;

/**
 * Builds the `metadata` record link of a secret for the LIVE record.
 *
 * Inside a workspace a caller may hold the uid of a workspace version.
 * Publishing moves the version's values onto the live uid and deletes the
 * version row, so a link to the version uid would point at a row that no
 * longer exists. The factory links a version row (`t3ver_oid > 0`) through its
 * `t3ver_oid`; any other uid is linked as is.
 *
 * Inject this interface to link a secret your extension stores for a record;
 * `SecretRecordLink::forField()` takes the uid as given.
 */
interface RecordLinkFactoryInterface
{
    /**
     * Link to a plain column of the live record.
     *
     * @param array<string, mixed> $extra Additional metadata entries (e.g. `copied_from`)
     *
     * @return array<string, mixed>
     */
    public function forField(string $source, string $table, string $field, int $uid, array $extra = []): array;

    /**
     * Link to a FlexForm column of the live record.
     *
     * @param array<string, mixed> $extra Additional metadata entries (e.g. `sheet`, `fieldPath`)
     *
     * @return array<string, mixed>
     */
    public function forFlexField(string $source, string $table, string $flexField, int $uid, array $extra = []): array;

    /**
     * The live uid of a record: its `t3ver_oid` when the row is a workspace
     * version, the uid itself otherwise.
     */
    public function liveUid(string $table, int $uid): int;
}
