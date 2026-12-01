<?php

/*
 * Copyright (c) 2025-2026 Netresearch DTT GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Support;

use RuntimeException;

/**
 * Thrown by test infrastructure when the harness itself cannot do its job:
 * a test server that does not start, a port that cannot be reserved, or a
 * test double that detects a runaway loop or a broken contract.
 *
 * Code under test never throws it, so a test failing with it points at the
 * harness or at the double's guard, not at a vault error.
 */
final class TestHarnessException extends RuntimeException {}
