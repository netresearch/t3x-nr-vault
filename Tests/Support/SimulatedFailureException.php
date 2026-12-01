<?php

/*
 * Copyright (c) 2025-2026 Netresearch DTT GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Support;

use RuntimeException;

/**
 * A failure a test double injects into the code under test, standing for an
 * error the code does not know (a refused write, an exploding listener).
 *
 * It extends RuntimeException and carries no vault type, so the code under
 * test handles it exactly as it handles any foreign runtime failure.
 */
final class SimulatedFailureException extends RuntimeException {}
