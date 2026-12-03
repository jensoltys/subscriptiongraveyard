-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (C) 2026 the Subscription Graveyard authors. See LICENSE.
-- 0006_has_password.sql: users.has_password, 1 = the account has a password of its own.
-- Every account on a self-hosted copy signs up with a password, so every row
-- is 1. The Worker writes 1 whenever a password is set (signup, reset, change
-- password).

ALTER TABLE users ADD COLUMN has_password INTEGER NOT NULL DEFAULT 1;
