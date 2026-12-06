#pragma once

/* SPDX-License-Identifier: GPL-3.0-or-later */
/* SPDX-FileCopyrightText: D-Bus Broker Developers */

/*
 * Session Systemd Mock
 */

#include <c-stdaux.h>
#include <stdbool.h>
#include <stdint.h>

int session_mock_boot(const char *bus_address, bool system_bus, const char *config_file);
int session_mock_supervise(int32_t launcher_pid, int32_t controller_pid, int32_t *wait_status);
