// SPDX-License-Identifier: AGPL-3.0-or-later
//
// First-party BZ_NO_STDIO hook for the vendored bzip2 library.
// Upstream AssertH calls this when stdio diagnostics are disabled.
// Do not edit the official bzip2 sources to silence the dependency.

#include <stdlib.h>

void bz_internal_error(int errcode)
{
	(void)errcode;
	abort();
}
