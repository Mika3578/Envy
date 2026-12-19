//
// DownloadQueueLogPolicy.h
//
// Pure helpers for download queue log wording (#325) shared by ED2K, HTTP,
// and DC transfer paths. EnvyTests covers these without MFC transfer fixtures.
//
// This file is part of Envy (getenvy.com) © 2016-2026
//

#pragma once

#include <stddef.h>

// ED2K OP_QUEUERANK body is one LE32 queue position (4 bytes).
inline bool Ed2kOpQueueRankPayloadOk(size_t nRemainingBytes)
{
	return nRemainingBytes >= 4u;
}

// OP_QUEUERANK carries position only; clear any OP_QUEUERANKING total still in memory.
inline unsigned Ed2kOpQueueRankClearsQueueTotal()
{
	return 0u;
}

// Zero m_nQueueLen means the host did not send a total (rank-only update), not an empty queue.
inline bool DownloadQueueTotalIsKnown(unsigned nQueueLen)
{
	return nQueueLen > 0u;
}