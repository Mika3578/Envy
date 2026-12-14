//
// Ed2kRequestPipePolicy.h
//
// Pure ED2K download request-pipe helpers (no MFC / network).
// Models Settings.eDonkey.RequestPipe (default 3) and the slot semantics of
// Fragments::Queue used by CDownloadTransferED2K::m_oRequested.
//
// SendFragmentRequests returns early with a DEBUG "Too many pending requests
// (N >= Pipe)" line when the outstanding range count is already at the pipe
// limit. Partial fragment receipts shrink a range in place and do NOT reduce
// size(); a pipe slot frees only when an entire outstanding range is erased.
// That makes the DEBUG line common during healthy downloads and is not by
// itself evidence of a scheduling defect. Do not raise RequestPipe to silence
// the message.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
//

#pragma once

#include <cstddef>
#include <cstdint>
#include <list>
#include <utility>

// Defaults must stay aligned with Settings.cpp Add() for eDonkey.RequestPipe.
inline unsigned Ed2kRequestPipeDefault()
{
	return 3u;
}

inline unsigned Ed2kRequestPipeMin()
{
	return 1u;
}

inline unsigned Ed2kRequestPipeMax()
{
	return 10u;
}

inline bool Ed2kRequestPipeIsSaturated(std::size_t nPending, unsigned nPipeLimit)
{
	return nPending >= static_cast<std::size_t>(nPipeLimit);
}

// Minimal stand-in for Ranges::Queue erase size semantics (FileFragments/Queue.hpp).
// Only valid half-open ranges [begin, end) with begin <= end are supported.
class Ed2kPendingRequestQueue
{
public:
	using range_type = std::pair<std::uint64_t, std::uint64_t>;

	bool empty() const { return m_set.empty(); }
	std::size_t size() const { return m_set.size(); }
	void clear() { m_set.clear(); }
	void push_back(std::uint64_t nBegin, std::uint64_t nEnd)
	{
		m_set.push_back(range_type(nBegin, nEnd));
	}

	void erase(std::uint64_t nBegin, std::uint64_t nEnd)
	{
		for (auto i = m_set.begin(); i != m_set.end(); )
		{
			if (nBegin < i->second && nEnd > i->first)
			{
				if (nBegin <= i->first)
				{
					if (nEnd >= i->second)
					{
						i = m_set.erase(i);
					}
					else
					{
						i->first = nEnd;
						++i;
					}
				}
				else
				{
					if (nEnd >= i->second)
					{
						i->second = nBegin;
						++i;
					}
					else
					{
						m_set.push_back(range_type(nEnd, i->second));
						i->second = nBegin;
						++i;
					}
				}
			}
			else
			{
				++i;
			}
		}
	}

private:
	std::list<range_type> m_set;
};
