// SPDX-License-Identifier: AGPL-3.0-or-later
// This file is part of Envy.

#include <winsock2.h>
#include <windows.h>
#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <string_view>
#include <stdexcept>
#include <vector>

using Clock = std::chrono::steady_clock;
using Tick = long long;

static Tick Now()
{
	return std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now().time_since_epoch()).count();
}

static void Check(bool ok, const char* message)
{
	if (!ok) throw std::runtime_error(message);
}

enum Policy
{
	Drain,
	Fixed,
	Rotate
};

// Compile the actual baseline body with instrumented I/O and housekeeping.
template<class IO>
struct Replay
{
	IO& io;
	int first = 0;
	int m_hSocket[4] = {};
	struct Timer
	{
		void OnRun() {}
	} DHT;
	bool IsValid() const { return io.active; }
	void TryWrite() {}
	void ManageOutput() {}
	void ManagePartials() { io.Expire(); }
	bool TryRead(int slot) { return io.Read(slot); }
	void Measure() { ++io.passes; }
#include "baseline.inc"

	// Return true only when the caller owes a continuation. A drained pass
	// can sleep until the next arrival. Count empty and unavailable probes.
	bool Run(Policy policy, int limit = 64, Tick budget = 250000)
	{
		if (!IsValid()) return false;
		if (policy == Drain)
		{
			OnRun();
			return false;
		}
		const Tick start = io.Time();
		int attempts = 0;
		const int initial = first;
		for (int i = 0; i < 4; ++i)
		{
			const int slot = (initial + i) % 4;
			do
			{
				if (attempts == limit || (attempts > 0 && io.Time() - start >= budget))
				{
					if (policy == Rotate) first = (initial + 1) % 4;
					Measure();
					return true;
				}
				++attempts;
				ManagePartials();
			} while (TryRead(slot));
		}
		Measure();
		return false;
	}
};

struct Fake
{
	bool active = true;
	int passes = 0, attempts = 0, consumed = 0, filtered = 0, bytes = 0, expiries = 0;
	int replenish = 0;
	Tick sparseAt = 0;
	Tick now = 0, deadline = 2;
	std::array<int, 4> queue = { 0, -1, -1, -1 };
	Tick Time() const { return now; }
	void Expire()
	{
		if (deadline >= 0 && now >= deadline)
		{
			++expiries;
			deadline = -1;
		}
	}
	bool Read(int slot)
	{
		++attempts;
		++now;
		if (queue[slot] <= 0) return false;
		--queue[slot];
		if (slot == 0 && replenish > 0)
		{
			++queue[0];
			--replenish;
		}
		if (slot == 1) sparseAt = now;
		bytes += 128;
		if (++consumed % 2 == 0) ++filtered;
		return true;
	}
};

static void Tests()
{
	for (auto policy : { Drain, Fixed, Rotate })
	{
		Fake f;
		Replay<Fake> r{ f };
		Check(!r.Run(policy) && f.attempts == 4 && !f.consumed, "idle must stop");
		f.queue[0] = 9;
		Check(!r.Run(policy) && f.consumed == 9 && f.attempts == 17, "single socket burst");
		Check(f.bytes == 1152 && f.filtered == 4 && f.passes == 2, "filtered input metering");
		f.queue = { 7, 1, 1, 1 };
		Check(!r.Run(policy) && f.consumed == 19 && f.attempts == 31, "multicast slots");
		f.active = false;
		Check(!r.Run(policy) && f.attempts == 31, "shutdown");
	}
	for (auto policy : { Fixed, Rotate })
	{
		Fake f;
		f.queue[0] = 100;
		Replay<Fake> r{ f };
		Check(r.Run(policy, 5, 2) && f.attempts == 2 && !f.expiries, "time boundary");
		Check(r.Run(policy, 4, 20) && f.attempts == 6 && f.expiries == 1, "attempt boundary and expiry");
		f.active = false;
		Check(!r.Run(policy) && f.attempts == 6, "cancel pending continuation");
	}
	for (auto policy : { Drain, Fixed, Rotate })
	{
		Fake f;
		f.queue = { 1, 1, -1, -1 };
		f.replenish = 1023;
		Replay<Fake> r{ f };
		int calls = 0;
		bool more;
		do
		{
			more = r.Run(policy, 64, 100000);
			Check(++calls <= 24, "continuation did not drain");
			Check(f.attempts <= 1200, "unexpected empty polling");
		} while (more);
		Check(f.consumed == 1025 && f.expiries == 1 && f.passes == calls, "continuation accounting");
		Check(f.sparseAt == (policy == Rotate ? 65 : 1026), "sparse service tick");
	}
}

struct Socket
{
	SOCKET handle = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
	sockaddr_in address = {};
	Socket()
	{
		address.sin_family = AF_INET;
		address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		int size = sizeof(address);
		int buffer = 1024 * 1024;
		u_long nonblocking = 1;
		Check(handle != INVALID_SOCKET &&
		          setsockopt(handle, SOL_SOCKET, SO_RCVBUF, reinterpret_cast<const char*>(&buffer), sizeof(buffer)) == 0 &&
		          bind(handle, reinterpret_cast<sockaddr*>(&address), size) == 0 &&
		          getsockname(handle, reinterpret_cast<sockaddr*>(&address), &size) == 0 &&
		          ioctlsocket(handle, FIONBIO, &nonblocking) == 0,
		      "loopback socket setup");
	}
	~Socket() { closesocket(handle); }
	Socket(const Socket&) = delete;
	Socket& operator=(const Socket&) = delete;
};

struct Packet
{
	unsigned sequence;
	char padding[124];
};

struct Loopback
{
	Socket sender, main, sparse;
	bool active = true;
	int passes = 0, attempts = 0, consumed = 0, filtered = 0, sparseCount = 0;
	Tick start = 0, worst = 0;
	unsigned expectedSparse = 0;
	Tick Time() const { return Now(); }
	void Expire() {}
	void Send(Socket& target, unsigned sequence)
	{
		const Packet packet{ sequence, {} };
		Check(sendto(sender.handle, reinterpret_cast<const char*>(&packet), sizeof(packet), 0,
		             reinterpret_cast<const sockaddr*>(&target.address), sizeof(target.address)) == sizeof(packet),
		      "loopback send");
	}
	bool Read(int slot)
	{
		++attempts;
		if (slot > 1) return false;
		Packet packet{};
		const int n = recv(slot ? sparse.handle : main.handle, reinterpret_cast<char*>(&packet), sizeof(packet), 0);
		if (n == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK) return false;
		Check(n == sizeof(packet), "loopback receive");
		++consumed;
		if (slot)
		{
			Check(packet.sequence == expectedSparse, "late or unrelated sparse packet");
			++sparseCount;
			worst = (std::max)(worst, Now() - start);
		}
		if (packet.sequence % 4 == 0) ++filtered;
		return true;
	}
};

static Tick Cpu()
{
	FILETIME created, exited, kernel, user;
	Check(GetThreadTimes(GetCurrentThread(), &created, &exited, &kernel, &user) != 0, "thread clock");
	auto value = [](FILETIME t)
	{ return (static_cast<Tick>(t.dwHighDateTime) << 32) + t.dwLowDateTime; };
	return (value(kernel) + value(user)) * 100;
}

static void Trial(Policy policy, unsigned seed)
{
	Loopback io;
	Replay<Loopback> replay{ io };
	CRITICAL_SECTION lock;
	InitializeCriticalSection(&lock);
	constexpr int rounds = 256;
	std::vector<Tick> hold, search;
	hold.reserve(rounds * 10);
	search.reserve(rounds * 10);
	unsigned state = seed;
	int sent = 0;
	Tick receive = 0;
	const Tick cpu = Cpu(), begin = Now();
	for (int round = 0; round < rounds; ++round)
	{
		// Preload identical backlogs before starting the receive clock.
		state = 1664525u * state + 1013904223u;
		const int burst = 192 + static_cast<int>(state >> 25);
		for (int i = 0; i < burst; ++i) io.Send(io.main, ++sent);
		io.Send(io.sparse, ++sent);
		io.expectedSparse = sent;
		io.start = Now();
		bool more;
		int continuations = 0;
		do
		{
			EnterCriticalSection(&lock);
			const Tick acquired = Now();
			more = replay.Run(policy);
			const Tick searchStart = Now();
			LeaveCriticalSection(&lock);
			const Tick released = Now();
			hold.push_back(released - acquired);
			search.push_back(searchStart - acquired);
			Check(++continuations <= 128, "unexpected continuation count");
		} while (more);
		receive += Now() - io.start;
	}
	const Tick elapsed = Now() - begin, used = Cpu() - cpu;
	DeleteCriticalSection(&lock);
	Check(io.consumed <= sent && io.sparseCount <= rounds, "unexpected traffic");
	std::printf("%u,%s,%d,%d,%d,%d,%d,%d,%d,%lld,%lld,%lld,%lld", seed,
	            policy == Drain ? "drain" : policy == Fixed ? "fixed"
	                                                        : "rotate",
	            sent, io.attempts, io.consumed, io.filtered, sent - io.consumed, rounds - io.sparseCount, io.passes,
	            elapsed, receive, used, io.worst);
	for (auto* values : { &hold, &search })
	{
		std::sort(values->begin(), values->end());
		for (unsigned p : { 50u, 95u, 99u })
			std::printf(",%lld", (*values)[(values->size() * p - 1) / 100]);
	}
	std::puts("");
	std::fflush(stdout);
}

int main(int argc, char** argv)
{
	try
	{
		Tests();
		if (argc == 1) return 0;
		Check(argc == 2 && (std::string_view(argv[1]) == "baseline" || std::string_view(argv[1]) == "paired"), "expected baseline or paired");
		WSADATA data;
		Check(WSAStartup(MAKEWORD(2, 2), &data) == 0, "Winsock startup");
		std::puts("seed,policy,sent,attempts,consumed,filtered,missing,sparse_missing,passes,elapsed_ns,receive_ns,cpu_ns,worst_ns,hold50,hold95,hold99,search50,search95,search99");
		for (unsigned seed = 747; seed < 752; ++seed)
		{
			if (std::string_view(argv[1]) == "baseline") Trial(Drain, seed);
			else
				for (unsigned i = 0; i < 3; ++i) Trial(static_cast<Policy>((seed + i) % 3), seed);
		}
		WSACleanup();
		return 0;
	}
	catch (const std::exception& e)
	{
		std::fprintf(stderr, "%s\n", e.what());
		return 1;
	}
}
