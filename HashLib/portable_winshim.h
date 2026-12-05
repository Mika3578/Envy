//
// portable_winshim.h
//
// Minimal Win32 type/API stand-ins for the HashLib portable CMake slice.
// Used only when HashLib is built without the Windows SDK (non-Windows hosts).
// This does not claim Linux GUI or product support for Envy.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#pragma once

#if defined(_WIN32)

#error "portable_winshim.h must not be included on Windows builds"

#else

#include <cassert>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <mutex>

#ifndef _ASSERT
#define _ASSERT(expr) assert(expr)
#endif

#ifndef FALSE
#define FALSE 0
#endif
#ifndef TRUE
#define TRUE 1
#endif

#ifndef WINAPI
#define WINAPI
#endif

#ifndef GPTR
#define GPTR 0x0040
#endif

#ifndef __in_bcount
#define __in_bcount(size)
#endif

#ifndef __forceinline
#define __forceinline inline __attribute__((always_inline))
#endif

#ifndef __stdcall
#define __stdcall
#endif

using BOOL = int;
using BYTE = std::uint8_t;
using DWORD = std::uint32_t;
using UINT = unsigned int;
using LONG = std::int32_t;
using ULONG = std::uint32_t;
using LPBYTE = BYTE*;
using LPCVOID = const void*;
using LPVOID = void*;
using HINSTANCE = void*;

#ifndef ZeroMemory
#define ZeroMemory(Destination, Length) std::memset((Destination), 0, (Length))
#endif

#ifndef CopyMemory
#define CopyMemory(Destination, Source, Length) std::memcpy((Destination), (Source), (Length))
#endif

inline void* GlobalAlloc(unsigned /*uFlags*/, std::size_t dwBytes)
{
	return std::calloc(1, dwBytes);
}

inline void GlobalFree(void* hMem)
{
	std::free(hMem);
}

// CRITICAL_SECTION is recursive on Windows; match that with recursive_mutex.
struct CRITICAL_SECTION
{
	std::recursive_mutex mutex;
};

inline void InitializeCriticalSection(CRITICAL_SECTION* pSection)
{
	(void)pSection;
}

inline void DeleteCriticalSection(CRITICAL_SECTION* pSection)
{
	(void)pSection;
}

inline void EnterCriticalSection(CRITICAL_SECTION* pSection)
{
	pSection->mutex.lock();
}

inline void LeaveCriticalSection(CRITICAL_SECTION* pSection)
{
	pSection->mutex.unlock();
}

#endif
