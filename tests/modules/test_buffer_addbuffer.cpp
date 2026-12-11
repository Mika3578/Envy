//
// test_buffer_addbuffer.cpp
//
// Regression coverage for CBuffer::Add allocation failure and
// CBuffer::AddBuffer source preservation (#408).
//
// Compiles the production CBuffer methods extracted from Buffer.cpp.
// EnvyTests does not link MFC, so this module supplies the small set of
// symbols those methods reference. The class is renamed in this translation
// unit so its constructor does not collide with the query-hash CBuffer stub.
// Allocation failure is injected by replacing realloc for this translation unit.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#include "../test_framework.h"

#include <cstdlib>
#include <cstring>
#include <climits>

#ifndef _WIN32
// Local host compile only. EnvyTests itself is built with the Windows SDK.
typedef unsigned long DWORD;
typedef unsigned char BYTE;
typedef int BOOL;
typedef unsigned int UINT;
typedef const char* LPCSTR;
typedef const wchar_t* LPCWSTR;
typedef const void* LPCVOID;
typedef char* LPSTR;
#ifndef TRUE
#define TRUE 1
#define FALSE 0
#endif
#ifndef NULL
#define NULL 0
#endif
#define CP_ACP 0
#define CopyMemory(d, s, n) memcpy((d), (s), (n))
#define MoveMemory(d, s, n) memmove((d), (s), (n))
#define ZeroMemory(d, n) memset((d), 0, (n))
#ifndef INT_MAX
#define INT_MAX 2147483647
#endif
typedef long LONG;
#define __int64 long long
#ifndef MAXDWORD
#define MAXDWORD 0xFFFFFFFFul
#endif
int WideCharToMultiByte(UINT, DWORD, LPCWSTR, int nIn, LPSTR out, int nOut, const char*, BOOL*)
{
	if (nOut == 0 || out == NULL)
		return nIn > 0 ? nIn : 0;
	return 0;
}
int MultiByteToWideChar(UINT, DWORD, LPCSTR, int nIn, wchar_t*, int)
{
	return nIn > 0 ? nIn : 0;
}
#else
#include <windows.h>
#endif

class CString
{
public:
	CString() {}
	CString(const char*, int) {}
	void Empty() {}
	wchar_t* GetBuffer(int) { return m_buf; }
	void ReleaseBuffer(int = -1) {}
	void TrimRight(const wchar_t*) {}
	int GetLength() const { return 0; }
	wchar_t m_buf[1];
};

class CStringA
{
public:
	int GetLength() const { return 0; }
	operator const char*() const { return ""; }
};

class CStringW : public CString
{
public:
	operator LPCWSTR() const { return L""; }
};

inline CString UTF8Decode(LPCSTR, int) { return CString(); }

template<typename T>
inline T swapEndianess(T value)
{
	return value;
}

#ifndef ASSERT
#define ASSERT(expr) ((void)0)
#endif

#ifdef _DEBUG
#define DEBUG_NEW new
#endif

static int g_nReallocFailCountdown = -1;

static void* BufferTestRealloc(void* pBlock, size_t nSize)
{
	if (g_nReallocFailCountdown == 0)
	{
		g_nReallocFailCountdown = -1;
		return NULL;
	}
	if (g_nReallocFailCountdown > 0)
		--g_nReallocFailCountdown;
	return realloc(pBlock, nSize);
}

#define realloc BufferTestRealloc
#define CBuffer CBufferAddBufferUnderTest
#include "../../Envy/Buffer.h"
#include "buffer_addbuffer_methods.inc"
#undef realloc

static bool bytes_equal(const CBufferAddBufferUnderTest& buffer, const char* expected, DWORD length)
{
	if (buffer.GetCount() != length)
		return false;
	if (length == 0)
		return true;
	return buffer.GetData() != NULL && memcmp(buffer.GetData(), expected, length) == 0;
}

static bool test_addbuffer_success_consumes_source()
{
	CBufferAddBufferUnderTest dest;
	CBufferAddBufferUnderTest source;
	if (!dest.Add("AB", 2))
		return false;
	if (!source.Add("CDEF", 4))
		return false;

	const DWORD moved = dest.AddBuffer(&source);
	return moved == 4 && bytes_equal(dest, "ABCDEF", 6) && source.GetCount() == 0;
}

static bool test_addbuffer_partial_request_consumes_prefix()
{
	CBufferAddBufferUnderTest dest;
	CBufferAddBufferUnderTest source;
	if (!source.Add("CDEF", 4))
		return false;

	const DWORD moved = dest.AddBuffer(&source, 2);
	return moved == 2 && bytes_equal(dest, "CD", 2) && bytes_equal(source, "EF", 2);
}

static bool test_addbuffer_short_source_keeps_bytes()
{
	CBufferAddBufferUnderTest dest;
	CBufferAddBufferUnderTest source;
	if (!dest.Add("AB", 2))
		return false;
	if (!source.Add("CDEF", 4))
		return false;

	const DWORD moved = dest.AddBuffer(&source, 8);
	// A cleared source previously made this path return the post-Clear length.
	return moved == 0 && bytes_equal(dest, "AB", 2) && bytes_equal(source, "CDEF", 4);
}

// Fill the destination so the next append must grow the allocation.
static bool fill_to_capacity(CBufferAddBufferUnderTest& dest, char* expected, DWORD length)
{
	memset(expected, 'A', length);
	return dest.Add(expected, length) && dest.GetCount() == length;
}

static bool test_addbuffer_allocation_failure_keeps_source()
{
	CBufferAddBufferUnderTest dest;
	CBufferAddBufferUnderTest source;
	char expected[1024];
	if (!fill_to_capacity(dest, expected, 1024))
		return false;
	if (!source.Add("CDEF", 4))
		return false;

	g_nReallocFailCountdown = 0;
	const DWORD moved = dest.AddBuffer(&source, 4);
	g_nReallocFailCountdown = -1;

	return moved == 0 && bytes_equal(dest, expected, 1024) && bytes_equal(source, "CDEF", 4);
}

static bool test_add_reports_allocation_failure()
{
	CBufferAddBufferUnderTest dest;
	char expected[1024];
	if (!fill_to_capacity(dest, expected, 1024))
		return false;

	g_nReallocFailCountdown = 0;
	const bool added = dest.Add("ZZ", 2);
	g_nReallocFailCountdown = -1;

	return !added && bytes_equal(dest, expected, 1024);
}

static bool test_addbuffer_rejects_null_and_self()
{
	CBufferAddBufferUnderTest dest;
	if (!dest.Add("AB", 2))
		return false;
	// The one-argument overload reads pBuffer->m_nLength, so the null check uses the length form.
	return dest.AddBuffer(NULL, 1) == 0 && dest.AddBuffer(&dest, dest.GetCount()) == 0 && bytes_equal(dest, "AB", 2);
}

void register_buffer_addbuffer_tests(TestSuite& suite)
{
	suite.add_test("CBuffer AddBuffer: successful append consumes the source", test_addbuffer_success_consumes_source);
	suite.add_test("CBuffer AddBuffer: partial request consumes the prefix", test_addbuffer_partial_request_consumes_prefix);
	suite.add_test("CBuffer AddBuffer: short source stays intact and returns failure", test_addbuffer_short_source_keeps_bytes);
	suite.add_test("CBuffer AddBuffer: allocation failure keeps source bytes", test_addbuffer_allocation_failure_keeps_source);
	suite.add_test("CBuffer Add: allocation failure is reported and leaves bytes unchanged", test_add_reports_allocation_failure);
	suite.add_test("CBuffer AddBuffer: null and self requests leave the buffer unchanged", test_addbuffer_rejects_null_and_self);
}

ENVY_REGISTER_TEST_MODULE(register_buffer_addbuffer_tests);
