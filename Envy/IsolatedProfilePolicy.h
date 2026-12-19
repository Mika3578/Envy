//
// IsolatedProfilePolicy.h
//
// Pure helpers for the optional `/profile <dir>` throwaway-profile switch.
// Shared by CEnvyApp startup and EnvyTests. No MFC.
//
// When the switch is absent, callers must leave paths and the registry root
// untouched. When present, the absolute profile directory is created and a
// private HKCU key Software\Envy\Isolated\<id> is used instead of
// Software\Envy\Envy.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#pragma once

#include <cstddef>
#include <cwchar>
#include <optional>
#include <string_view>
#include <windows.h>

constexpr wchar_t ISOLATED_PROFILE_DEFAULT_REGISTRY_ROOT[] = L"Software\\Envy\\Envy";
constexpr wchar_t ISOLATED_PROFILE_REGISTRY_PREFIX[] = L"Software\\Envy\\Isolated\\";
constexpr wchar_t ISOLATED_PROFILE_MUTEX_PREFIX[] = L"Global\\Envy.Profile.";
constexpr size_t ISOLATED_PROFILE_PATH_MAX = 512u;
constexpr size_t ISOLATED_PROFILE_ID_MAX = 48u;
constexpr size_t ISOLATED_PROFILE_REGISTRY_MAX = 96u;
constexpr size_t ISOLATED_PROFILE_MUTEX_MAX = 96u;
constexpr size_t ISOLATED_PROFILE_ERROR_MAX = 192u;

// Plugin .rgs scripts hardcode HKCU\Software\Envy\Envy and HKCR. Never call
// DllRegisterServer / DllInstall / plugin .exe /RegServer while isolated.
inline bool IsolatedProfileSkipsPluginDllRegistration(bool bIsolatedProfileActive)
{
	return bIsolatedProfileActive;
}

inline size_t IsolatedProfileBoundedLength(const wchar_t* psz, size_t cchMax)
{
	if (!psz || cchMax == 0)
		return 0;
	size_t n = 0;
	while (n < cchMax && psz[n] != 0)
		++n;
	return n;
}

inline size_t IsolatedProfileRegistryPrefixCch()
{
	return sizeof(ISOLATED_PROFILE_REGISTRY_PREFIX) / sizeof(wchar_t) - 1;
}

// True when pszRoot is Software\Envy\Isolated\<id>, not the live Envy hive.
inline bool IsolatedProfileRegistryRootIsIsolated(const wchar_t* pszRoot)
{
	if (!pszRoot || pszRoot[0] == 0)
		return false;
	if (_wcsicmp(pszRoot, ISOLATED_PROFILE_DEFAULT_REGISTRY_ROOT) == 0)
		return false;
	const size_t nPrefix = IsolatedProfileRegistryPrefixCch();
	const size_t nLen = IsolatedProfileBoundedLength(pszRoot, ISOLATED_PROFILE_REGISTRY_MAX);
	if (nLen <= nPrefix)
		return false;
	if (_wcsnicmp(pszRoot, ISOLATED_PROFILE_REGISTRY_PREFIX, nPrefix) != 0)
		return false;
	return nLen > nPrefix;
}

// ENVY-005 / live-test guardrails: refuse /profile when COM plugin registration
// could still reach the live hive or HKCR (see docs/10_dev/isolated-profile.md).
inline bool IsolatedProfileMeetsLiveTestGuardrails(
    bool bIsolatedProfileActive,
    const wchar_t* pszRegistryRoot)
{
	if (!bIsolatedProfileActive)
		return true;
	if (!IsolatedProfileSkipsPluginDllRegistration(true))
		return false;
	return IsolatedProfileRegistryRootIsIsolated(pszRegistryRoot);
}

enum class IsolatedProfileStatus
{
	Inactive = 0,
	Ready,
	Error
};

struct IsolatedProfileDecision
{
	IsolatedProfileStatus status;
	wchar_t absolutePath[ISOLATED_PROFILE_PATH_MAX];
	wchar_t profileId[ISOLATED_PROFILE_ID_MAX];
	wchar_t registryRoot[ISOLATED_PROFILE_REGISTRY_MAX];
	wchar_t mutexName[ISOLATED_PROFILE_MUTEX_MAX];
	wchar_t errorMessage[ISOLATED_PROFILE_ERROR_MAX];
};

inline void IsolatedProfileClear(IsolatedProfileDecision* pDecision)
{
	if (!pDecision)
		return;
	ZeroMemory(pDecision, sizeof(*pDecision));
	pDecision->status = IsolatedProfileStatus::Inactive;
}

inline bool IsolatedProfileCopyTrunc(wchar_t* pszDest, size_t nCch, const wchar_t* pszSrc)
{
	if (!pszDest || nCch == 0)
		return false;
	pszDest[0] = 0;
	if (!pszSrc)
		return true;
	size_t n = 0;
	while (pszSrc[n] != 0 && n + 1 < nCch)
	{
		pszDest[n] = pszSrc[n];
		++n;
	}
	pszDest[n] = 0;
	return pszSrc[n] == 0;
}

inline bool IsolatedProfileSetError(IsolatedProfileDecision* pDecision, const wchar_t* pszMessage)
{
	if (!pDecision)
		return false;
	pDecision->status = IsolatedProfileStatus::Error;
	IsolatedProfileCopyTrunc(pDecision->errorMessage, ISOLATED_PROFILE_ERROR_MAX, pszMessage);
	return false;
}

// Strip surrounding quotes that shells sometimes leave on path arguments.
inline const wchar_t* IsolatedProfileTrimQuotes(const wchar_t* psz, wchar_t* pszScratch, size_t nScratch)
{
	if (!psz || !pszScratch || nScratch < 2)
		return psz;
	size_t nLen = IsolatedProfileBoundedLength(psz, ISOLATED_PROFILE_PATH_MAX);
	if (nLen == ISOLATED_PROFILE_PATH_MAX)
		return psz;
	if (nLen >= 2 &&
	    ((psz[0] == L'"' && psz[nLen - 1] == L'"') ||
	     (psz[0] == L'\'' && psz[nLen - 1] == L'\'')))
	{
		if (nLen - 1 >= nScratch)
			return psz;
		for (size_t i = 0; i + 2 <= nLen && i + 1 < nScratch; ++i)
			pszScratch[i] = psz[i + 1];
		pszScratch[nLen - 2] = 0;
		return pszScratch;
	}
	return psz;
}

// Quote a directory path for a Windows argv token (RegisterApplicationRestart, etc.).
// Doubles trailing backslashes so a drive root such as C:\ does not escape the closing quote.
inline bool IsolatedProfileQuotePathForCommandLine(
    const wchar_t* pszPath, wchar_t* pszQuoted, size_t nQuoted)
{
	if (!pszPath || !pszQuoted || nQuoted < 4)
		return false;

	size_t nIdx = 0;
	pszQuoted[nIdx++] = L'"';

	for (size_t i = 0; pszPath[i] != 0; ++i)
	{
		const wchar_t ch = pszPath[i];
		if (ch == L'"')
		{
			if (nIdx + 2 >= nQuoted)
				return false;
			pszQuoted[nIdx++] = L'\\';
			pszQuoted[nIdx++] = L'"';
		}
		else
		{
			if (nIdx + 2 >= nQuoted)
				return false;
			pszQuoted[nIdx++] = ch;
		}
	}

	size_t nTrailing = 0;
	for (size_t pos = nIdx; pos > 1 && pszQuoted[pos - 1] == L'\\'; --pos)
		++nTrailing;
	for (size_t i = 0; i < nTrailing; ++i)
	{
		if (nIdx + 2 >= nQuoted)
			return false;
		pszQuoted[nIdx++] = L'\\';
	}

	if (nIdx + 1 >= nQuoted)
		return false;
	pszQuoted[nIdx++] = L'"';
	pszQuoted[nIdx] = 0;
	return true;
}

// Return the argument even when it is empty or too long, so resolution can reject it.
inline std::optional<std::wstring_view> IsolatedProfilePathAfterEquals(std::wstring_view flag)
{
	constexpr std::wstring_view prefix = L"profile=";
	if (flag.size() < prefix.size() || _wcsnicmp(flag.data(), prefix.data(), prefix.size()) != 0)
		return std::nullopt;
	if (flag.size() == prefix.size())
		return std::wstring_view{};
	return flag.substr(prefix.size());
}

inline bool IsolatedProfileIsProfileFlag(const wchar_t* pszFlag)
{
	return pszFlag && _wcsicmp(pszFlag, L"profile") == 0;
}

// FNV-1a 32-bit over UTF-16 code units → 8 hex chars. Stable id for registry/mutex.
inline bool IsolatedProfileMakeId(const wchar_t* pszAbsolutePath, wchar_t* pszId, size_t nId)
{
	if (!pszAbsolutePath || pszAbsolutePath[0] == 0 || !pszId || nId < 9)
		return false;
	unsigned int nHash = 2166136261u;
	for (size_t i = 0; i < ISOLATED_PROFILE_PATH_MAX && pszAbsolutePath[i] != 0; ++i)
	{
		wchar_t ch = pszAbsolutePath[i];
		if (ch >= L'A' && ch <= L'Z')
			ch = static_cast<wchar_t>(ch - L'A' + L'a');
		if (ch == L'/')
			ch = L'\\';
		nHash ^= static_cast<unsigned int>(ch & 0xFFFFu);
		nHash *= 16777619u;
	}
	const int nWritten = swprintf_s(pszId, nId, L"%08X", nHash);
	return nWritten == 8;
}

inline bool IsolatedProfileBuildRegistryRoot(const wchar_t* pszId, wchar_t* pszRoot, size_t nRoot)
{
	if (!pszId || pszId[0] == 0 || !pszRoot || nRoot == 0)
		return false;
	const int nWritten = swprintf_s(pszRoot, nRoot, L"%s%s",
	                                ISOLATED_PROFILE_REGISTRY_PREFIX, pszId);
	return nWritten > 0;
}

inline bool IsolatedProfileBuildMutexName(const wchar_t* pszId, wchar_t* pszMutex, size_t nMutex)
{
	if (!pszId || pszId[0] == 0 || !pszMutex || nMutex == 0)
		return false;
	const int nWritten = swprintf_s(pszMutex, nMutex, L"%s%s",
	                                ISOLATED_PROFILE_MUTEX_PREFIX, pszId);
	return nWritten > 0;
}

// Canonical directory identity for hashing (expands short names / reparse points).
// Strips the \\?\ / \\?\UNC\ prefix so registry/mutex ids stay stable. Best-effort:
// returns false when the path cannot be opened (tests may leave fake paths).
inline bool IsolatedProfileCanonicalizeExistingDirectory(wchar_t* pszPath, size_t nPath)
{
	if (!pszPath || pszPath[0] == 0 || nPath == 0)
		return false;

	HANDLE hDir = CreateFileW(
	    pszPath,
	    FILE_READ_ATTRIBUTES,
	    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
	    NULL,
	    OPEN_EXISTING,
	    FILE_FLAG_BACKUP_SEMANTICS,
	    NULL);
	if (hDir == INVALID_HANDLE_VALUE)
		return false;

	wchar_t szFinal[ISOLATED_PROFILE_PATH_MAX];
	const DWORD nFinal = GetFinalPathNameByHandleW(
	    hDir, szFinal, ISOLATED_PROFILE_PATH_MAX, FILE_NAME_NORMALIZED);
	CloseHandle(hDir);
	if (nFinal == 0 || nFinal >= ISOLATED_PROFILE_PATH_MAX)
		return false;

	wchar_t szNormalized[ISOLATED_PROFILE_PATH_MAX];
	if (wcsncmp(szFinal, L"\\\\?\\UNC\\", 8) == 0)
	{
		szNormalized[0] = L'\\';
		szNormalized[1] = L'\\';
		if (!IsolatedProfileCopyTrunc(szNormalized + 2, ISOLATED_PROFILE_PATH_MAX - 2, szFinal + 8))
			return false;
	}
	else if (wcsncmp(szFinal, L"\\\\?\\", 4) == 0)
	{
		if (!IsolatedProfileCopyTrunc(szNormalized, ISOLATED_PROFILE_PATH_MAX, szFinal + 4))
			return false;
	}
	else if (!IsolatedProfileCopyTrunc(szNormalized, ISOLATED_PROFILE_PATH_MAX, szFinal))
	{
		return false;
	}

	size_t nLen = IsolatedProfileBoundedLength(szNormalized, ISOLATED_PROFILE_PATH_MAX);
	while (nLen > 3 && (szNormalized[nLen - 1] == L'\\' || szNormalized[nLen - 1] == L'/'))
	{
		szNormalized[nLen - 1] = 0;
		--nLen;
	}
	if (nLen == 0 || nLen >= nPath)
		return false;
	return IsolatedProfileCopyTrunc(pszPath, nPath, szNormalized);
}

// Create every missing path segment. Returns false when a segment cannot be created
// or already exists as a non-directory.
inline bool IsolatedProfileCreateDirectoryRecursive(const wchar_t* pszPath)
{
	if (!pszPath || pszPath[0] == 0)
		return false;

	wchar_t szWork[ISOLATED_PROFILE_PATH_MAX];
	if (!IsolatedProfileCopyTrunc(szWork, ISOLATED_PROFILE_PATH_MAX, pszPath))
		return false;

	size_t nLen = IsolatedProfileBoundedLength(szWork, ISOLATED_PROFILE_PATH_MAX);
	while (nLen > 0 && (szWork[nLen - 1] == L'\\' || szWork[nLen - 1] == L'/'))
	{
		szWork[nLen - 1] = 0;
		--nLen;
	}
	if (nLen == 0)
		return false;

	const DWORD nAttr = GetFileAttributesW(szWork);
	if (nAttr != INVALID_FILE_ATTRIBUTES)
		return (nAttr & FILE_ATTRIBUTE_DIRECTORY) != 0;

	// Skip past drive root ("C:\") or UNC root ("\\server\share\").
	size_t nStart = 0;
	if (nLen >= 3 && szWork[1] == L':' && (szWork[2] == L'\\' || szWork[2] == L'/'))
		nStart = 3;
	else if (nLen >= 2 && szWork[0] == L'\\' && szWork[1] == L'\\')
	{
		nStart = 2;
		while (nStart < nLen && szWork[nStart] != L'\\' && szWork[nStart] != L'/')
			++nStart;
		if (nStart < nLen)
			++nStart;
		while (nStart < nLen && szWork[nStart] != L'\\' && szWork[nStart] != L'/')
			++nStart;
		if (nStart < nLen)
			++nStart;
	}

	for (size_t i = nStart; i <= nLen; ++i)
	{
		if (i < nLen && szWork[i] != L'\\' && szWork[i] != L'/')
			continue;
		const wchar_t chSaved = szWork[i];
		szWork[i] = 0;
		if (szWork[0] != 0)
		{
			const DWORD nPartAttr = GetFileAttributesW(szWork);
			if (nPartAttr == INVALID_FILE_ATTRIBUTES)
			{
				if (!CreateDirectoryW(szWork, NULL))
				{
					const DWORD nErr = GetLastError();
					const DWORD nAfter = GetFileAttributesW(szWork);
					if (nErr != ERROR_ALREADY_EXISTS ||
					    nAfter == INVALID_FILE_ATTRIBUTES ||
					    (nAfter & FILE_ATTRIBUTE_DIRECTORY) == 0)
					{
						szWork[i] = chSaved;
						return false;
					}
				}
			}
			else if ((nPartAttr & FILE_ATTRIBUTE_DIRECTORY) == 0)
			{
				szWork[i] = chSaved;
				return false;
			}
		}
		szWork[i] = chSaved;
	}
	return true;
}

typedef bool (*IsolatedProfileCreateFn)(const wchar_t* pszPath);

// Resolve `/profile` into an absolute directory, private registry root, and mutex.
// pszProfileArg nullptr/empty with bSwitchPresent=false → Inactive (unchanged behaviour).
// pfnCreate may be overridden in tests; nullptr uses IsolatedProfileCreateDirectoryRecursive.
inline bool IsolatedProfileResolve(
    bool bSwitchPresent,
    const wchar_t* pszProfileArg,
    IsolatedProfileDecision* pDecision,
    IsolatedProfileCreateFn pfnCreate = nullptr)
{
	IsolatedProfileClear(pDecision);
	if (!pDecision)
		return false;

	if (!bSwitchPresent)
	{
		pDecision->status = IsolatedProfileStatus::Inactive;
		IsolatedProfileCopyTrunc(pDecision->registryRoot, ISOLATED_PROFILE_REGISTRY_MAX,
		                         ISOLATED_PROFILE_DEFAULT_REGISTRY_ROOT);
		return true;
	}

	if (!pszProfileArg || pszProfileArg[0] == 0)
		return IsolatedProfileSetError(pDecision, L"The /profile switch requires a directory path.");
	if (IsolatedProfileBoundedLength(pszProfileArg, ISOLATED_PROFILE_PATH_MAX) == ISOLATED_PROFILE_PATH_MAX)
		return IsolatedProfileSetError(pDecision, L"The /profile path is too long.");

	wchar_t szQuoted[ISOLATED_PROFILE_PATH_MAX];
	const wchar_t* pszTrimmed = IsolatedProfileTrimQuotes(pszProfileArg, szQuoted, ISOLATED_PROFILE_PATH_MAX);
	if (!pszTrimmed || pszTrimmed[0] == 0)
		return IsolatedProfileSetError(pDecision, L"The /profile switch requires a directory path.");

	wchar_t szAbsolute[ISOLATED_PROFILE_PATH_MAX];
	const DWORD nCopied = GetFullPathNameW(pszTrimmed, ISOLATED_PROFILE_PATH_MAX, szAbsolute, NULL);
	if (nCopied == 0 || nCopied >= ISOLATED_PROFILE_PATH_MAX)
		return IsolatedProfileSetError(pDecision, L"Could not resolve the /profile directory to a full path.");

	size_t nAbsLen = IsolatedProfileBoundedLength(szAbsolute, ISOLATED_PROFILE_PATH_MAX);
	while (nAbsLen > 3 && (szAbsolute[nAbsLen - 1] == L'\\' || szAbsolute[nAbsLen - 1] == L'/'))
	{
		szAbsolute[nAbsLen - 1] = 0;
		--nAbsLen;
	}

	IsolatedProfileCreateFn pfn = pfnCreate ? pfnCreate : IsolatedProfileCreateDirectoryRecursive;
	if (!pfn(szAbsolute))
		return IsolatedProfileSetError(pDecision, L"Could not create the /profile directory.");

	// Prefer filesystem identity (long name / final path) when the directory exists.
	// Tests that inject a fake create callback keep the GetFullPathNameW result.
	IsolatedProfileCanonicalizeExistingDirectory(szAbsolute, ISOLATED_PROFILE_PATH_MAX);

	if (!IsolatedProfileCopyTrunc(pDecision->absolutePath, ISOLATED_PROFILE_PATH_MAX, szAbsolute))
		return IsolatedProfileSetError(pDecision, L"The /profile path is too long.");
	if (!IsolatedProfileMakeId(szAbsolute, pDecision->profileId, ISOLATED_PROFILE_ID_MAX))
		return IsolatedProfileSetError(pDecision, L"Could not derive an isolated profile id.");
	if (!IsolatedProfileBuildRegistryRoot(pDecision->profileId, pDecision->registryRoot, ISOLATED_PROFILE_REGISTRY_MAX))
		return IsolatedProfileSetError(pDecision, L"Could not build the isolated registry root.");
	if (!IsolatedProfileBuildMutexName(pDecision->profileId, pDecision->mutexName, ISOLATED_PROFILE_MUTEX_MAX))
		return IsolatedProfileSetError(pDecision, L"Could not build the isolated instance mutex name.");

	pDecision->status = IsolatedProfileStatus::Ready;
	return true;
}
