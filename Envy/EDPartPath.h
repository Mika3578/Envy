//
// EDPartPath.h
//
// Path confinement for the ED2K .part.met importer. PARTFILENAME and the
// default "<stem>.part" source name are untrusted relative to the selected
// import folder: reject absolute paths, drive/UNC forms, traversal, nested
// separators, and alternate-data-stream markers so the open stays under that
// folder. Lexical checks are header-only for EnvyTests; the importer also
// re-checks the resolved path after open when Win32 final-path APIs exist.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#pragma once

#include <cstddef>
#include <cstring>
#include <string>

// True when the name is an absolute Windows path (drive, UNC, or rooted).
inline bool EDPartIsAbsolutePath(const wchar_t* pszName, size_t nLength) noexcept
{
	if (pszName == NULL || nLength == 0)
		return false;

	if (nLength >= 2 &&
	    ((pszName[0] == L'\\' || pszName[0] == L'/') &&
	     (pszName[1] == L'\\' || pszName[1] == L'/')))
		return true;

	if (pszName[0] == L'\\' || pszName[0] == L'/')
		return true;

	if (nLength >= 2 &&
	    ((pszName[0] >= L'A' && pszName[0] <= L'Z') ||
	     (pszName[0] >= L'a' && pszName[0] <= L'z')) &&
	    pszName[1] == L':')
		return true;

	return false;
}

// True when the name's stem (before the first dot, trailing spaces and dots
// ignored) is a reserved DOS device name: CON, PRN, AUX, NUL, COM0-9, LPT0-9.
// Windows opens these even with an extension, e.g. "CON.part.met".
inline bool EDPartIsReservedDosName(const wchar_t* pszName, size_t nLength) noexcept
{
	if (pszName == NULL || nLength == 0)
		return false;

	size_t nStem = 0;
	while (nStem < nLength && pszName[nStem] != L'.')
		++nStem;
	while (nStem > 0 && (pszName[nStem - 1] == L' ' || pszName[nStem - 1] == L'.'))
		--nStem;

	auto equalsIgnoreCase = [&](const char* pszUpper) noexcept
	{
		const size_t nUpper = std::strlen(pszUpper);
		if (nUpper != nStem)
			return false;
		for (size_t i = 0; i < nStem; ++i)
		{
			wchar_t c = pszName[i];
			if (c >= L'a' && c <= L'z')
				c = static_cast<wchar_t>(c - L'a' + L'A');
			if (c != static_cast<wchar_t>(pszUpper[i]))
				return false;
		}
		return true;
	};

	if (equalsIgnoreCase("CON") || equalsIgnoreCase("PRN") ||
	    equalsIgnoreCase("AUX") || equalsIgnoreCase("NUL"))
		return true;

	if (nStem == 4 && (pszName[0] == L'C' || pszName[0] == L'c' ||
	                   pszName[0] == L'L' || pszName[0] == L'l'))
	{
		const wchar_t c0 = static_cast<wchar_t>(pszName[0] | 0x20);
		const wchar_t c1 = static_cast<wchar_t>(pszName[1] | 0x20);
		const wchar_t c2 = static_cast<wchar_t>(pszName[2] | 0x20);
		const bool bDevice = (c0 == L'c' && c1 == L'o' && c2 == L'm') ||
		                     (c0 == L'l' && c1 == L'p' && c2 == L't');
		if (bDevice && pszName[3] >= L'0' && pszName[3] <= L'9')
			return true;
	}

	return false;
}

// True when a single path segment is safe to join under the import folder.
// Rejects empty names, "." / "..", separators, ADS ":", and C0 controls.
inline bool EDPartIsSafeRelativePartName(const wchar_t* pszName, size_t nLength) noexcept
{
	if (pszName == NULL || nLength == 0)
		return false;

	if (EDPartIsAbsolutePath(pszName, nLength))
		return false;

	if (nLength == 1 && pszName[0] == L'.')
		return false;
	if (nLength == 2 && pszName[0] == L'.' && pszName[1] == L'.')
		return false;
	if (EDPartIsReservedDosName(pszName, nLength))
		return false;

	for (size_t i = 0; i < nLength; ++i)
	{
		const wchar_t c = pszName[i];
		if (c < 0x20 || c == 0x7F)
			return false;
		if (c == L'\\' || c == L'/' || c == L':' || c == L'*' || c == L'?' ||
		    c == L'"' || c == L'<' || c == L'>' || c == L'|')
			return false;
	}

	// "foo..bar" is a normal name; only a ".." path component is rejected above.
	// Still reject an embedded "\.." / "/.." style if separators slipped through.
	return true;
}

// Builds the .part source path under pszFolder. Empty part-name uses "<stem>.part".
// Returns an empty string when the relative name must be rejected.
inline std::wstring EDPartBuildSourcePath(const wchar_t* pszFolder, size_t nFolderLength,
                                          const wchar_t* pszStem, size_t nStemLength,
                                          const wchar_t* pszPartName, size_t nPartNameLength)
{
	if (pszFolder == NULL || nFolderLength == 0 || pszStem == NULL || nStemLength == 0)
		return std::wstring();

	if (!EDPartIsSafeRelativePartName(pszStem, nStemLength))
		return std::wstring();

	std::wstring sRelative;
	if (pszPartName == NULL || nPartNameLength == 0)
	{
		sRelative.assign(pszStem, nStemLength);
		sRelative.append(L".part");
	}
	else
	{
		if (!EDPartIsSafeRelativePartName(pszPartName, nPartNameLength))
			return std::wstring();
		sRelative.assign(pszPartName, nPartNameLength);
	}

	std::wstring sPath(pszFolder, nFolderLength);
	while (!sPath.empty() && (sPath.back() == L'\\' || sPath.back() == L'/'))
		sPath.pop_back();
	if (sPath.empty())
		return std::wstring();

	sPath.push_back(L'\\');
	sPath.append(sRelative);
	return sPath;
}

// Lexical prefix check: pszPath must be under pszFolder (case-insensitive).
// Callers should pass GetFullPathName-resolved strings when available.
inline bool EDPartPathIsUnderFolder(const wchar_t* pszFolder, size_t nFolderLength,
                                    const wchar_t* pszPath, size_t nPathLength) noexcept
{
	if (pszFolder == NULL || nFolderLength == 0 || pszPath == NULL || nPathLength == 0)
		return false;

	while (nFolderLength > 0 &&
	       (pszFolder[nFolderLength - 1] == L'\\' || pszFolder[nFolderLength - 1] == L'/'))
		--nFolderLength;

	if (nFolderLength == 0 || nPathLength <= nFolderLength)
		return false;

	for (size_t i = 0; i < nFolderLength; ++i)
	{
		wchar_t a = pszFolder[i];
		wchar_t b = pszPath[i];
		if (a >= L'A' && a <= L'Z')
			a = static_cast<wchar_t>(a - L'A' + L'a');
		if (b >= L'A' && b <= L'Z')
			b = static_cast<wchar_t>(b - L'A' + L'a');
		if (a == L'/')
			a = L'\\';
		if (b == L'/')
			b = L'\\';
		if (a != b)
			return false;
	}

	const wchar_t cSep = pszPath[nFolderLength];
	return cSep == L'\\' || cSep == L'/';
}
