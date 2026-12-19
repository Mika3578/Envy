//
// EDPartFilename.h
//
// Display-name hygiene for the ED2K filename tag of an imported .part.met.
// The tag is untrusted metadata: a leading U+FEFF is an encoding artifact that
// makes visually identical names differ, and path characters must follow the
// same rule SafeFilename applies to other imported names. Hash identity never
// depends on this value.
//
// Header-only and free of MFC types so EnvyTests can exercise it directly.
//

#pragma once

#include <cstddef>
#include <string>

// Returns the sanitized name. An empty result means the tag held nothing but
// artifacts and the caller must treat the name as missing.
inline std::wstring EDPartSanitizeFilename(const wchar_t* pszName, size_t nLength)
{
	if (pszName == NULL)
		return std::wstring();

	std::wstring sName(pszName, nLength);

	// Repeated leading BOMs occur when metadata passed through several tools.
	// Leading spaces are dropped in the same pass so they cannot hide a BOM,
	// and Windows would otherwise keep a name that starts with a blank.
	size_t nStart = 0;
	while (nStart < sName.size() &&
	       (sName[nStart] == L'\xFEFF' || sName[nStart] == L' '))
		++nStart;
	sName.erase(0, nStart);

	// Same replacements as SafeFilename( name, false ): %20 stands for a space,
	// and characters Windows rejects in a file name become underscores, which
	// also neutralizes separators, drive prefixes and traversal sequences.
	for (size_t nPos = 0; (nPos = sName.find(L"%20", nPos)) != std::wstring::npos;)
	{
		sName.replace(nPos, 3, 1, L' ');
		++nPos;
	}

	nStart = 0;
	while (nStart < sName.size() &&
	       (sName[nStart] == L'\xFEFF' || sName[nStart] == L' '))
		++nStart;
	sName.erase(0, nStart);

	for (size_t i = 0; i < sName.size(); ++i)
	{
		wchar_t& c = sName[i];
		// C0 controls include the embedded NUL that would truncate a path later.
		if (c < 0x20 || c == 0x7F || std::wstring(L"\\/:*?<>|\"").find(c) != std::wstring::npos)
			c = L'_';
	}

	// Windows drops trailing spaces and dots, so "name.txt." and "name.txt"
	// would otherwise address the same file under different display names.
	while (!sName.empty() && (sName.back() == L' ' || sName.back() == L'.'))
		sName.pop_back();

	return sName;
}
