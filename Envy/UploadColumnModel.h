//
// UploadColumnModel.h
//
// Portable Uploads column layout, persistence migration, typed comparison,
// and display tokens. No MFC dependency so EnvyTests and a host compiler
// can exercise the same rules the Uploads window uses.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
//

#pragma once

#include <cstddef>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

enum UploadColumnId
{
	UploadColTitle = 0,
	UploadColSize,
	UploadColTransfer,
	UploadColSpeed,
	UploadColProgress,
	UploadColRating,
	UploadColUser,
	UploadColClient,
	UploadColCountry,
	UploadColProtocol,
	UploadColState,
	UploadColAddress,
	UploadColPort,
	UploadColPosition,
	UploadColAverageSpeed,
	UploadColMaxSpeed,
	UploadColRequests,
	UploadColPriority,
	UploadColConnected,
	UploadColDuration,
	UploadColClientId,
	UploadColCrypt,
	UploadColSecureIdent,
	UploadColLastActivity,
	UploadColCount
};

inline constexpr int UploadLegacyColumnCount = 9;

inline constexpr int UploadProtocolEd2k = 3;

struct UploadColumnLayout
{
	std::vector<int> order;
	std::vector<int> width;
	bool migratedFromLegacy = false;
};

inline int UploadScaleWidth(int nWidth, unsigned nScaling)
{
	if (nWidth <= 0)
		return 0;
	if (nScaling < 110)
		return nWidth;
	return nWidth * static_cast<int>(nScaling) / 100;
}

inline int UploadDefaultWidth(int nColumn, bool bWideDesktop)
{
	switch (nColumn)
	{
	case UploadColTitle: return bWideDesktop ? 400 : 300;
	case UploadColSize: return 64;
	case UploadColTransfer: return 64;
	case UploadColSpeed: return 74;
	case UploadColProgress: return 100;
	case UploadColRating: return 0;
	case UploadColUser: return 134;
	case UploadColClient: return 108;
	case UploadColCountry: return 54;
	case UploadColProtocol: return 0;
	case UploadColState: return 0;
	case UploadColAddress: return 0;
	case UploadColPort: return 0;
	case UploadColPosition: return 0;
	case UploadColAverageSpeed: return 0;
	case UploadColMaxSpeed: return 0;
	case UploadColRequests: return 0;
	case UploadColPriority: return 0;
	case UploadColConnected: return 0;
	case UploadColDuration: return 0;
	case UploadColClientId: return 0;
	case UploadColCrypt: return 0;
	case UploadColSecureIdent: return 0;
	case UploadColLastActivity: return 0;
	default: return 0;
	}
}

inline int UploadPreferredWidth(int nColumn)
{
	switch (nColumn)
	{
	case UploadColTitle: return 300;
	case UploadColSize: return 64;
	case UploadColTransfer: return 64;
	case UploadColSpeed: return 74;
	case UploadColProgress: return 100;
	case UploadColRating: return 64;
	case UploadColUser: return 134;
	case UploadColClient: return 108;
	case UploadColCountry: return 54;
	case UploadColProtocol: return 72;
	case UploadColState: return 88;
	case UploadColAddress: return 110;
	case UploadColPort: return 52;
	case UploadColPosition: return 64;
	case UploadColAverageSpeed: return 80;
	case UploadColMaxSpeed: return 80;
	case UploadColRequests: return 68;
	case UploadColPriority: return 64;
	case UploadColConnected: return 84;
	case UploadColDuration: return 84;
	case UploadColClientId: return 78;
	case UploadColCrypt: return 84;
	case UploadColSecureIdent: return 84;
	case UploadColLastActivity: return 84;
	default: return 72;
	}
}

inline const char* UploadColumnCaption(int nColumn)
{
	switch (nColumn)
	{
	case UploadColTitle: return "Uploaded File";
	case UploadColSize: return "Size";
	case UploadColTransfer: return "Transfer";
	case UploadColSpeed: return "Speed";
	case UploadColProgress: return "Progress";
	case UploadColRating: return "Rating";
	case UploadColUser: return "Remote User";
	case UploadColClient: return "Client";
	case UploadColCountry: return "Country";
	case UploadColProtocol: return "Protocol";
	case UploadColState: return "State";
	case UploadColAddress: return "Address";
	case UploadColPort: return "Port";
	case UploadColPosition: return "Position";
	case UploadColAverageSpeed: return "Average Speed";
	case UploadColMaxSpeed: return "Max Speed";
	case UploadColRequests: return "Requests";
	case UploadColPriority: return "Priority";
	case UploadColConnected: return "Connected";
	case UploadColDuration: return "Duration";
	case UploadColClientId: return "Client ID";
	case UploadColCrypt: return "Obfuscation";
	case UploadColSecureIdent: return "SecureIdent";
	case UploadColLastActivity: return "Last Activity";
	default: return "";
	}
}

inline bool UploadColumnIsNumeric(int nColumn)
{
	switch (nColumn)
	{
	case UploadColSize:
	case UploadColTransfer:
	case UploadColSpeed:
	case UploadColRating:
	case UploadColPort:
	case UploadColPosition:
	case UploadColAverageSpeed:
	case UploadColMaxSpeed:
	case UploadColRequests:
	case UploadColPriority:
	case UploadColConnected:
	case UploadColDuration:
	case UploadColLastActivity:
		return true;
	default:
		return false;
	}
}

inline bool UploadColumnAppliesToProtocol(int nColumn, int nProtocol)
{
	if (nColumn == UploadColClientId || nColumn == UploadColCrypt || nColumn == UploadColSecureIdent)
		return nProtocol == UploadProtocolEd2k;
	return nColumn >= 0 && nColumn < UploadColCount;
}

inline bool UploadParseHex(const char* psz, int nDigits, unsigned& nOut)
{
	if (psz == nullptr)
		return false;
	nOut = 0;
	for (int i = 0; i < nDigits; ++i)
	{
		const char c = psz[i];
		unsigned nibble = 0;
		if (c >= '0' && c <= '9') nibble = static_cast<unsigned>(c - '0');
		else if (c >= 'a' && c <= 'f') nibble = static_cast<unsigned>(c - 'a' + 10);
		else if (c >= 'A' && c <= 'F') nibble = static_cast<unsigned>(c - 'A' + 10);
		else return false;
		nOut = (nOut << 4) | nibble;
	}
	return true;
}

inline void UploadAppendHex(std::string& sOut, unsigned nValue, int nDigits)
{
	char sz[16] = {};
	std::snprintf(sz, sizeof(sz), nDigits == 2 ? "%02x" : "%04x", nValue & (nDigits == 2 ? 0xffu : 0xffffu));
	sOut += sz;
}

inline bool UploadDecodeColumnState(
    const char* pszOrdering,
    const char* pszWidths,
    int nCurrentCount,
    const int* pDefaultWidths,
    UploadColumnLayout& out)
{
	out.order.assign(static_cast<size_t>(nCurrentCount), 0);
	out.width.assign(static_cast<size_t>(nCurrentCount), 0);
	out.migratedFromLegacy = false;
	for (int i = 0; i < nCurrentCount; ++i)
	{
		out.order[static_cast<size_t>(i)] = i;
		out.width[static_cast<size_t>(i)] = pDefaultWidths ? pDefaultWidths[i] : 0;
	}

	if (pszOrdering == nullptr || pszWidths == nullptr || nCurrentCount <= 0)
		return false;

	const char* pszOrder = pszOrdering;
	const char* pszWidth = pszWidths;
	if (std::strncmp(pszWidth, "0000", 4) == 0 && std::strncmp(pszOrder, "00", 2) == 0)
	{
		pszWidth += 4;
		pszOrder += 2;
	}

	size_t nWidthLen = 0;
	size_t nOrderLen = 0;
	constexpr size_t nMaxLayoutChars = 4096;
	while (nWidthLen <= nMaxLayoutChars && pszWidth[nWidthLen] != '\0')
		++nWidthLen;
	while (nOrderLen <= nMaxLayoutChars && pszOrder[nOrderLen] != '\0')
		++nOrderLen;
	if (nWidthLen > nMaxLayoutChars || nOrderLen > nMaxLayoutChars)
		return false;
	if (nWidthLen < 4 || nOrderLen < 2 || (nWidthLen % 4) != 0 || (nOrderLen % 2) != 0)
		return false;

	const int nSaved = static_cast<int>(nWidthLen / 4);
	if (static_cast<int>(nOrderLen / 2) != nSaved)
		return false;
	if (nSaved != nCurrentCount && nSaved != UploadLegacyColumnCount)
		return false;
	if (nSaved == UploadLegacyColumnCount && nCurrentCount < UploadLegacyColumnCount)
		return false;

	const int nApply = nSaved < nCurrentCount ? nSaved : nCurrentCount;
	for (int i = 0; i < nApply; ++i)
	{
		unsigned nWidth = 0;
		unsigned nOrder = 0;
		if (!UploadParseHex(pszWidth + i * 4, 4, nWidth) ||
		    !UploadParseHex(pszOrder + i * 2, 2, nOrder))
			return false;
		if (static_cast<int>(nOrder) >= nSaved)
			return false;
		out.width[static_cast<size_t>(i)] = static_cast<int>(nWidth);
		out.order[static_cast<size_t>(i)] = static_cast<int>(nOrder);
	}

	if (nSaved == UploadLegacyColumnCount && nCurrentCount > UploadLegacyColumnCount)
	{
		out.migratedFromLegacy = true;
		for (int i = UploadLegacyColumnCount; i < nCurrentCount; ++i)
		{
			out.order[static_cast<size_t>(i)] = i;
			out.width[static_cast<size_t>(i)] = pDefaultWidths ? pDefaultWidths[i] : 0;
		}
	}

	return true;
}

inline std::string UploadEncodeOrders(const int* pOrder, int nCount)
{
	std::string sOut;
	for (int i = 0; i < nCount; ++i)
		UploadAppendHex(sOut, static_cast<unsigned>(pOrder[i]), 2);
	return sOut;
}

inline std::string UploadEncodeWidths(const int* pWidth, int nCount)
{
	std::string sOut;
	for (int i = 0; i < nCount; ++i)
		UploadAppendHex(sOut, static_cast<unsigned>(pWidth[i] < 0 ? 0 : pWidth[i]), 4);
	return sOut;
}

inline void UploadFormatDuration(unsigned nSeconds, bool bKnown, bool bApplicable, char* pszOut, size_t nOut)
{
	if (pszOut == nullptr || nOut == 0)
		return;
	if (!bApplicable)
	{
		std::snprintf(pszOut, nOut, "n/a");
		return;
	}
	if (!bKnown)
	{
		std::snprintf(pszOut, nOut, "Unknown");
		return;
	}
	const unsigned nHours = nSeconds / 3600u;
	const unsigned nMinutes = (nSeconds % 3600u) / 60u;
	const unsigned nSecs = nSeconds % 60u;
	if (nHours > 0)
		std::snprintf(pszOut, nOut, "%uh %02um %02us", nHours, nMinutes, nSecs);
	else if (nMinutes > 0)
		std::snprintf(pszOut, nOut, "%um %02us", nMinutes, nSecs);
	else
		std::snprintf(pszOut, nOut, "%us", nSecs);
}

inline int UploadCompareNumber(
    unsigned long long nLeft,
    unsigned long long nRight,
    bool bLeftUnknown,
    bool bRightUnknown,
    bool bAscending)
{
	if (bLeftUnknown && bRightUnknown) return 0;
	if (bLeftUnknown) return 1;
	if (bRightUnknown) return -1;
	if (nLeft == nRight) return 0;
	const int nCmp = nLeft < nRight ? -1 : 1;
	return bAscending ? nCmp : -nCmp;
}

inline int UploadCompareText(const char* pszLeft, const char* pszRight, bool bAscending)
{
	const char* pszA = pszLeft ? pszLeft : "";
	const char* pszB = pszRight ? pszRight : "";
	int nCmp = 0;
	while (*pszA && *pszB)
	{
		unsigned char cA = static_cast<unsigned char>(*pszA);
		unsigned char cB = static_cast<unsigned char>(*pszB);
		if (cA >= 'A' && cA <= 'Z') cA = static_cast<unsigned char>(cA - 'A' + 'a');
		if (cB >= 'A' && cB <= 'Z') cB = static_cast<unsigned char>(cB - 'A' + 'a');
		if (cA != cB)
		{
			nCmp = cA < cB ? -1 : 1;
			break;
		}
		++pszA;
		++pszB;
	}
	if (nCmp == 0)
	{
		if (*pszA) nCmp = 1;
		else if (*pszB) nCmp = -1;
	}
	return bAscending ? nCmp : -nCmp;
}

inline const char* UploadProtocolName(int nProtocol)
{
	switch (nProtocol)
	{
	case 1: return "Gnutella";
	case 2: return "Gnutella2";
	case 3: return "ED2K";
	case 4: return "HTTP";
	case 5: return "FTP";
	case 6: return "DC";
	case 7: return "BitTorrent";
	case 8: return "Kad";
	default: return "Unknown";
	}
}

inline unsigned UploadElapsedSeconds(unsigned nNow, unsigned nThen, bool& bKnown)
{
	bKnown = nThen != 0;
	if (!bKnown)
		return 0;
	return (nNow - nThen) / 1000u;
}
