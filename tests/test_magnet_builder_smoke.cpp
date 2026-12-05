//
// test_magnet_builder_smoke.cpp
//
// Regression tests for magnet exact-topic generation.
//
// These tests cover BuildMagnetQuery and the PrepareDoc positional mapping
// contract (SHA-1, Tiger, ED2K, MD5, BTH) without instantiating MFC
// CLibraryFile. Instantiating PrepareDoc itself remains MFC-bound.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
//

#include "test_framework.h"
#include "../Envy/MagnetBuilder.h"

#include <string>

static bool contains( const std::wstring& strHaystack, const wchar_t* pszNeedle )
{
	return strHaystack.find( pszNeedle ) != std::wstring::npos;
}

// A BitTorrent info-hash must never be built from the MD5 bytes: the btih
// topic is generated from the BTH and nothing else.
static bool test_magnet_btih_uses_bth_not_md5()
{
	const std::wstring strMagnet = BuildMagnetQuery(
		L"File%20Name.zip", L"1234",
		NULL, NULL, NULL,
		L"0123456789abcdef0123456789abcdef",	// MD5 (wrong bytes historically)
		L"fedcba9876543210fedcba9876543210fedcba98" );	// BTH

	if ( ! contains( strMagnet, L"xt=urn:btih:fedcba9876543210fedcba9876543210fedcba98" ) )
		return false;
	if ( contains( strMagnet, L"urn:btih:0123456789abcdef" ) )
		return false;

	return contains( strMagnet, L"xt=urn:md5:0123456789abcdef0123456789abcdef" );
}

// With both hashes present the two exact topics stay distinct and correct.
static bool test_magnet_md5_and_btih_distinct()
{
	const std::wstring strMagnet = BuildMagnetQuery(
		L"f", L"1", NULL, NULL, NULL,
		L"0123456789abcdef0123456789abcdef",
		L"fedcba9876543210fedcba9876543210fedcba98" );

	const size_t nMD5 = strMagnet.find( L"xt=urn:md5:0123456789abcdef0123456789abcdef" );
	const size_t nBTH = strMagnet.find( L"xt=urn:btih:fedcba9876543210fedcba9876543210fedcba98" );

	return nMD5 != std::wstring::npos && nBTH != std::wstring::npos && nMD5 < nBTH;
}

// No BTH means no btih topic at all: no empty or mislabeled exact topic.
static bool test_magnet_no_btih_without_bth()
{
	const std::wstring strMagnet = BuildMagnetQuery(
		L"f", L"1", NULL, NULL, NULL,
		L"0123456789abcdef0123456789abcdef", NULL );

	return ! contains( strMagnet, L"urn:btih" );
}

// A malformed BTH is never advertised as a btih topic; the two valid v1
// encodings (40 hex, 32 base32) are accepted in either letter case.
static bool test_magnet_rejects_malformed_bth()
{
	const wchar_t* aBad[] =
	{
		L"zz",											// too short, not a hash
		L"fedcba9876543210fedcba9876543210fedcba9",		// 39 hex
		L"fedcba9876543210fedcba9876543210fedcba980",	// 41 hex
		L"fedcba9876543210fedcba9876543210fedcba9g",	// 40 chars, non-hex
		L"MFRGGZDFMZTWQ2LKNNWG23TPOBYXE431",			// 32 chars, '1' is not base32
		L"fedcba98 6543210fedcba9876543210fedcba98",	// embedded space
	};

	for ( size_t i = 0 ; i < sizeof( aBad ) / sizeof( aBad[0] ) ; ++i )
	{
		const std::wstring strMagnet = BuildMagnetQuery( L"f", L"1", NULL, NULL, NULL, NULL, aBad[i] );
		if ( contains( strMagnet, L"urn:btih" ) )
			return false;
	}

	const std::wstring strBase32 = BuildMagnetQuery( L"f", L"1", NULL, NULL, NULL, NULL,
		L"MFRGGZDFMZTWQ2LKNNWG23TPOBYXE43U" );
	const std::wstring strUpperHex = BuildMagnetQuery( L"f", L"1", NULL, NULL, NULL, NULL,
		L"FEDCBA9876543210FEDCBA9876543210FEDCBA98" );

	return contains( strBase32, L"xt=urn:btih:MFRGGZDFMZTWQ2LKNNWG23TPOBYXE43U" ) &&
		contains( strUpperHex, L"xt=urn:btih:FEDCBA9876543210FEDCBA9876543210FEDCBA98" );
}

// A bitprint supersedes lone SHA-1 or Tiger topics; SHA-1 alone still emits.
static bool test_magnet_bitprint_priority()
{
	const std::wstring strBoth = BuildMagnetQuery(
		L"f", L"1",
		L"1111111111111111111111111111111111111111",
		L"2222222222222222222222222222222222222222222222222222222222222222",
		NULL, NULL, NULL );

	if ( ! contains( strBoth, L"xt=urn:bitprint:1111111111111111111111111111111111111111.2222222222222222222222222222222222222222222222222222222222222222" ) )
		return false;
	if ( contains( strBoth, L"urn:sha1:" ) || contains( strBoth, L"urn:tree:tiger" ) )
		return false;

	const std::wstring strSHA1Only = BuildMagnetQuery(
		L"f", L"1", L"1111111111111111111111111111111111111111", NULL, NULL, NULL, NULL );

	return contains( strSHA1Only, L"xt=urn:sha1:1111111111111111111111111111111111111111" );
}

// Empty input yields the bare magnet shell with the display name, and the
// ED2K/MD5/BTH topics keep their historical append order with XML-escaped
// separators plus the length suffix.
static bool test_magnet_shape_and_order()
{
	const std::wstring strEmpty = BuildMagnetQuery(
		L"n", L"", NULL, NULL, NULL, NULL, NULL );

	if ( strEmpty != L"magnet:?&amp;dn=n" ) return false;

	const std::wstring strFull = BuildMagnetQuery(
		L"n", L"9",
		NULL, NULL,
		L"edededededededededededededededed",
		L"0123456789abcdef0123456789abcdef",
		L"fedcba9876543210fedcba9876543210fedcba98" );

	if ( ! contains( strFull, L"xt=urn:ed2khash:edededededededededededededededed" ) )
		return false;
	if ( ! contains( strFull, L"&amp;xl=9" ) )
		return false;

	const size_t nED2K = strFull.find( L"urn:ed2khash:" );
	const size_t nMD5 = strFull.find( L"urn:md5:" );
	const size_t nBTH = strFull.find( L"urn:btih:" );
	const size_t nXL = strFull.find( L"&amp;xl=9" );
	const size_t nDN = strFull.find( L"&amp;dn=n" );

	return nED2K < nMD5 && nMD5 < nBTH && nBTH < nXL && nXL < nDN;
}


// Mirrors CLibraryFile::PrepareDoc hash-to-parameter mapping without MFC:
// MD5 and BTH occupy their own BuildMagnetQuery slots (never swapped).
static bool test_prepare_doc_mapping_bth_without_md5()
{
	const wchar_t* pszMD5 = NULL; // library file has BTH and no MD5
	const wchar_t* pszBTH = L"fedcba9876543210fedcba9876543210fedcba98";
	const std::wstring strMagnet = BuildMagnetQuery(
		L"LibFile.bin", L"42",
		NULL, NULL, NULL,
		pszMD5, pszBTH );

	if ( ! contains( strMagnet, L"xt=urn:btih:fedcba9876543210fedcba9876543210fedcba98" ) )
		return false;
	if ( contains( strMagnet, L"urn:md5:" ) )
		return false;
	return contains( strMagnet, L"&amp;dn=LibFile.bin" );
}

static bool test_prepare_doc_mapping_md5_and_bth()
{
	const wchar_t* pszMD5 = L"0123456789abcdef0123456789abcdef";
	const wchar_t* pszBTH = L"fedcba9876543210fedcba9876543210fedcba98";
	const std::wstring strMagnet = BuildMagnetQuery(
		L"LibFile.bin", L"42",
		NULL, NULL, NULL,
		pszMD5, pszBTH );

	const size_t nMD5 = strMagnet.find( L"xt=urn:md5:0123456789abcdef0123456789abcdef" );
	const size_t nBTH = strMagnet.find( L"xt=urn:btih:fedcba9876543210fedcba9876543210fedcba98" );
	return nMD5 != std::wstring::npos && nBTH != std::wstring::npos && nMD5 < nBTH;
}

void register_magnet_builder_smoke_tests( TestSuite& suite )
{
	suite.add_test( "magnet_btih_uses_bth_not_md5",
		test_magnet_btih_uses_bth_not_md5 );
	suite.add_test( "magnet_md5_and_btih_distinct",
		test_magnet_md5_and_btih_distinct );
	suite.add_test( "magnet_no_btih_without_bth",
		test_magnet_no_btih_without_bth );
	suite.add_test( "magnet_rejects_malformed_bth",
		test_magnet_rejects_malformed_bth );
	suite.add_test( "magnet_bitprint_priority",
		test_magnet_bitprint_priority );
	suite.add_test( "magnet_shape_and_order",
		test_magnet_shape_and_order );
	suite.add_test( "prepare_doc_mapping_bth_without_md5",
		test_prepare_doc_mapping_bth_without_md5 );
	suite.add_test( "prepare_doc_mapping_md5_and_bth",
		test_prepare_doc_mapping_md5_and_bth );
}

ENVY_REGISTER_TEST_MODULE(register_magnet_builder_smoke_tests);
