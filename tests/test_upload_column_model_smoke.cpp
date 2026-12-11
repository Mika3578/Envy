//
// test_upload_column_model_smoke.cpp
//
// Smoke tests for Uploads column persistence migration, typed sort,
// duration formatting, and unknown / zero / not-applicable tokens.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
//

#include "test_framework.h"
#include "../Envy/UploadColumnModel.h"

#include <cstring>
#include <string>

namespace
{
	int Defaults(int nColumn)
	{
		return UploadDefaultWidth( nColumn, false );
	}

	bool TestLegacyMigration()
	{
		int defaults[UploadColCount] = {};
		for ( int i = 0; i < UploadColCount; ++i )
			defaults[i] = Defaults( i );

		const std::string ordering = "000102030405060708";
		const std::string widths = "012c00400040004a006400000086006c0036";
		UploadColumnLayout layout;
		if ( ! UploadDecodeColumnState( ordering.c_str(), widths.c_str(), UploadColCount, defaults, layout ) )
			return false;
		if ( ! layout.migratedFromLegacy )
			return false;
		if ( layout.width[UploadColTitle] != 0x012c || layout.width[UploadColRating] != 0 )
			return false;
		if ( layout.width[UploadColProtocol] != 0 || layout.width[UploadColCountry] != 0x0036 )
			return false;
		if ( layout.order[UploadColCountry] != 8 || layout.order[UploadColProtocol] != UploadColProtocol )
			return false;
		return layout.width.size() == static_cast<size_t>( UploadColCount );
	}

	bool TestCurrentRoundTrip()
	{
		int order[UploadColCount];
		int width[UploadColCount];
		for ( int i = 0; i < UploadColCount; ++i )
		{
			order[i] = i;
			width[i] = UploadDefaultWidth( i, true );
		}
		width[UploadColProtocol] = 72;
		order[UploadColSize] = 3;
		order[UploadColSpeed] = 1;

		const std::string ordering = UploadEncodeOrders( order, UploadColCount );
		const std::string widths = UploadEncodeWidths( width, UploadColCount );
		int defaults[UploadColCount] = {};
		UploadColumnLayout layout;
		if ( ! UploadDecodeColumnState( ordering.c_str(), widths.c_str(), UploadColCount, defaults, layout ) )
			return false;
		if ( layout.migratedFromLegacy )
			return false;
		return layout.width[UploadColProtocol] == 72 &&
			layout.order[UploadColSize] == 3 &&
			layout.width[UploadColTitle] == 400 &&
			layout.width[UploadColRating] == 0;
	}

	bool TestRejectsCorruptState()
	{
		int defaults[UploadColCount] = {};
		UploadColumnLayout layout;
		if ( UploadDecodeColumnState( "zz", "0000", UploadColCount, defaults, layout ) )
			return false;
		if ( UploadDecodeColumnState( "0001", "0040", UploadColCount, defaults, layout ) )
			return false;
		const std::string longWidths( 4100, '0' );
		const std::string longOrders( 2050, '0' );
		if ( UploadDecodeColumnState( longOrders.c_str(), longWidths.c_str(), UploadColCount, defaults, layout ) )
			return false;
		return layout.width[UploadColTitle] == 0 || layout.order[UploadColTitle] == 0;
	}

	bool TestNumericSort()
	{
		if ( UploadCompareNumber( 9, 10, false, false, true ) >= 0 )
			return false;
		if ( UploadCompareNumber( 9, 10, false, false, false ) <= 0 )
			return false;
		if ( UploadCompareNumber( 0, 5, false, false, true ) >= 0 )
			return false;
		if ( UploadCompareNumber( 0, 0, true, false, true ) <= 0 )
			return false;
		if ( UploadCompareNumber( 0, 0, false, true, false ) >= 0 )
			return false;
		return UploadCompareNumber( 1, 1, true, true, true ) == 0;
	}

	bool TestTextSort()
	{
		if ( UploadCompareText( "ED2K", "http", true ) >= 0 )
			return false;
		return UploadCompareText( "a", "b", false ) > 0;
	}

	bool TestDurationTokens()
	{
		char sz[32] = {};
		UploadFormatDuration( 0, true, true, sz, sizeof( sz ) );
		if ( std::strcmp( sz, "0s" ) != 0 )
			return false;
		UploadFormatDuration( 0, false, true, sz, sizeof( sz ) );
		if ( std::strcmp( sz, "Unknown" ) != 0 )
			return false;
		UploadFormatDuration( 0, true, false, sz, sizeof( sz ) );
		if ( std::strcmp( sz, "n/a" ) != 0 )
			return false;
		UploadFormatDuration( 65, true, true, sz, sizeof( sz ) );
		if ( std::strcmp( sz, "1m 05s" ) != 0 )
			return false;
		UploadFormatDuration( 3661, true, true, sz, sizeof( sz ) );
		return std::strcmp( sz, "1h 01m 01s" ) == 0;
	}

	bool TestScaleAndProfiles()
	{
		if ( UploadScaleWidth( 0, 150 ) != 0 )
			return false;
		if ( UploadScaleWidth( 100, 100 ) != 100 )
			return false;
		if ( UploadScaleWidth( 100, 150 ) != 150 )
			return false;
		if ( UploadColumnAppliesToProtocol( UploadColClientId, UploadProtocolEd2k ) != true )
			return false;
		if ( UploadColumnAppliesToProtocol( UploadColClientId, 7 ) != false )
			return false;
		if ( UploadColumnAppliesToProtocol( UploadColAddress, 7 ) != true )
			return false;
		if ( ! UploadColumnIsNumeric( UploadColSize ) || UploadColumnIsNumeric( UploadColTitle ) )
			return false;
		return std::strcmp( UploadProtocolName( 0 ), "Unknown" ) == 0 &&
			std::strcmp( UploadProtocolName( 3 ), "ED2K" ) == 0;
	}

	bool TestElapsedUnknown()
	{
		bool bKnown = true;
		if ( UploadElapsedSeconds( 5000, 0, bKnown ) != 0 || bKnown )
			return false;
		const unsigned nElapsed = UploadElapsedSeconds( 5000, 1000, bKnown );
		return bKnown && nElapsed == 4;
	}
}

void register_upload_column_model_smoke_tests(TestSuite& suite)
{
	suite.add_test( "UploadColumns_LegacyMigration", TestLegacyMigration );
	suite.add_test( "UploadColumns_CurrentRoundTrip", TestCurrentRoundTrip );
	suite.add_test( "UploadColumns_RejectsCorruptState", TestRejectsCorruptState );
	suite.add_test( "UploadColumns_NumericSort", TestNumericSort );
	suite.add_test( "UploadColumns_TextSort", TestTextSort );
	suite.add_test( "UploadColumns_DurationTokens", TestDurationTokens );
	suite.add_test( "UploadColumns_ScaleAndProfiles", TestScaleAndProfiles );
	suite.add_test( "UploadColumns_ElapsedUnknown", TestElapsedUnknown );
}

ENVY_REGISTER_TEST_MODULE(register_upload_column_model_smoke_tests);
