//
// test_edpart_filename.cpp
//
// Regression coverage for ED2K partial-import display names: a leading BOM is
// dropped, path characters are neutralized, and ordinary Unicode names stay
// unchanged.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#include "../test_framework.h"
#include "../../Envy/EDPartFilename.h"

#include <string>

namespace
{

std::wstring Sanitize(const std::wstring& sName)
{
	return EDPartSanitizeFilename(sName.c_str(), sName.size());
}

bool test_leading_bom_is_stripped()
{
	const std::wstring sBom(1, L'\xFEFF');
	return Sanitize(sBom + L"movie.avi") == L"movie.avi" && Sanitize(sBom + sBom + L"movie.avi") == L"movie.avi" && Sanitize(sBom) == L"";
}

bool test_path_separator_is_neutralized()
{
	return Sanitize(L"..\\..\\evil.exe") == L".._.._evil.exe" && Sanitize(L"dir/name.txt") == L"dir_name.txt" && Sanitize(L"C:\\Windows\\x.dll") == L"C__Windows_x.dll" && Sanitize(L"a:b*c?d\"e<f>g|h") == L"a_b_c_d_e_f_g_h";
}

bool test_normal_name_is_unchanged()
{
	// Accents and non-Latin letters are legitimate and must survive intact.
	return Sanitize(L"normal name.mkv") == L"normal name.mkv" && Sanitize(L"caf\u00E9 r\u00E9sum\u00E9.flac") == L"caf\u00E9 r\u00E9sum\u00E9.flac" && Sanitize(L"\u65E5\u672C\u8A9E.txt") == L"\u65E5\u672C\u8A9E.txt" && Sanitize(L"100%20done.txt") == L"100 done.txt";
}

bool test_control_characters_and_trailing_dots()
{
	std::wstring sNul = L"ab";
	sNul.push_back(L'\0');
	sNul += L"cd";
	return Sanitize(sNul) == L"ab_cd" && Sanitize(L"tab\there\n") == L"tab_here_" && Sanitize(L"report.txt. . ") == L"report.txt" && Sanitize(L"  spaced.txt") == L"spaced.txt";
}

bool test_names_differing_only_by_bom_match()
{
	const std::wstring sPlain = L"same.iso";
	const std::wstring sMarked = std::wstring(1, L'\xFEFF') + sPlain;
	return Sanitize(sPlain) == Sanitize(sMarked) && Sanitize(sPlain) == sPlain;
}

bool test_bom_after_leading_space_is_stripped()
{
	return Sanitize(std::wstring(L" ") + L'\xFEFF' + L"hidden.bin") == L"hidden.bin";
}

} // namespace

void register_edpart_filename_tests(TestSuite& suite)
{
	suite.add_test("edpart_filename_leading_bom", test_leading_bom_is_stripped);
	suite.add_test("edpart_filename_path_separator", test_path_separator_is_neutralized);
	suite.add_test("edpart_filename_normal_name", test_normal_name_is_unchanged);
	suite.add_test("edpart_filename_controls_and_trailing", test_control_characters_and_trailing_dots);
	suite.add_test("edpart_filename_bom_equality", test_names_differing_only_by_bom_match);
	suite.add_test("edpart_filename_bom_after_space", test_bom_after_leading_space_is_stripped);
}

ENVY_REGISTER_TEST_MODULE(register_edpart_filename_tests);
