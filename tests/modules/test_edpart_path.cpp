//
// test_edpart_path.cpp
//
// Regression coverage for ED2K part-import source path confinement: reject
// absolute paths, traversal, separators, and ADS markers; keep bare names under
// the selected import folder.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#include "../test_framework.h"
#include "../../Envy/EDPartPath.h"

#include <string>

namespace
{

bool test_rejects_absolute_and_unc()
{
	return EDPartIsAbsolutePath(L"C:\\temp\\x.part", 14) &&
	       EDPartIsAbsolutePath(L"\\\\server\\share\\x.part", 20) &&
	       EDPartIsAbsolutePath(L"/rooted.part", 12) &&
	       !EDPartIsAbsolutePath(L"x.part", 6) &&
	       !EDPartIsSafeRelativePartName(L"C:\\evil.part", 12) &&
	       !EDPartIsSafeRelativePartName(L"\\\\server\\x", 10);
}

bool test_rejects_traversal_and_separators()
{
	return !EDPartIsSafeRelativePartName(L"..", 2) &&
	       !EDPartIsSafeRelativePartName(L".", 1) &&
	       !EDPartIsSafeRelativePartName(L"..\\x.part", 9) &&
	       !EDPartIsSafeRelativePartName(L"dir/x.part", 10) &&
	       !EDPartIsSafeRelativePartName(L"dir\\x.part", 10) &&
	       !EDPartIsSafeRelativePartName(L"x:stream", 8) &&
	       EDPartIsSafeRelativePartName(L"001.part", 8) &&
	       EDPartIsSafeRelativePartName(L"foo..bar.part", 13) &&
	       !EDPartIsSafeRelativePartName(L"CON.part.met", 12) &&
	       !EDPartIsSafeRelativePartName(L"nul", 3) &&
	       !EDPartIsSafeRelativePartName(L"aux.part", 8) &&
	       !EDPartIsSafeRelativePartName(L"Com1.part", 9) &&
	       !EDPartIsSafeRelativePartName(L"lpt9", 4) &&
	       !EDPartIsSafeRelativePartName(L"CON .part", 9) &&
	       EDPartIsSafeRelativePartName(L"CONSOLE.part", 12) &&
	       EDPartIsSafeRelativePartName(L"COM10.part", 10);
}

bool test_build_source_path_default_and_partfilename()
{
	const std::wstring sDefault = EDPartBuildSourcePath(
	    L"D:\\emule\\temp", 13, L"001", 3, NULL, 0);
	const std::wstring sNamed = EDPartBuildSourcePath(
	    L"D:\\emule\\temp", 13, L"001", 3, L"myfile.part", 11);
	const std::wstring sBad = EDPartBuildSourcePath(
	    L"D:\\emule\\temp", 13, L"001", 3, L"..\\..\\Windows\\x.part", 20);
	const std::wstring sAbs = EDPartBuildSourcePath(
	    L"D:\\emule\\temp", 13, L"001", 3, L"C:\\Windows\\x.part", 17);
	return sDefault == L"D:\\emule\\temp\\001.part" &&
	       sNamed == L"D:\\emule\\temp\\myfile.part" &&
	       sBad.empty() && sAbs.empty();
}

bool test_under_folder_prefix()
{
	const wchar_t* folder = L"D:\\emule\\temp";
	const size_t nFolder = 13;
	return EDPartPathIsUnderFolder(folder, nFolder, L"D:\\emule\\temp\\001.part", 22) &&
	       EDPartPathIsUnderFolder(folder, nFolder, L"d:\\EMULE\\temp\\a.part", 20) &&
	       !EDPartPathIsUnderFolder(folder, nFolder, L"D:\\emule\\temp", 13) &&
	       !EDPartPathIsUnderFolder(folder, nFolder, L"D:\\emule\\temp2\\a.part", 21) &&
	       !EDPartPathIsUnderFolder(folder, nFolder, L"D:\\other\\001.part", 17) &&
	       !EDPartPathIsUnderFolder(folder, nFolder, L"C:\\emule\\temp\\001.part", 22);
}

} // namespace

void register_edpart_path_tests(TestSuite& suite)
{
	suite.add_test("edpart_path_rejects_absolute", test_rejects_absolute_and_unc);
	suite.add_test("edpart_path_rejects_traversal", test_rejects_traversal_and_separators);
	suite.add_test("edpart_path_build_source", test_build_source_path_default_and_partfilename);
	suite.add_test("edpart_path_under_folder", test_under_folder_prefix);
}

ENVY_REGISTER_TEST_MODULE(register_edpart_path_tests);
