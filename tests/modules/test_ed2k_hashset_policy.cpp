//
// test_ed2k_hashset_policy.cpp
//
// Checks the ED2K part-hashset gate used before block requests and before
// block data is accepted.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#include "../test_framework.h"
#include "../../Envy/Ed2kHashsetPolicy.h"

static bool test_single_part_file_needs_no_hashset()
{
	return !Ed2kSizeNeedsPartHashset(0) &&
	       !Ed2kSizeNeedsPartHashset(1) &&
	       !Ed2kSizeNeedsPartHashset(kEd2kHashsetPartSize - 1) &&
	       Ed2kMayTransferBlocks(kEd2kHashsetPartSize - 1, false);
}

static bool test_exact_part_size_needs_hashset()
{
	// The root covers the part and an empty trailing part, so it is not the
	// hash of the data and cannot verify it alone.
	return Ed2kSizeNeedsPartHashset(kEd2kHashsetPartSize) &&
	       !Ed2kMayTransferBlocks(kEd2kHashsetPartSize, false) &&
	       Ed2kMayTransferBlocks(kEd2kHashsetPartSize, true);
}

static bool test_multi_part_file_waits_for_hashset()
{
	const std::uint64_t nTwoParts = kEd2kHashsetPartSize + 1;
	const std::uint64_t nLarge = 5ull * 1024ull * 1024ull * 1024ull;
	return !Ed2kMayTransferBlocks(nTwoParts, false) &&
	       Ed2kMayTransferBlocks(nTwoParts, true) &&
	       !Ed2kMayTransferBlocks(nLarge, false) &&
	       Ed2kMayTransferBlocks(nLarge, true);
}

static bool test_unknown_size_is_not_gated()
{
	return !Ed2kSizeNeedsPartHashset(kEd2kHashsetSizeUnknown) &&
	       Ed2kMayTransferBlocks(kEd2kHashsetSizeUnknown, false);
}

static bool test_constants_match_hashlib_and_stdafx()
{
	return kEd2kHashsetPartSize == 9728000ull &&
	       kEd2kHashsetSizeUnknown == 0xFFFFFFFFFFFFFFFFull;
}

void register_ed2k_hashset_policy_tests(TestSuite& suite)
{
	suite.add_test("ed2k_hashset_single_part_not_gated", test_single_part_file_needs_no_hashset);
	suite.add_test("ed2k_hashset_exact_part_size_gated", test_exact_part_size_needs_hashset);
	suite.add_test("ed2k_hashset_multi_part_waits", test_multi_part_file_waits_for_hashset);
	suite.add_test("ed2k_hashset_unknown_size_not_gated", test_unknown_size_is_not_gated);
	suite.add_test("ed2k_hashset_constants", test_constants_match_hashlib_and_stdafx);
}

ENVY_REGISTER_TEST_MODULE(register_ed2k_hashset_policy_tests);
