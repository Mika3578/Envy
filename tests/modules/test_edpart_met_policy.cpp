//
// test_edpart_met_policy.cpp
//
// Regression coverage for .part.met gap and hashset size policy used by the
// ED2K part importer: reject inverted/out-of-range gaps and inconsistent
// hashset part counts without weakening the 0xE0 / non-empty gap gates.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#include "../test_framework.h"
#include "../../Envy/EDPartMetPolicy.h"

namespace
{

bool test_gap_range_validation()
{
	constexpr std::uint64_t nSize = 1000;
	return EDPartGapRangeValid(nSize, 0, 100) &&
	       EDPartGapRangeValid(nSize, 900, 1000) &&
	       !EDPartGapRangeValid(nSize, 100, 100) &&
	       !EDPartGapRangeValid(nSize, 100, 50) &&
	       !EDPartGapRangeValid(nSize, 1000, 1001) &&
	       !EDPartGapRangeValid(nSize, 0, 1001) &&
	       !EDPartGapRangeValid(0, 0, 1) &&
	       !EDPartGapRangeValid(kEd2kHashsetSizeUnknown, 0, 1);
}

bool test_hashset_count_matches_size()
{
	constexpr std::uint64_t nSmall = 1024;
	constexpr std::uint64_t nExactOnePart = kEd2kHashsetPartSize;
	constexpr std::uint64_t nTwoParts = kEd2kHashsetPartSize + 1;
	return EDPartHashsetCountMatchesSize(nSmall, 0) &&
	       EDPartHashsetCountMatchesSize(nSmall, 1) &&
	       !EDPartHashsetCountMatchesSize(nExactOnePart, 0) &&
	       EDPartHashsetCountMatchesSize(nExactOnePart, 2) &&
	       EDPartHashsetCountMatchesSize(nTwoParts, 2) &&
	       !EDPartHashsetCountMatchesSize(nTwoParts, 1) &&
	       !EDPartHashsetCountMatchesSize(nTwoParts, 3) &&
	       EDPartHashsetCountMatchesSize(2 * kEd2kHashsetPartSize, 3) &&
	       !EDPartHashsetCountMatchesSize(2 * kEd2kHashsetPartSize, 2) &&
	       !EDPartHashsetCountMatchesSize(0, 0);
}

bool test_hashset_byte_length_bounds()
{
	std::uint32_t nBytes = 123;
	return EDPartHashsetByteLengthOk(0, &nBytes) && nBytes == 0 &&
	       EDPartHashsetByteLengthOk(1, &nBytes) && nBytes == 16 &&
	       EDPartHashsetByteLengthOk(3, &nBytes) && nBytes == 48 &&
	       !EDPartHashsetByteLengthOk(0xffffffffu, &nBytes) &&
	       !EDPartHashsetByteLengthOk(1, nullptr);
}

} // namespace

void register_edpart_met_policy_tests(TestSuite& suite)
{
	suite.add_test("edpart_met_gap_range", test_gap_range_validation);
	suite.add_test("edpart_met_hashset_count", test_hashset_count_matches_size);
	suite.add_test("edpart_met_hashset_bytes", test_hashset_byte_length_bounds);
}

ENVY_REGISTER_TEST_MODULE(register_edpart_met_policy_tests);
