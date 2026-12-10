// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Ed2kCheckHashsetAnswer is the count / size / remaining-bytes decision that
// CDownloadTransferED2K::ApplyHashsetBlocks runs on every HASHSETANSWER and
// HASHSETANSWER2 before the digests reach CDownloadWithTiger::SetHashset.

#include "../test_framework.h"
#include "../../Envy/PacketLengthValidate.h"

namespace
{
const std::uint64_t kPart = ED2K_HASHSET_PART_BYTES;
const DWORD kDigest = ED2K_HASHSET_DIGEST_BYTES;

bool Is(Ed2kHashsetAnswer nExpected, std::uint64_t nFileSize, DWORD nBlocks, DWORD nRemaining)
{
	return Ed2kCheckHashsetAnswer(nFileSize, nBlocks, nRemaining) == nExpected;
}
} // namespace

// eMule and aMule answer a file under one part with a count of 0 and no
// digest (the root is the MD4 of the data). Rejecting it drops the source.
static bool test_ed2k_hashset_single_part_empty_answer()
{
	return Is(Ed2kHashsetAnswer::Ok, 5ull * 1024ull * 1024ull, 0, 0) &&
	       Is(Ed2kHashsetAnswer::Ok, 1, 0, 0) && Is(Ed2kHashsetAnswer::Ok, kPart - 1, 0, 0);
}

// A count of 1 carrying the root as the only digest is the other form seen
// for a file under one part.
static bool test_ed2k_hashset_single_part_one_digest()
{
	return Is(Ed2kHashsetAnswer::Ok, 5ull * 1024ull * 1024ull, 1, kDigest);
}

// The length check uses the count on the wire, so a single-part answer whose
// payload disagrees with its own count stays malformed.
static bool test_ed2k_hashset_single_part_length_mismatch()
{
	const std::uint64_t nSize = 5ull * 1024ull * 1024ull;
	return Is(Ed2kHashsetAnswer::LengthMismatch, nSize, 0, kDigest) &&
	       Is(Ed2kHashsetAnswer::LengthMismatch, nSize, 0, 1) &&
	       Is(Ed2kHashsetAnswer::LengthMismatch, nSize, 1, 0) &&
	       Is(Ed2kHashsetAnswer::LengthMismatch, nSize, 1, kDigest - 1) &&
	       Is(Ed2kHashsetAnswer::LengthMismatch, nSize, 1, kDigest + 1) &&
	       Is(Ed2kHashsetAnswer::CountMismatch, nSize, 2, 2 * kDigest);
}

// A file of exactly one part carries two digests: the part and the empty
// trailing part.
static bool test_ed2k_hashset_exactly_one_part()
{
	return Is(Ed2kHashsetAnswer::Ok, kPart, 2, 2 * kDigest) &&
	       Is(Ed2kHashsetAnswer::LengthMismatch, kPart, 2, kDigest) &&
	       Is(Ed2kHashsetAnswer::CountMismatch, kPart, 1, kDigest) &&
	       Is(Ed2kHashsetAnswer::CountMismatch, kPart, 0, 0) &&
	       Is(Ed2kHashsetAnswer::CountMismatch, kPart, 3, 3 * kDigest);
}

static bool test_ed2k_hashset_multi_part_exact_length()
{
	const std::uint64_t nThreeParts = 2 * kPart + 1;
	return Is(Ed2kHashsetAnswer::Ok, nThreeParts, 3, 3 * kDigest) &&
	       Is(Ed2kHashsetAnswer::Ok, kPart + 1, 2, 2 * kDigest) &&
	       Is(Ed2kHashsetAnswer::Ok, 2 * kPart, 3, 3 * kDigest) &&
	       Is(Ed2kHashsetAnswer::Ok, 3 * kPart - 1, 3, 3 * kDigest);
}

static bool test_ed2k_hashset_multi_part_truncated_or_padded()
{
	const std::uint64_t nThreeParts = 2 * kPart + 1;
	return Is(Ed2kHashsetAnswer::LengthMismatch, nThreeParts, 3, 3 * kDigest - 1) &&
	       Is(Ed2kHashsetAnswer::LengthMismatch, nThreeParts, 3, 2 * kDigest) &&
	       Is(Ed2kHashsetAnswer::LengthMismatch, nThreeParts, 3, 0) &&
	       Is(Ed2kHashsetAnswer::LengthMismatch, nThreeParts, 3, 3 * kDigest + 1);
}

// An empty answer must never pass for a file of one part or more: with no
// digest, SetHashset would install the root as the whole hashset.
static bool test_ed2k_hashset_multi_part_rejects_empty_answer()
{
	return Is(Ed2kHashsetAnswer::CountMismatch, kPart + 1, 0, 0) &&
	       Is(Ed2kHashsetAnswer::CountMismatch, 2 * kPart + 1, 0, 0) &&
	       Is(Ed2kHashsetAnswer::CountMismatch, kPart + 1, 1, kDigest) &&
	       Is(Ed2kHashsetAnswer::CountMismatch, 2 * kPart + 1, 2, 2 * kDigest) &&
	       Is(Ed2kHashsetAnswer::CountMismatch, 2 * kPart + 1, 4, 4 * kDigest);
}

static bool test_ed2k_hashset_empty_or_unknown_size()
{
	return Is(Ed2kHashsetAnswer::CountMismatch, 0, 0, 0) &&
	       Is(Ed2kHashsetAnswer::CountMismatch, 0, 1, kDigest) &&
	       Is(Ed2kHashsetAnswer::CountMismatch, ~0ull, 0, 0) &&
	       Is(Ed2kHashsetAnswer::CountMismatch, ~0ull, 1, kDigest) &&
	       Is(Ed2kHashsetAnswer::CountMismatch, ~0ull, 0xFFFF, 0xFFFFu * kDigest);
}

void register_ed2k_hashset_answer_tests(TestSuite& suite)
{
	suite.add_test("ED2K hashset answer: single-part file, count 0, no digest",
	               test_ed2k_hashset_single_part_empty_answer);
	suite.add_test("ED2K hashset answer: single-part file, count 1, one digest",
	               test_ed2k_hashset_single_part_one_digest);
	suite.add_test("ED2K hashset answer: single-part length mismatch rejected",
	               test_ed2k_hashset_single_part_length_mismatch);
	suite.add_test("ED2K hashset answer: file of exactly one part, count 2",
	               test_ed2k_hashset_exactly_one_part);
	suite.add_test("ED2K hashset answer: multi-part exact length accepted",
	               test_ed2k_hashset_multi_part_exact_length);
	suite.add_test("ED2K hashset answer: multi-part truncated or padded payload rejected",
	               test_ed2k_hashset_multi_part_truncated_or_padded);
	suite.add_test("ED2K hashset answer: multi-part empty answer rejected",
	               test_ed2k_hashset_multi_part_rejects_empty_answer);
	suite.add_test("ED2K hashset answer: empty or unknown file size rejected",
	               test_ed2k_hashset_empty_or_unknown_size);
}

ENVY_REGISTER_TEST_MODULE(register_ed2k_hashset_answer_tests);
