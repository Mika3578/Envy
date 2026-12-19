// SPDX-License-Identifier: AGPL-3.0-or-later
//
// eMule/aMule AICH master hashes and recovery packet bounds.

#include "../test_framework.h"

#include <windows.h>
#include "../../Envy/Ed2kAichHash.h"

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace
{
std::string Hex(const Ed2kAichDigest& digest)
{
	static const char* kHex = "0123456789abcdef";
	std::string out(kEd2kAichHashBytes * 2, '0');
	for (std::uint32_t i = 0; i < kEd2kAichHashBytes; ++i)
	{
		out[i * 2] = kHex[(digest.bytes[i] >> 4) & 0x0f];
		out[i * 2 + 1] = kHex[digest.bytes[i] & 0x0f];
	}
	return out;
}

std::vector<std::uint8_t> Pattern(std::size_t nSize, std::uint8_t nMul)
{
	std::vector<std::uint8_t> data(nSize);
	for (std::size_t i = 0; i < nSize; ++i)
		data[i] = static_cast<std::uint8_t>((i * nMul) & 0xff);
	return data;
}

bool MasterIs(const std::vector<std::uint8_t>& data, const char* pszHex)
{
	Ed2kAichDigest digest;
	if (!Ed2kAichMasterHash(data.empty() ? nullptr : data.data(), data.size(), digest))
		return false;
	return Hex(digest) == pszHex;
}
}

static bool test_aich_master_matches_independent_sha1_tree()
{
	const std::vector<std::uint8_t> empty;
	const std::vector<std::uint8_t> one = { 'A' };
	const std::vector<std::uint8_t> hello = { 'h', 'e', 'l', 'l', 'o', ' ', 'a', 'i', 'c', 'h' };
	return MasterIs(empty, "da39a3ee5e6b4b0d3255bfef95601890afd80709") &&
	       MasterIs(one, "6dcd4ce23d88e2ee9568ba546c007c63d9131c1b") &&
	       MasterIs(hello, "8f573c2418ae238e52a82c1a14259c809e4f9aa0") &&
	       MasterIs(Pattern(kEd2kAichBlockSize, 1), "32c0921d0d8444986925d3e3a8a912ce56c29ce3") &&
	       MasterIs(Pattern(kEd2kAichBlockSize + 1, 1), "71cbb887d9ed972527bf0a067198ee9a518663ff") &&
	       MasterIs(Pattern(kEd2kAichBlockSize * 2, 3), "da30dd3099a328fc0437470d2438073ba2d8222b") &&
	       MasterIs(Pattern(kEd2kAichBlockSize * 2 + 100, 5), "33d0ff2369474ffd2104a036f7f4d284e777f15f");
}

static bool test_aich_leaf_rebuild_matches_master()
{
	const auto data = Pattern(kEd2kAichBlockSize * 2 + 100, 5);
	Ed2kAichDigest master;
	if (!Ed2kAichMasterHash(data.data(), data.size(), master))
		return false;

	Ed2kAichDigest leaves[3];
	Ed2kAichSha1(data.data(), kEd2kAichBlockSize, leaves[0]);
	Ed2kAichSha1(data.data() + kEd2kAichBlockSize, kEd2kAichBlockSize, leaves[1]);
	Ed2kAichSha1(data.data() + kEd2kAichBlockSize * 2, 100, leaves[2]);

	Ed2kAichDigest rebuilt;
	return Ed2kAichHashFromLeaves(leaves, 3, 0, data.size(), true, Ed2kAichBaseSize(data.size()), rebuilt, 0) &&
	       Ed2kAichDigestEqual(master, rebuilt);
}

static bool test_aich_small_file_has_no_recovery()
{
	const auto data = Pattern(kEd2kAichBlockSize, 1);
	std::vector<Ed2kAichRecoveryHash> recovery;
	return !Ed2kAichCreatePartRecovery(data.data(), data.size(), 0, recovery);
}

static bool test_aich_recovery_roundtrip_and_rejects_master_ident()
{
	const auto data = Pattern(kEd2kAichBlockSize * 2 + 100, 5);
	std::vector<Ed2kAichRecoveryHash> recovery;
	if (!Ed2kAichCreatePartRecovery(data.data(), data.size(), 0, recovery))
		return false;
	if (recovery.size() < 3)
		return false;
	for (const auto& item : recovery)
	{
		if (item.ident == 1)
			return false;
	}

	std::vector<std::uint8_t> encoded;
	if (!Ed2kAichEncodeRecovery(recovery, false, encoded))
		return false;
	std::vector<Ed2kAichRecoveryHash> parsed;
	if (!Ed2kAichParseRecovery(encoded.data(), encoded.size(), parsed))
		return false;
	if (parsed.size() != recovery.size())
		return false;
	for (std::size_t i = 0; i < recovery.size(); ++i)
	{
		if (parsed[i].ident != recovery[i].ident ||
		    !Ed2kAichDigestEqual(parsed[i].hash, recovery[i].hash))
			return false;
	}

	// Identifier 1 is the master hash and must never be accepted in recovery data.
	encoded[2] = 1;
	encoded[3] = 0;
	parsed.clear();
	return !Ed2kAichParseRecovery(encoded.data(), encoded.size(), parsed);
}

static bool test_aich_truncated_recovery_is_rejected()
{
	const std::uint8_t truncated[] = { 2, 0, 3, 0 };
	std::vector<Ed2kAichRecoveryHash> parsed;
	return !Ed2kAichParseRecovery(truncated, sizeof(truncated), parsed) &&
	       !Ed2kAichParseRecovery(nullptr, 0, parsed);
}

static bool test_aich_recovery_from_leaves_matches_file_bytes()
{
	const auto data = Pattern(kEd2kAichBlockSize * 2 + 100, 5);
	std::vector<Ed2kAichRecoveryHash> fromBytes;
	if (!Ed2kAichCreatePartRecovery(data.data(), data.size(), 0, fromBytes))
		return false;

	Ed2kAichDigest leaves[3];
	Ed2kAichSha1(data.data(), kEd2kAichBlockSize, leaves[0]);
	Ed2kAichSha1(data.data() + kEd2kAichBlockSize, kEd2kAichBlockSize, leaves[1]);
	Ed2kAichSha1(data.data() + kEd2kAichBlockSize * 2, 100, leaves[2]);

	std::vector<Ed2kAichRecoveryHash> fromLeaves;
	if (!Ed2kAichCreatePartRecoveryFromLeaves(leaves, 3, data.size(), 0, fromLeaves))
		return false;
	if (fromLeaves.size() != fromBytes.size())
		return false;
	for (std::size_t i = 0; i < fromBytes.size(); ++i)
	{
		if (fromLeaves[i].ident != fromBytes[i].ident ||
		    !Ed2kAichDigestEqual(fromLeaves[i].hash, fromBytes[i].hash))
			return false;
	}
	return kEd2kAichMaxOnDemandBytes == 64ull * 1024ull * 1024ull &&
	       !Ed2kAichCreatePartRecoveryFromLeaves(leaves, 2, data.size(), 0, fromLeaves);
}

void register_ed2k_aich_hash_tests(TestSuite& suite)
{
	suite.add_test("ed2k_aich_master_golden", test_aich_master_matches_independent_sha1_tree);
	suite.add_test("ed2k_aich_leaf_rebuild", test_aich_leaf_rebuild_matches_master);
	suite.add_test("ed2k_aich_small_file_no_recovery", test_aich_small_file_has_no_recovery);
	suite.add_test("ed2k_aich_recovery_roundtrip", test_aich_recovery_roundtrip_and_rejects_master_ident);
	suite.add_test("ed2k_aich_truncated_recovery", test_aich_truncated_recovery_is_rejected);
	suite.add_test("ed2k_aich_recovery_from_leaves", test_aich_recovery_from_leaves_matches_file_bytes);
}

ENVY_REGISTER_TEST_MODULE(register_ed2k_aich_hash_tests);
