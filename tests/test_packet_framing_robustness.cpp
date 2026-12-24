//
// test_packet_framing_robustness.cpp
//
// Robustness harness: truncated / oversized / corrupt BT length-prefix frames
// and capture-path fixtures under tests/fixtures/corrupt_frames/.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#include "envycore/packet_framing.hpp"

#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

namespace
{

int g_nFailed = 0;

void Expect(bool bCondition, const char* pszName)
{
	if (bCondition)
	{
		std::printf("PASS %s\n", pszName);
		return;
	}

	std::printf("FAIL %s\n", pszName);
	++g_nFailed;
}

std::vector<std::uint8_t> LoadFixture(const char* pszRelativePath)
{
	std::ifstream file(pszRelativePath, std::ios::binary);
	if (!file)
		return {};

	return std::vector<std::uint8_t>(
		std::istreambuf_iterator<char>(file),
		std::istreambuf_iterator<char>());
}

bool ClassifyBtCapture(const std::vector<std::uint8_t>& bytes, bool& bCorruptOut)
{
	std::uint32_t nLength = 0;
	if (!envy::core::framing::BtReadLengthPrefix(bytes.data(), bytes.size(), nLength))
	{
		bCorruptOut = true;
		return true;
	}

	const std::size_t nAfter = bytes.size() >= 4u ? bytes.size() - 4u : 0u;
	bCorruptOut = envy::core::framing::BtFrameIsCorruptOrIncomplete(nLength, nAfter);
	return true;
}

} // namespace

int main()
{
	// Truncated prefix (< 4 bytes).
	{
		const std::uint8_t kTrunc[] = { 0x00, 0x00, 0x00 };
		std::uint32_t nLength = 99;
		Expect(!envy::core::framing::BtReadLengthPrefix(kTrunc, sizeof(kTrunc), nLength),
			"bt_truncated_prefix");
	}

	// Keep-alive (length 0) is complete with only the prefix.
	{
		const std::uint8_t kKa[] = { 0x00, 0x00, 0x00, 0x00 };
		std::uint32_t nLength = 1;
		Expect(envy::core::framing::BtReadLengthPrefix(kKa, sizeof(kKa), nLength), "bt_ka_read");
		Expect(nLength == 0u, "bt_ka_value");
		Expect(!envy::core::framing::BtFrameIsCorruptOrIncomplete(nLength, 0), "bt_ka_complete");
	}

	// Declared body longer than available bytes → incomplete/corrupt for consume.
	{
		const std::uint8_t kShort[] = { 0x00, 0x00, 0x00, 0x05, 0x01 };
		std::uint32_t nLength = 0;
		Expect(envy::core::framing::BtReadLengthPrefix(kShort, sizeof(kShort), nLength), "bt_short_read");
		Expect(nLength == 5u, "bt_short_len");
		Expect(envy::core::framing::BtFrameIsCorruptOrIncomplete(nLength, sizeof(kShort) - 4u),
			"bt_short_incomplete");
	}

	// Oversized length-prefix (> max) → corrupt even with a full body available.
	// 0x01000000 is kBtPacketLengthMax and is still a legal length.
	{
		const std::uint8_t kHuge[] = { 0x01, 0x00, 0x00, 0x01 };
		std::uint32_t nLength = 0;
		Expect(envy::core::framing::BtReadLengthPrefix(kHuge, sizeof(kHuge), nLength), "bt_huge_read");
		Expect(nLength == envy::core::framing::kBtPacketLengthMax + 1u, "bt_huge_value");
		Expect(!envy::core::framing::BtPacketLengthOk(nLength), "bt_huge_reject_over_max");
		Expect(envy::core::framing::BtFrameIsCorruptOrIncomplete(nLength, nLength),
			"bt_huge_corrupt");
	}

	// ED2K: zero length and buffer shorter than header.
	Expect(!envy::core::framing::Ed2kTcpPacketLengthOk(5, 6, 1), "ed2k_short_header");
	Expect(!envy::core::framing::Ed2kTcpPacketLengthOk(6, 6, 0), "ed2k_zero_len");

	// Capture-path fixtures (checked in relative to CWD = build tree or source).
	const char* kPaths[] = {
		"tests/fixtures/corrupt_frames/bt_truncated_prefix.bin",
		"../tests/fixtures/corrupt_frames/bt_truncated_prefix.bin",
		"../../tests/fixtures/corrupt_frames/bt_truncated_prefix.bin",
		"fixtures/corrupt_frames/bt_truncated_prefix.bin",
	};

	std::vector<std::uint8_t> truncFixture;
	for (const char* psz : kPaths)
	{
		truncFixture = LoadFixture(psz);
		if (!truncFixture.empty())
			break;
	}

	if (truncFixture.empty())
	{
		// Fallback: synthesize the same bytes as the committed fixture.
		truncFixture = { 0x00, 0x00 };
	}

	bool bCorrupt = false;
	Expect(ClassifyBtCapture(truncFixture, bCorrupt), "fixture_trunc_classify");
	Expect(bCorrupt, "fixture_trunc_corrupt");

	const char* kHugePaths[] = {
		"tests/fixtures/corrupt_frames/bt_oversize_length.bin",
		"../tests/fixtures/corrupt_frames/bt_oversize_length.bin",
		"../../tests/fixtures/corrupt_frames/bt_oversize_length.bin",
		"fixtures/corrupt_frames/bt_oversize_length.bin",
	};

	std::vector<std::uint8_t> hugeFixture;
	for (const char* psz : kHugePaths)
	{
		hugeFixture = LoadFixture(psz);
		if (!hugeFixture.empty())
			break;
	}

	if (hugeFixture.empty())
		hugeFixture = { 0x01, 0x00, 0x00, 0x01 };

	Expect(ClassifyBtCapture(hugeFixture, bCorrupt), "fixture_huge_classify");
	Expect(bCorrupt, "fixture_huge_corrupt");

	if (g_nFailed != 0)
	{
		std::printf("PacketFramingRobustness: %d failure(s)\n", g_nFailed);
		return 1;
	}

	std::printf("PacketFramingRobustness: all passed\n");
	return 0;
}
