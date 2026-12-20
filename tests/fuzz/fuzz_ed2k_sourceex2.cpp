// SPDX-License-Identifier: AGPL-3.0-or-later
// libFuzzer target: ED2K source exchange v2/v3/v4 request and answer header parsers
// (Envy/Ed2kSourceEx2Wire.h). Input is untrusted peer data.

#include <cstdint>
#include <cstdlib>

#include "../../Envy/Ed2kSourceEx2Wire.h"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
	if (size > 0xFFFFu)
		return 0; // keep inputs in the range the caller can deliver; the parsers take a DWORD length

	const DWORD n = static_cast<DWORD>(size);

	BYTE hash[16] = {};
	BYTE version = 0;
	WORD options = 0;
	const Ed2kSourceEx2ParseStatus req =
		Ed2kSourceEx2ParseRequest(data, n, hash, &version, &options);
	if (req == Ed2kSourceEx2ParseOk && !Ed2kSourceEx2VersionSupported(version))
		std::abort();

	BYTE ansVersion = 0;
	BYTE ansHash[16] = {};
	WORD count = 0;
	DWORD remaining = 0;
	const Ed2kSourceEx2ParseStatus ans =
		Ed2kSourceEx2ParseAnswerHeader(data, n, &ansVersion, ansHash, &count, &remaining);
	if (ans == Ed2kSourceEx2ParseOk)
	{
		// An accepted answer must account for every byte: header plus count records, no trailing bytes.
		if (remaining > n || n - remaining != Ed2kSourceEx2AnswerHeaderMinBytes())
			std::abort();
		if (static_cast<DWORD>(count) * Ed2kSourceEx2AnswerRecordBytes(ansVersion) != remaining)
			std::abort();
	}

	return 0;
}
