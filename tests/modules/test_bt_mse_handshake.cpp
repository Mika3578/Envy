//
// test_bt_mse_handshake.cpp
//
// Fixed byte vectors through the production MSE handshake state machine
// (CBTCrypto::ProcessHandshake in Envy/BTCrypto.inl), as initiator and as
// responder. The DH arithmetic (CBigInt768), key derivation and state machine
// are the production bodies. Their MFC-bound collaborators are stand-ins:
// CBuffer, theApp logging, the random source (scripted, which is what makes
// the wire bytes fixed) and the CRC4 primitive, whose production body is
// compiled in an MFC translation unit.
//
// Every array is derived by tests/bt_mse_reference_vectors.py from the MSE
// 1.0 specification text alone ("The entire handshake is in big-endian").
// Peer A is the initiator, peer B the responder; the same exchange is run
// once with the engine as A and once with the engine as B.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#include "../test_framework.h"

#include <cstring>
#include <vector>
#include <windows.h>

#include "../../HashLib/HashLib.h"
#include "../../Envy/PacketLengthValidate.h"

// The stand-ins reuse production type names (CBuffer, theApp). A named
// namespace keeps them, and the engine compiled against them, distinct from
// same-named stand-ins in other EnvyTests modules linked into the same binary.
namespace BtMseHandshakeTest
{

// Envy's StdAfx.h integer alias, used by the CBigInt768 arithmetic.
typedef unsigned long long QWORD;

namespace Hashes
{
struct BtHash
{
	static constexpr size_t byteCount = 20;
	BYTE m_bytes[byteCount];
	const BYTE& operator[](size_t nIndex) const { return m_bytes[nIndex]; }
};
} // namespace Hashes

// Same consumption contract as Envy/Buffer.cpp: Read() copies and removes.
// Unlike production, a short Read() zero-fills the destination, so an engine
// path that ignores the result still runs on defined bytes under test.
class CBuffer
{
public:
	BYTE* m_pBuffer;
	DWORD m_nLength = 0;

	CBuffer()
	    : m_pBuffer(m_abStorage)
	{
	}

	CBuffer(const CBuffer&) = delete;
	CBuffer& operator=(const CBuffer&) = delete;

	// Capacity covers PadB (512) plus the step-4 flight and spare; excess
	// input is dropped, which the byte comparisons then report.
	void Add(const void* pData, size_t nLength)
	{
		if (nLength > sizeof(m_abStorage) - m_nLength)
			return;
		memcpy(m_abStorage + m_nLength, pData, nLength);
		m_nLength += static_cast<DWORD>(nLength);
	}

	void Remove(size_t nLength)
	{
		if (nLength >= m_nLength)
		{
			m_nLength = 0;
			return;
		}
		m_nLength -= static_cast<DWORD>(nLength);
		memmove(m_abStorage, m_abStorage + nLength, m_nLength);
	}

	BOOL Read(void* pData, size_t nLength)
	{
		if (nLength > m_nLength)
		{
			memset(pData, 0, nLength);
			return FALSE;
		}
		memcpy(pData, m_abStorage, nLength);
		Remove(nLength);
		return TRUE;
	}

	void Clear() { m_nLength = 0; }

private:
	BYTE m_abStorage[2048] = {};
};

enum
{
	MSG_ERROR,
	MSG_WARNING,
	MSG_DEBUG
};

struct CTestApp
{
	template<typename... Args>
	void Message(Args&&...)
	{
	}
} theApp;

// Bytes handed out, in order, by the scripted random source. Running dry
// fails the request, so a test cannot pass on unscripted randomness.
std::vector<BYTE> g_oRandomScript;

BOOL GenerateCryptographicBytes(BYTE* pBuffer, size_t nLength)
{
	if (nLength > g_oRandomScript.size())
		return FALSE;
	memcpy(pBuffer, g_oRandomScript.data(), nLength);
	g_oRandomScript.erase(g_oRandomScript.begin(), g_oRandomScript.begin() + static_cast<std::ptrdiff_t>(nLength));
	return TRUE;
}

// Declares CRC4 (RC4.h), CBigInt768 and CBTCrypto inside this namespace.
#include "../../Envy/BTCrypto.h"

CRC4::CRC4()
    : m_bInitialized(false)
    , m_i(0)
    , m_j(0)
{
	memset(m_S, 0, sizeof(m_S));
}

CRC4::~CRC4() = default;

// Same guards as Envy/RC4.cpp: an unkeyed cipher leaves data untouched.
void CRC4::Init(const BYTE* pKey, size_t nKeyLen)
{
	if (!pKey || nKeyLen == 0 || nKeyLen > 256)
	{
		m_bInitialized = false;
		return;
	}

	for (int i = 0; i < 256; i++)
		m_S[i] = static_cast<BYTE>(i);
	int j = 0;
	for (int i = 0; i < 256; i++)
	{
		j = (j + m_S[i] + pKey[i % nKeyLen]) & 0xFF;
		Swap(m_S[i], m_S[j]);
	}
	m_i = m_j = 0;
	m_bInitialized = true;
}

void CRC4::Process(BYTE* pData, size_t nDataLen)
{
	if (!m_bInitialized || !pData || nDataLen == 0)
		return;

	for (size_t n = 0; n < nDataLen; n++)
	{
		m_i = (m_i + 1) & 0xFF;
		m_j = (m_j + m_S[m_i]) & 0xFF;
		Swap(m_S[m_i], m_S[m_j]);
		pData[n] ^= m_S[(m_S[m_i] + m_S[m_j]) & 0xFF];
	}
}

void CRC4::Swap(BYTE& a, BYTE& b)
{
	const BYTE temp = a;
	a = b;
	b = temp;
}

#include "../../Envy/BTCrypto.inl"

// Output of tests/bt_mse_reference_vectors.py, pasted unchanged.
// clang-format off
const BYTE VEC_SKEY[20] = {
	0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C,
	0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x14,
};

const BYTE VEC_XA[20] = {
	0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xAB, 0xAC,
	0xAD, 0xAE, 0xAF, 0xB0, 0xB1, 0xB2, 0xB3, 0xB4,
};

const BYTE VEC_XB[20] = {
	0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5A, 0x5B, 0x5C,
	0x5D, 0x5E, 0x5F, 0x60, 0x61, 0x62, 0x63, 0x64,
};

const BYTE VEC_YA[96] = {
	0x6F, 0x72, 0xC1, 0x0F, 0x7C, 0x5C, 0xB0, 0x43, 0xA9, 0xF3, 0x6F, 0xA7,
	0x08, 0x9D, 0x06, 0xB8, 0xE6, 0xDF, 0xAC, 0x4E, 0x4A, 0x1A, 0xA6, 0xB0,
	0x13, 0x2D, 0x7A, 0xB0, 0x64, 0xB3, 0x3C, 0x59, 0x50, 0x79, 0xF9, 0x7E,
	0x08, 0x3B, 0x5D, 0x2D, 0xD5, 0x69, 0x08, 0xC6, 0x35, 0xC0, 0x6C, 0xFD,
	0x18, 0xDA, 0x02, 0x0E, 0xAF, 0x0D, 0xA2, 0x8B, 0xB2, 0x7F, 0x7A, 0x2F,
	0xEB, 0x2C, 0xDD, 0x93, 0x26, 0x0C, 0x13, 0x9A, 0x59, 0xBF, 0x00, 0xAA,
	0x7F, 0xFF, 0xB7, 0x54, 0xD3, 0xFF, 0xD6, 0x3F, 0x2C, 0x4E, 0x91, 0x1B,
	0x84, 0xB8, 0xDC, 0x08, 0x0E, 0x0E, 0x19, 0x8F, 0x2C, 0xB9, 0xF5, 0x10,
};

const BYTE VEC_YB[96] = {
	0xA2, 0xE9, 0xF6, 0xC5, 0xF6, 0x44, 0x3C, 0x68, 0xAC, 0x44, 0xF4, 0x2E,
	0x91, 0x1A, 0xAA, 0x66, 0x32, 0xEE, 0x3D, 0xE4, 0x66, 0x54, 0x37, 0x54,
	0x03, 0x2C, 0x58, 0x25, 0x3F, 0xE4, 0x47, 0x09, 0xBB, 0x9A, 0x9F, 0x93,
	0xDA, 0x66, 0xD3, 0x10, 0xC7, 0x96, 0x0B, 0xE5, 0x6F, 0xD3, 0x52, 0x93,
	0xCE, 0x58, 0x70, 0x56, 0x16, 0xD3, 0x98, 0x07, 0x54, 0x64, 0x3B, 0x43,
	0x4E, 0xD5, 0x12, 0xEE, 0x04, 0x67, 0x71, 0x67, 0xC3, 0x11, 0x2D, 0x1E,
	0x68, 0xF2, 0xDF, 0x0B, 0xC1, 0x8F, 0x39, 0x57, 0x73, 0x45, 0x36, 0xB9,
	0xF0, 0xD4, 0x5A, 0x8B, 0xA1, 0x46, 0xB5, 0x5B, 0xDA, 0x87, 0xE1, 0x25,
};

const BYTE VEC_A_FLIGHT_PROVIDE_BOTH[56] = {
	0xFA, 0xAC, 0x10, 0xD0, 0xC1, 0x08, 0x58, 0x4A, 0xD0, 0x72, 0x79, 0x60,
	0x99, 0x09, 0xF2, 0xDC, 0xFA, 0x66, 0xEF, 0x17, 0x1C, 0x96, 0x59, 0xF2,
	0xF6, 0x13, 0x0F, 0xC9, 0xAB, 0x20, 0x14, 0x90, 0x45, 0x25, 0xF1, 0x83,
	0x3D, 0xA7, 0x82, 0x39, 0x3B, 0x6D, 0xBE, 0x1B, 0x84, 0xB4, 0xB1, 0x07,
	0xE1, 0x7E, 0xC5, 0x50, 0x94, 0x99, 0xCE, 0x9A,
};

const BYTE VEC_A_STREAM_AFTER_FLIGHT[8] = {
	0x7D, 0x84, 0xB1, 0x8A, 0x73, 0x15, 0xDE, 0xE5,
};

const BYTE VEC_A_FLIGHT_PROVIDE_PLAIN[56] = {
	0xFA, 0xAC, 0x10, 0xD0, 0xC1, 0x08, 0x58, 0x4A, 0xD0, 0x72, 0x79, 0x60,
	0x99, 0x09, 0xF2, 0xDC, 0xFA, 0x66, 0xEF, 0x17, 0x1C, 0x96, 0x59, 0xF2,
	0xF6, 0x13, 0x0F, 0xC9, 0xAB, 0x20, 0x14, 0x90, 0x45, 0x25, 0xF1, 0x83,
	0x3D, 0xA7, 0x82, 0x39, 0x3B, 0x6D, 0xBE, 0x1B, 0x84, 0xB4, 0xB1, 0x07,
	0xE1, 0x7E, 0xC5, 0x52, 0x94, 0x99, 0xCE, 0x9A,
};

const BYTE VEC_A_FLIGHT_PROVIDE_BOTH_HOST_ORDER[56] = {
	0xFA, 0xAC, 0x10, 0xD0, 0xC1, 0x08, 0x58, 0x4A, 0xD0, 0x72, 0x79, 0x60,
	0x99, 0x09, 0xF2, 0xDC, 0xFA, 0x66, 0xEF, 0x17, 0x1C, 0x96, 0x59, 0xF2,
	0xF6, 0x13, 0x0F, 0xC9, 0xAB, 0x20, 0x14, 0x90, 0x45, 0x25, 0xF1, 0x83,
	0x3D, 0xA7, 0x82, 0x39, 0x3B, 0x6D, 0xBE, 0x1B, 0x84, 0xB4, 0xB1, 0x07,
	0xE2, 0x7E, 0xC5, 0x53, 0x94, 0x99, 0xCE, 0x9A,
};

const BYTE VEC_B_FLIGHT_SELECT_RC4[14] = {
	0x36, 0x7A, 0x8D, 0x2C, 0x5A, 0xA1, 0x4B, 0x3A, 0x6E, 0x68, 0xC6, 0xF5,
	0x1F, 0x67,
};

const BYTE VEC_B_STREAM_AFTER_FLIGHT[8] = {
	0xB4, 0x7A, 0xF3, 0x4D, 0x76, 0x0D, 0x7A, 0x6C,
};

const BYTE VEC_B_FLIGHT_SELECT_PLAIN[14] = {
	0x36, 0x7A, 0x8D, 0x2C, 0x5A, 0xA1, 0x4B, 0x3A, 0x6E, 0x68, 0xC6, 0xF6,
	0x1F, 0x67,
};

const BYTE VEC_B_FLIGHT_SELECT_RC4_HOST_ORDER[14] = {
	0x36, 0x7A, 0x8D, 0x2C, 0x5A, 0xA1, 0x4B, 0x3A, 0x6C, 0x68, 0xC6, 0xF7,
	0x1F, 0x67,
};

// clang-format on

template<size_t N>
bool Holds(const CBuffer& oBuffer, const BYTE (&abExpected)[N])
{
	return oBuffer.m_nLength == N && memcmp(oBuffer.m_pBuffer, abExpected, N) == 0;
}

template<size_t N>
void ScriptRandom(const BYTE (&abBytes)[N])
{
	g_oRandomScript.assign(abBytes, abBytes + N);
}

Hashes::BtHash InfoHash()
{
	Hashes::BtHash oHash;
	memcpy(oHash.m_bytes, VEC_SKEY, sizeof(VEC_SKEY));
	return oHash;
}

// The payload stream continues the handshake RC4 streams, so the next
// keystream bytes prove both directions stayed aligned with the peer.
template<size_t N>
bool EncryptsNext(CBTCrypto& oCrypto, const BYTE (&abKeystream)[N])
{
	BYTE abData[N] = {};
	oCrypto.Encrypt(abData, N);
	return memcmp(abData, abKeystream, N) == 0;
}

template<size_t N>
bool DecryptsNext(CBTCrypto& oCrypto, const BYTE (&abKeystream)[N])
{
	BYTE abData[N] = {};
	oCrypto.Decrypt(abData, N);
	return memcmp(abData, abKeystream, N) == 0;
}

// Steps 1 to 3 as peer A; leaves the engine waiting for step 4 with its
// step 3 flight in oOutput.
bool InitiatorSendsStep3(CBTCrypto& oCrypto, CBuffer& oInput, CBuffer& oOutput)
{
	ScriptRandom(VEC_XA);
	g_oRandomScript.push_back(0); // len(PadA) = 0
	if (!oCrypto.InitiateHandshake(InfoHash(), &oOutput) || !Holds(oOutput, VEC_YA))
		return false;

	oOutput.Clear();
	oInput.Add(VEC_YB, sizeof(VEC_YB));
	return oCrypto.ProcessHandshake(&oInput, &oOutput) && oInput.m_nLength == 0;
}

// Steps 1 and 2 as peer B; leaves the engine waiting for step 3.
bool ResponderSendsStep2(CBTCrypto& oCrypto, CBuffer& oInput, CBuffer& oOutput)
{
	ScriptRandom(VEC_XB);
	oCrypto.SetInfoHash(InfoHash());
	oInput.Add(VEC_YA, sizeof(VEC_YA));
	if (!oCrypto.AcceptHandshake(&oInput, &oOutput) || !Holds(oOutput, VEC_YB))
		return false;

	oOutput.Clear();
	return oInput.m_nLength == 0;
}

bool test_crypto_field_codec()
{
	BYTE abWire[4] = { 0xFF, 0xFF, 0xFF, 0xFF };
	BtMseBeDwordToWire(MSE_CRYPTO_RC4 | MSE_CRYPTO_PLAIN, abWire);
	const BYTE abBoth[4] = { 0x00, 0x00, 0x00, 0x03 };
	const BYTE abMixed[4] = { 0x12, 0x34, 0x56, 0x78 };
	return memcmp(abWire, abBoth, 4) == 0 &&
	       BtMseBeDwordFromWire(abBoth) == (MSE_CRYPTO_RC4 | MSE_CRYPTO_PLAIN) &&
	       BtMseBeDwordFromWire(abMixed) == 0x12345678u;
}

// Ya = 2^Xa mod P exercises the modular reduction at many bit offsets.
bool test_dh_public_key_matches_reference()
{
	CBTCrypto oCrypto;
	CBuffer oOutput;
	ScriptRandom(VEC_XA);
	g_oRandomScript.push_back(0); // len(PadA) = 0
	return oCrypto.InitiateHandshake(InfoHash(), &oOutput) && Holds(oOutput, VEC_YA);
}

bool test_initiator_crypto_provide_wire_bytes()
{
	CBTCrypto oCrypto;
	CBuffer oInput, oOutput;
	return InitiatorSendsStep3(oCrypto, oInput, oOutput) && Holds(oOutput, VEC_A_FLIGHT_PROVIDE_BOTH);
}

bool test_initiator_reads_crypto_select_rc4()
{
	CBTCrypto oCrypto;
	CBuffer oInput, oOutput;
	if (!InitiatorSendsStep3(oCrypto, oInput, oOutput))
		return false;

	oOutput.Clear();
	oInput.Add(VEC_B_FLIGHT_SELECT_RC4, sizeof(VEC_B_FLIGHT_SELECT_RC4));
	return oCrypto.ProcessHandshake(&oInput, &oOutput) &&
	       oCrypto.IsActive() &&
	       oCrypto.GetCryptoMethod() == MSE_CRYPTO_RC4 &&
	       oInput.m_nLength == 0 && oOutput.m_nLength == 0 &&
	       EncryptsNext(oCrypto, VEC_A_STREAM_AFTER_FLIGHT) &&
	       DecryptsNext(oCrypto, VEC_B_STREAM_AFTER_FLIGHT);
}

bool test_initiator_reads_crypto_select_plaintext()
{
	CBTCrypto oCrypto;
	CBuffer oInput, oOutput;
	if (!InitiatorSendsStep3(oCrypto, oInput, oOutput))
		return false;

	oInput.Add(VEC_B_FLIGHT_SELECT_PLAIN, sizeof(VEC_B_FLIGHT_SELECT_PLAIN));
	return oCrypto.ProcessHandshake(&oInput, &oOutput) &&
	       oCrypto.IsPlaintext() &&
	       oCrypto.GetCryptoMethod() == MSE_CRYPTO_PLAIN;
}

// A peer that still copies the host-order DWORD offers no known method once
// the field is read as specified; the engine must not guess the intent.
bool test_initiator_rejects_host_order_crypto_select()
{
	CBTCrypto oCrypto;
	CBuffer oInput, oOutput;
	if (!InitiatorSendsStep3(oCrypto, oInput, oOutput))
		return false;

	oInput.Add(VEC_B_FLIGHT_SELECT_RC4_HOST_ORDER, sizeof(VEC_B_FLIGHT_SELECT_RC4_HOST_ORDER));
	return !oCrypto.ProcessHandshake(&oInput, &oOutput) && oCrypto.GetState() == MSE_FAILED;
}

// PadB is plaintext ahead of ENCRYPT(VC). The fixed step-4 flight already
// begins with ENCRYPT(VC); prepend a pad of the requested length.
bool InitiatorCompletesWithPadB(size_t nPadBLen)
{
	CBTCrypto oCrypto;
	CBuffer oInput, oOutput;
	if (!InitiatorSendsStep3(oCrypto, oInput, oOutput))
		return false;

	oOutput.Clear();
	if (nPadBLen > 0)
	{
		BYTE abPad[MSE_PAD_MAX_LEN];
		memset(abPad, 0xAB, sizeof(abPad));
		oInput.Add(abPad, nPadBLen);
	}
	oInput.Add(VEC_B_FLIGHT_SELECT_RC4, sizeof(VEC_B_FLIGHT_SELECT_RC4));
	return oCrypto.ProcessHandshake(&oInput, &oOutput) &&
	       oCrypto.IsActive() &&
	       oCrypto.GetCryptoMethod() == MSE_CRYPTO_RC4 &&
	       oInput.m_nLength == 0 &&
	       EncryptsNext(oCrypto, VEC_A_STREAM_AFTER_FLIGHT) &&
	       DecryptsNext(oCrypto, VEC_B_STREAM_AFTER_FLIGHT);
}

bool test_initiator_skips_padb_0()
{
	return InitiatorCompletesWithPadB(0);
}

bool test_initiator_skips_padb_1()
{
	return InitiatorCompletesWithPadB(1);
}

bool test_initiator_skips_padb_511()
{
	return InitiatorCompletesWithPadB(511);
}

bool test_initiator_skips_padb_512()
{
	return InitiatorCompletesWithPadB(512);
}

// More than MSE_PAD_MAX_LEN plaintext bytes without ENCRYPT(VC) must fail.
bool test_initiator_rejects_padb_over_bound()
{
	CBTCrypto oCrypto;
	CBuffer oInput, oOutput;
	if (!InitiatorSendsStep3(oCrypto, oInput, oOutput))
		return false;

	oOutput.Clear();
	BYTE abPad[MSE_PAD_MAX_LEN + 8];
	memset(abPad, 0xCD, sizeof(abPad));
	oInput.Add(abPad, sizeof(abPad));
	return !oCrypto.ProcessHandshake(&oInput, &oOutput) && oCrypto.GetState() == MSE_FAILED;
}

// PadB and ENCRYPT(VC) may arrive across several reads; the scan must keep a
// VC-sized overlap window and finish once the flight is complete.
bool test_initiator_padb_resync_across_partial_reads()
{
	CBTCrypto oCrypto;
	CBuffer oInput, oOutput;
	if (!InitiatorSendsStep3(oCrypto, oInput, oOutput))
		return false;

	oOutput.Clear();
	BYTE abPad[200];
	memset(abPad, 0xEF, sizeof(abPad));

	oInput.Add(abPad, 50);
	if (!oCrypto.ProcessHandshake(&oInput, &oOutput) || !oCrypto.IsHandshaking())
		return false;

	oInput.Add(abPad + 50, 150);
	if (!oCrypto.ProcessHandshake(&oInput, &oOutput) || !oCrypto.IsHandshaking())
		return false;

	oInput.Add(VEC_B_FLIGHT_SELECT_RC4, 3);
	if (!oCrypto.ProcessHandshake(&oInput, &oOutput) || !oCrypto.IsHandshaking())
		return false;

	oInput.Add(VEC_B_FLIGHT_SELECT_RC4 + 3, sizeof(VEC_B_FLIGHT_SELECT_RC4) - 3);
	return oCrypto.ProcessHandshake(&oInput, &oOutput) &&
	       oCrypto.IsActive() &&
	       oCrypto.GetCryptoMethod() == MSE_CRYPTO_RC4 &&
	       oInput.m_nLength == 0 &&
	       EncryptsNext(oCrypto, VEC_A_STREAM_AFTER_FLIGHT) &&
	       DecryptsNext(oCrypto, VEC_B_STREAM_AFTER_FLIGHT);
}

bool test_responder_selects_rc4_wire_bytes()
{
	CBTCrypto oCrypto;
	CBuffer oInput, oOutput;
	if (!ResponderSendsStep2(oCrypto, oInput, oOutput))
		return false;

	oInput.Add(VEC_A_FLIGHT_PROVIDE_BOTH, sizeof(VEC_A_FLIGHT_PROVIDE_BOTH));
	return oCrypto.ProcessHandshake(&oInput, &oOutput) &&
	       Holds(oOutput, VEC_B_FLIGHT_SELECT_RC4) &&
	       oCrypto.IsActive() &&
	       oCrypto.GetCryptoMethod() == MSE_CRYPTO_RC4 &&
	       oInput.m_nLength == 0 &&
	       EncryptsNext(oCrypto, VEC_B_STREAM_AFTER_FLIGHT) &&
	       DecryptsNext(oCrypto, VEC_A_STREAM_AFTER_FLIGHT);
}

bool test_responder_selects_plaintext_wire_bytes()
{
	CBTCrypto oCrypto;
	CBuffer oInput, oOutput;
	if (!ResponderSendsStep2(oCrypto, oInput, oOutput))
		return false;

	oInput.Add(VEC_A_FLIGHT_PROVIDE_PLAIN, sizeof(VEC_A_FLIGHT_PROVIDE_PLAIN));
	return oCrypto.ProcessHandshake(&oInput, &oOutput) &&
	       Holds(oOutput, VEC_B_FLIGHT_SELECT_PLAIN) &&
	       oCrypto.IsPlaintext() &&
	       oCrypto.GetCryptoMethod() == MSE_CRYPTO_PLAIN;
}

bool test_responder_rejects_host_order_crypto_provide()
{
	CBTCrypto oCrypto;
	CBuffer oInput, oOutput;
	if (!ResponderSendsStep2(oCrypto, oInput, oOutput))
		return false;

	oInput.Add(VEC_A_FLIGHT_PROVIDE_BOTH_HOST_ORDER, sizeof(VEC_A_FLIGHT_PROVIDE_BOTH_HOST_ORDER));
	return !oCrypto.ProcessHandshake(&oInput, &oOutput) &&
	       oCrypto.GetState() == MSE_FAILED &&
	       oOutput.m_nLength == 0;
}

} // namespace BtMseHandshakeTest

void register_bt_mse_handshake_tests(TestSuite& suite)
{
	using namespace BtMseHandshakeTest;
	suite.add_test("bt_mse_crypto_field_codec", test_crypto_field_codec);
	suite.add_test("bt_mse_dh_public_key_matches_reference", test_dh_public_key_matches_reference);
	suite.add_test("bt_mse_initiator_crypto_provide_wire_bytes", test_initiator_crypto_provide_wire_bytes);
	suite.add_test("bt_mse_initiator_reads_crypto_select_rc4", test_initiator_reads_crypto_select_rc4);
	suite.add_test("bt_mse_initiator_reads_crypto_select_plaintext", test_initiator_reads_crypto_select_plaintext);
	suite.add_test("bt_mse_initiator_rejects_host_order_crypto_select", test_initiator_rejects_host_order_crypto_select);
	suite.add_test("bt_mse_initiator_skips_padb_0", test_initiator_skips_padb_0);
	suite.add_test("bt_mse_initiator_skips_padb_1", test_initiator_skips_padb_1);
	suite.add_test("bt_mse_initiator_skips_padb_511", test_initiator_skips_padb_511);
	suite.add_test("bt_mse_initiator_skips_padb_512", test_initiator_skips_padb_512);
	suite.add_test("bt_mse_initiator_rejects_padb_over_bound", test_initiator_rejects_padb_over_bound);
	suite.add_test("bt_mse_initiator_padb_resync_across_partial_reads", test_initiator_padb_resync_across_partial_reads);
	suite.add_test("bt_mse_responder_selects_rc4_wire_bytes", test_responder_selects_rc4_wire_bytes);
	suite.add_test("bt_mse_responder_selects_plaintext_wire_bytes", test_responder_selects_plaintext_wire_bytes);
	suite.add_test("bt_mse_responder_rejects_host_order_crypto_provide", test_responder_rejects_host_order_crypto_provide);
}

ENVY_REGISTER_TEST_MODULE(register_bt_mse_handshake_tests);
